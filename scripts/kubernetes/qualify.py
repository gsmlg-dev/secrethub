#!/usr/bin/env python3
"""Exercise an already provisioned disposable SecretHub k0s fixture."""

import argparse
import base64
import concurrent.futures
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import uuid


DRIVER = "secrets-store.csi.k8s.io"
DRIVER_NAMESPACE = "secrethub-csi-system"
DRIVER_NAME = "secrethub-csi-driver"
DRIVER_IDENTITY = "system:serviceaccount:secrethub-csi-system:secrets-store-csi-driver"
FILE = "/mnt/secrethub/credentials.json"
BUNDLE_READ_LOOP = r"""while :; do cat "$1" && printf '\000' && sleep 0.05 || exit 1; done"""
BUNDLE_SIZE_LIMIT = 256 * 1024
MIN_GENERATION_SAMPLES = 3
MUTATIONS = {"create", "patch", "update", "delete", "deletecollection"}
PROVIDER_DIRECTORY = "/run/secrethub-csi-providers"
JWT = re.compile(
    rb"eyJ[A-Za-z0-9_-]{8,2048}\.([A-Za-z0-9_-]{8,14000})\.[A-Za-z0-9_-]{16,2048}"
)


class EvidenceError(Exception):
    pass


class EvidenceUnavailable(EvidenceError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def run(arguments, label, *, input_data=None, timeout=30, statuses=(0,)):
    try:
        result = subprocess.run(
            arguments,
            input=input_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise EvidenceUnavailable(f"{label} unavailable") from None
    require(result.returncode in statuses, f"{label} failed")
    return result


def request(owner_socket, action, **params):
    request_id = str(uuid.uuid4())
    body = json.dumps(
        dict(action=action, request_id=request_id, params=params)
    ).encode()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(15)
            conn.connect(str(owner_socket))
            conn.sendall(body + b"\n")
            with conn.makefile("rb") as frames:
                response = json.loads(frames.readline(65537))
    except (OSError, ValueError):
        raise EvidenceError(
            "owner-socket operation has no authenticated response"
        ) from None
    require(
        response.get("request_id") == request_id,
        "owner-socket response has the wrong request ID",
    )
    return response


def canary_data():
    prefix = secrets.token_hex(24)
    return {"username": prefix + "-user", "password": prefix + "-password"}


def workload_jwt(payload):
    for match in JWT.finditer(payload):
        try:
            claims = match[1] + b"=" * (-len(match[1]) % 4)
            audience = json.loads(base64.urlsafe_b64decode(claims)).get("aud")
        except (AttributeError, ValueError):
            continue
        if (
            audience == "secrethub"
            or isinstance(audience, list)
            and "secrethub" in audience
        ):
            return True
    return False


class CanaryScan:
    def __init__(self, generations):
        self.literals = [
            value.encode() for data in generations for value in data.values()
        ]
        self.encoded = {
            encoding(value).rstrip(b"=")
            for value in self.literals
            for encoding in (base64.b64encode, base64.urlsafe_b64encode)
        }

    def bytes(self, payload):
        return any(
            value in payload for value in (*self.literals, *self.encoded)
        ) or workload_jwt(payload)

    def tree(self, value):
        if isinstance(value, dict):
            return any(self.tree(key) or self.tree(item) for key, item in value.items())
        if isinstance(value, list):
            # journalctl -o json represents binary fields as arrays of octets.
            if value and all(type(octet) is int and 0 <= octet <= 255 for octet in value):
                return self.bytes(bytes(value))
            return any(self.tree(item) for item in value)
        if isinstance(value, str):
            leaf = value.encode()
            if self.bytes(leaf):
                return True
            if len(leaf) >= 32 and re.fullmatch(rb"[A-Za-z0-9/+_-]+={0,2}", leaf):
                try:
                    decoded = base64.b64decode(
                        leaf + b"=" * (-len(leaf) % 4), altchars=b"-_", validate=True
                    )
                    return self.bytes(decoded)
                except ValueError:
                    return False
        return False


class BundleReader:
    """Read framed snapshots from one process and retain only redacted observations."""

    def __init__(self, arguments, *generations):
        self.arguments = arguments
        self._slots = {canonical(value): slot for slot, value in enumerate(generations)}
        self._counts = [0] * len(generations)
        self._first_at = [None] * len(generations)
        self._changed_to = None
        self._last_at = None
        self._maximum_gap = 0
        self._failure = None
        self._stopping = False
        self._changed = threading.Condition()

    def __enter__(self):
        try:
            self._process = subprocess.Popen(
                self.arguments,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            raise EvidenceUnavailable("continuous bundle reader could not start") from None
        self._thread = threading.Thread(target=self._consume, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exception):
        with self._changed:
            self._stopping = True
        self._process.terminate()
        try:
            self._process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
        self._thread.join()
        self._process.stdout.close()

    def wait_for(self, generation, timeout):
        slot = self._slots[canonical(generation)]
        with self._changed:
            ready = self._changed.wait_for(
                lambda: (
                    self._failure
                    or self._changed_to not in (None, slot)
                    or self._counts[slot] >= MIN_GENERATION_SAMPLES
                ),
                timeout=timeout,
            )
            self._check(slot)
            require(ready, "continuous bundle reader did not observe the required generation")
            return self._first_at[slot]

    def evidence(self, generation):
        slot = self._slots[canonical(generation)]
        with self._changed:
            self._check(slot)
            return {
                "complete_samples": sum(self._counts),
                "previous_samples": self._counts[0],
                "rotated_samples": self._counts[slot],
                "maximum_sample_gap_seconds": round(self._maximum_gap, 3),
            }

    def _check(self, slot):
        if self._failure:
            error, message = self._failure
            raise error(message)
        require(
            self._changed_to in (None, slot),
            "mounted bundle exposed a generation without a confirmed CAS win",
        )

    def _record(self, value):
        with self._changed:
            slot = self._slots.get(value)
            require(
                slot is not None,
                "continuous bundle reader observed a partial, mixed, or unexpected snapshot",
            )
            require(
                self._changed_to in (None, slot),
                "continuous bundle reader observed a generation switch back",
            )
            now = time.monotonic()
            if self._last_at is not None:
                self._maximum_gap = max(self._maximum_gap, now - self._last_at)
            self._last_at = now
            if slot:
                self._changed_to = slot
            if not self._counts[slot]:
                self._first_at[slot] = now
            self._counts[slot] += 1
            self._changed.notify_all()

    def _consume(self):
        pending = bytearray()
        try:
            while chunk := self._process.stdout.read1(4096):
                pending.extend(chunk)
                while (delimiter := pending.find(0)) >= 0:
                    require(delimiter <= BUNDLE_SIZE_LIMIT, "mounted bundle exceeded the size limit")
                    self._record(bytes(pending[:delimiter]))
                    del pending[:delimiter + 1]
                require(len(pending) <= BUNDLE_SIZE_LIMIT, "mounted bundle exceeded the size limit")
        except EvidenceError as error:
            with self._changed:
                self._failure = type(error), str(error)
                self._changed.notify_all()
            return
        except OSError:
            pass

        with self._changed:
            if not self._stopping:
                error = EvidenceError if any(self._counts) else EvidenceUnavailable
                self._failure = error, "continuous bundle reader ended unexpectedly"
                self._changed.notify_all()


class Cluster:
    def __init__(self, args):
        self.args = args
        self.kube = [
            "kubectl",
            "--kubeconfig",
            args.kubeconfig,
            "--context",
            args.context,
        ]
        self.ns = ["-n", args.namespace]

    def command(self, *params, label=None, input_data=None, statuses=(0,)):
        return run(
            [*self.kube, "--request-timeout=15s", *params],
            label or "Kubernetes API call",
            input_data=input_data,
            statuses=statuses,
        )

    def json(self, *params):
        return json.loads(self.command(*params, "-o", "json").stdout)

    def pod_spec(self, name, service_account):
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": self.args.namespace},
            "spec": {
                "serviceAccountName": service_account,
                "automountServiceAccountToken": False,
                "nodeName": self.args.node,
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65532,
                    "runAsGroup": 65532,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "consumer",
                        "image": "docker.io/library/busybox:1.37.0",
                        "command": ["sleep", "86400"],
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "volumeMounts": [
                            {
                                "name": "secrethub",
                                "mountPath": "/mnt/secrethub",
                                "readOnly": True,
                            }
                        ],
                    }
                ],
                "volumes": [
                    {
                        "name": "secrethub",
                        "csi": {
                            "driver": DRIVER,
                            "readOnly": True,
                            "volumeAttributes": {"secretProviderClass": self.args.spc},
                        },
                    }
                ],
            },
        }

    def create_pod(self, name, service_account=None):
        body = self.pod_spec(name, service_account or self.args.service_account)
        response = self.command(
            "create",
            "-f",
            "-",
            "-o",
            "json",
            input_data=json.dumps(body).encode(),
            label="fresh Pod creation",
        )
        uid = json.loads(response.stdout)["metadata"]["uid"]
        require(isinstance(uid, str) and bool(uid), "created Pod UID unavailable")
        return uid

    def delete_pod(self, name, *, wait=False):
        options = (
            ("--wait=true", "--grace-period=5", "--timeout=25s")
            if wait
            else ("--wait=false",)
        )
        self.command(*self.ns, "delete", "pod", name, "--ignore-not-found", *options)
        return "deleted"

    def reject_non_reference_inputs(self, pod):
        body = self.pod_spec(pod + "-bad", self.args.service_account)
        source = {
            "driver": DRIVER,
            "readOnly": False,
            "nodePublishSecretRef": {"name": "forbidden-placeholder"},
            "volumeAttributes": {"secretProviderClass": self.args.spc},
        }
        body["spec"]["volumes"].append({"name": "mixed-reference", "csi": source})
        denied = self.command(
            "create",
            "--dry-run=server",
            "-f",
            "-",
            input_data=json.dumps(body).encode(),
            label="mixed-reference admission check",
            statuses=(0, 1),
        )
        require(
            denied.returncode == 1
            and b"Each Secrets Store CSI volume must be read-only" in denied.stderr,
            "mixed writable or Secret-backed references were not denied by admission",
        )

        original = self.json(*self.ns, "get", "secretproviderclass", self.args.spc)
        original["spec"]["secretObjects"] = [
            {
                "secretName": "forbidden-placeholder",
                "type": "Opaque",
                "data": [{"objectName": "username", "key": "username"}],
            }
        ]
        body = {
            "apiVersion": original["apiVersion"],
            "kind": original["kind"],
            "metadata": {"namespace": self.args.namespace, "name": pod + "-bad"},
            "spec": original["spec"],
        }
        denied = self.command(
            "create",
            "--dry-run=server",
            "-f",
            "-",
            input_data=json.dumps(body).encode(),
            label="native Secret sync admission check",
            statuses=(0, 1),
        )
        require(
            denied.returncode == 1
            and b"cannot request native Kubernetes Secret synchronization"
            in denied.stderr,
            "native Secret synchronization was not denied by admission",
        )
        return "both forbidden fixture variants denied"

    def initial_binding_denial(self, name):
        self.create_pod(name, service_account="default")
        try:
            until = time.monotonic() + min(self.args.timeout, 120)
            while time.monotonic() < until:
                events = self.json(
                    *self.ns,
                    "get",
                    "events",
                    "--field-selector",
                    f"involvedObject.name={name}",
                )["items"]
                if any(
                    event.get("reason") == "FailedMount"
                    and "binding_denied" in event.get("message", "")
                    for event in events
                ):
                    phase = self.json(*self.ns, "get", "pod", name)["status"].get(
                        "phase"
                    )
                    require(
                        phase != "Running",
                        "binding denial did not block the initial mount",
                    )
                    return "provider binding_denied observed in FailedMount"
                time.sleep(self.args.sample_interval)
            raise EvidenceError(
                "initial unbound ServiceAccount did not produce a provider binding denial"
            )
        finally:
            self.delete_pod(name)

    def _exec_parameters(self, pod, *command):
        return (
            *self.ns,
            "exec",
            pod,
            "-c",
            "consumer",
            "--",
            *command,
        )

    def exec(self, pod, *command, statuses=(0,)):
        return self.command(
            *self._exec_parameters(pod, *command),
            label="isolated Pod verification",
            statuses=statuses,
        )

    def rotation_reader(self, pod, *generations):
        parameters = self._exec_parameters(
            pod, "sh", "-c", BUNDLE_READ_LOOP, "secrethub-bundle-reader", FILE
        )
        return BundleReader([*self.kube, *parameters], *generations)

    def topology(self):
        driver = self.json("get", "csidriver", DRIVER)
        require(
            driver["spec"].get("requiresRepublish") is True,
            "driver lacks kubelet republish",
        )
        require(
            driver["spec"].get("tokenRequests")
            == [{"audience": "secrethub", "expirationSeconds": 600}],
            "unexpected kubelet token request configuration",
        )
        ds = self.json("-n", DRIVER_NAMESPACE, "get", "daemonset", DRIVER_NAME)
        spec = ds["spec"]["template"]["spec"]
        registrar = next(
            container
            for container in spec["containers"]
            if "registrar" in container["name"]
        )
        require(
            any(
                arg.startswith(
                    "--kubelet-registration-path=" + self.args.kubelet_root + "/"
                )
                for arg in registrar["args"]
            ),
            "driver registrar differs from the actual kubelet root",
        )
        driver_container = next(
            container
            for container in spec["containers"]
            if container["image"].split("@")[0].endswith(":v1.6.2")
        )
        for flag, value in (("--enable-secret-rotation", "true"), ("--rotation-poll-interval", "0s")):
            matches = [arg for arg in driver_container["args"] if arg.split("=", 1)[0] == flag]
            require(matches == [f"{flag}={value}"], "driver refresh flags differ from the qualified profile")
        require(
            any(
                volume.get("hostPath", {}).get("path") == PROVIDER_DIRECTORY
                for volume in spec["volumes"]
            ),
            "dedicated provider hostPath missing",
        )
        require(
            not any(
                volume.get("hostPath", {})
                .get("path", "")
                .startswith("/run/secrethub-agent")
                for volume in spec["volumes"]
            ),
            "driver can see an unrelated Agent socket directory",
        )
        pods = self.json(
            "-n",
            DRIVER_NAMESPACE,
            "get",
            "pods",
            "--field-selector",
            f"spec.nodeName={self.args.node}",
        )["items"]
        active_driver = [
            pod
            for pod in pods
            if any(
                owner.get("name") == DRIVER_NAME
                for owner in pod["metadata"].get("ownerReferences", [])
            )
        ]
        require(
            len(active_driver) == 1,
            "expected exactly one pinned driver Pod on the fixture Node",
        )
        images = [
            item["imageID"]
            for item in active_driver[0]["status"].get("containerStatuses", [])
        ]
        require(images and all(images), "driver image digests unavailable")
        node = self.json("get", "node", self.args.node)["status"]["nodeInfo"]
        return {
            "driver_image": driver_container["image"],
            "rotation_cache": "0s",
            "images": images,
            "kubelet": node["kubeletVersion"],
            "kernel": node["kernelVersion"],
            "kubelet_root": self.args.kubelet_root,
            "kubernetes": self.json("version")["serverVersion"]["gitVersion"],
            "secrethub_revision": self.args.secrethub_revision,
            "k0s": self.args.k0s_version,
        }

    def read(self, pod):
        response = self.exec(pod, "cat", FILE, statuses=(0, 1))
        return response.stdout if response.returncode == 0 else None

    def wait_snapshot(self, pod, expected, previous=None):
        until = time.monotonic() + self.args.timeout
        samples = 0
        expected = canonical(expected)
        previous = canonical(previous) if previous is not None else None
        while time.monotonic() < until:
            value = self.read(pod)
            require(
                previous is None or value is not None,
                "could not read the previously mounted bundle during refresh",
            )
            if value is not None:
                samples += 1
                require(
                    value == expected or value == previous,
                    "a mount exposed an incomplete or unexpected bundle",
                )
                if value == expected:
                    return samples
            time.sleep(self.args.sample_interval)
        raise EvidenceError(
            "mounted generation did not arrive before the observation deadline"
        )

    def version(self, pod, pod_uid):
        status = self.json(*self.ns, "get", "secretproviderclasspodstatuses")["items"]
        objects = [
            item
            for row in status
            if row["status"].get("podName") == pod
            and row["status"].get("secretProviderClassName") == self.args.spc
            and row["status"].get("mounted") is True
            and any(
                owner.get("apiVersion") == "v1"
                and owner.get("kind") == "Pod"
                and owner.get("name") == pod
                and owner.get("uid") == pod_uid
                for owner in row["metadata"].get("ownerReferences", [])
            )
            for item in row["status"].get("objects", [])
        ]
        object_id = "static:" + self.args.path
        versions = [row["version"] for row in objects if row["id"] == object_id]
        require(
            len(versions) <= 1, "Pod status has a duplicate stable source object ID"
        )
        return versions[0] if versions else None

    def wait_version(self, pod, pod_uid, previous=None):
        until = time.monotonic() + min(self.args.timeout, 30)
        while time.monotonic() < until:
            observed = self.version(pod, pod_uid)
            if observed and observed != previous:
                return observed
            time.sleep(self.args.sample_interval)
        raise EvidenceError(
            "Pod status did not observe a deterministic source generation"
        )

    def inspect_resources(self, scan):
        total = 0
        for namespaced in (True, False):
            resources = self.command(
                "api-resources",
                "--verbs=list",
                "--cached=false",
                f"--namespaced={str(namespaced).lower()}",
                "-o",
                "name",
            ).stdout
            for resource in set(resources.decode().splitlines()):
                scope = ["-A"] if namespaced else []
                observed = self.json("get", resource, *scope)
                require(
                    not scan.tree(observed),
                    "application canary or workload JWT found in an API resource",
                )
                total += len(observed.get("items", []))
        require(total > 0, "API inventory is empty")
        return total

    def no_secret_rbac(self):
        namespaces = self.json("get", "namespaces")["items"]
        for identity in (DRIVER_IDENTITY, self.args.reviewer_identity):
            groups = ["--as-group=system:authenticated"]
            if identity == DRIVER_IDENTITY:
                groups.extend(
                    [
                        "--as-group=system:serviceaccounts",
                        f"--as-group=system:serviceaccounts:{DRIVER_NAMESPACE}",
                    ]
                )
            for namespace in namespaces:
                review = {
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectRulesReview",
                    "spec": {"namespace": namespace["metadata"]["name"]},
                }
                result = self.command(
                    f"--as={identity}",
                    *groups,
                    "create",
                    "--raw",
                    "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                    "-f",
                    "-",
                    input_data=json.dumps(review).encode(),
                    label="effective Secret RBAC check",
                )
                status = json.loads(result.stdout)["status"]
                if status.get("incomplete") or status.get("evaluationError"):
                    raise EvidenceUnavailable(
                        "fixture RBAC did not return complete effective permissions"
                    )
                for rule in status.get("resourceRules", []):
                    secret_rule = any(
                        resource in ("*", "secrets") or resource.startswith("secrets/")
                        for resource in rule.get("resources", [])
                    )
                    grants_core = any(
                        group in ("", "*") for group in rule.get("apiGroups", [])
                    )
                    require(
                        not (secret_rule and grants_core),
                        "driver or reviewer has an effective native Secret permission",
                    )
        return {"namespace_count": len(namespaces), "includes_named_rules": True}


def verify_cas(args, old, first, second, version):
    unchanged = request(
        args.owner_socket,
        "secret_put",
        path=args.path,
        data=old,
        expected_version=version,
    )
    require(
        unchanged.get("status") == "ok"
        and unchanged["data"].get("status") == "unchanged"
        and unchanged["data"].get("version") == version,
        "same-value CAS did not preserve the version",
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(
                request,
                args.owner_socket,
                "secret_put",
                path=args.path,
                data=choice,
                expected_version=version,
            )
            for choice in (first, second)
        ]
        results = [future.result() for future in futures]
    winners = [
        index for index, result in enumerate(results) if result.get("status") == "ok"
    ]
    require(len(winners) == 1, "expected exactly one positive-version CAS winner")
    winner = winners[0]
    require(
        results[winner]["data"]
        == {"status": "updated", "path": args.path, "version": version + 1},
        "CAS winner did not confirm exactly one version increment",
    )
    require(
        results[1 - winner].get("error", {}).get("code") == "CONFLICT",
        "CAS loser did not report conflict",
    )
    return (first, second)[winner]


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


@contextmanager
def suspend_reviewer(cluster, reviewer):
    """Temporarily suspend this fixture's single-user grant, with a conditional restore."""
    resource = ("clusterrolebinding", reviewer)
    original = cluster.json("get", *resource)
    group = "rbac.authorization.k8s.io"
    subjects = [{"apiGroup": group, "kind": "User", "name": reviewer}]
    role = {"apiGroup": group, "kind": "ClusterRole", "name": reviewer}
    marker_key = "secrethub.dev/qualification-outage"
    marker = str(uuid.uuid4())
    annotations = original["metadata"].get("annotations", {})
    require(
        original.get("subjects") == subjects and original.get("roleRef") == role
        and marker_key not in annotations,
        "reviewer does not have an exclusive, available fixture grant",
    )
    uid = original["metadata"]["uid"]

    def patch(binding, edits):
        checks = [
            {"op": "test", "path": "/metadata/uid", "value": uid},
            {"op": "test", "path": "/metadata/resourceVersion",
             "value": binding["metadata"]["resourceVersion"]},
        ]
        cluster.command(
            "patch", *resource, "--type=json", "--patch-file=/dev/stdin",
            input_data=json.dumps(checks + edits).encode(), label="conditional reviewer grant change",
        )

    try:
        patch(original, [
            {"op": "add", "path": "/subjects", "value": []},
            {"op": "add", "path": "/metadata/annotations", "value": {**annotations, marker_key: marker}},
        ])
        yield
    finally:
        # Read back even after an ambiguous patch response. Only restore a grant we suspended.
        live = cluster.json("get", *resource)
        ownership = live["metadata"].get("annotations", {}).get(marker_key)
        if not (live.get("subjects") == subjects and ownership is None and live["metadata"]["uid"] == uid):
            require(
                live["metadata"]["uid"] == uid and live.get("roleRef") == role
                and not live.get("subjects") and ownership == marker,
                "reviewer grant changed concurrently; inspect the fixture binding before restoration",
            )
            patch(live, [
                {"op": "add", "path": "/subjects", "value": subjects},
                {"op": "remove", "path": "/metadata/annotations/secrethub.dev~1qualification-outage"},
            ])


def reviewer_remount_denied(logs, namespace, pod):
    # Pinned v1.6.2 logs the provider failure before masking the remount error from kubelet.
    target = f'pod="{namespace}/{pod}"'.encode()
    return any(
        target in line and b"isRemountRequest=true" in line and b"desc = reviewer_unauthorized" in line
        for line in logs.splitlines()
    )


def observe_reviewer_denial(cluster, pod, uid, fresh_pod, fresh_uid, snapshot, version, since):
    args = cluster.args
    drivers = cluster.json(
        "-n", DRIVER_NAMESPACE, "get", "pods", "--field-selector", f"spec.nodeName={args.node}"
    )["items"]
    names = [
        driver["metadata"]["name"] for driver in drivers
        if any(ref.get("kind") == "DaemonSet" and ref.get("name") == DRIVER_NAME
               for ref in driver["metadata"].get("ownerReferences", []))
    ]
    require(len(names) == 1, "cannot identify the fixture driver Pod")
    deadline = time.monotonic() + args.timeout
    samples = 0
    expected = canonical(snapshot)
    while time.monotonic() < deadline:
        require(cluster.read(pod) == expected, "reviewer outage changed the mounted bundle")
        samples += 1
        logs = cluster.command(
            "-n", DRIVER_NAMESPACE, "logs", names[0], "-c", "secrets-store",
            f"--since-time={since}", "--limit-bytes=1048576",
        ).stdout
        if reviewer_remount_denied(logs, args.namespace, pod):
            events = cluster.json(
                *cluster.ns, "get", "events", "--field-selector", f"involvedObject.uid={fresh_uid}"
            )["items"]
            if any(event.get("reason") == "FailedMount" and "reviewer_unauthorized" in event.get("message", "")
                   for event in events):
                require(
                    cluster.version(pod, uid) == version and cluster.version(fresh_pod, fresh_uid) is None
                    and cluster.json(*cluster.ns, "get", "pod", fresh_pod)["status"].get("phase") == "Pending",
                    "reviewer denial did not retain the existing version and block the new mount",
                )
                return samples
        time.sleep(args.sample_interval)
    raise EvidenceError("reviewer denial was not observed for both an initial mount and a remount")


def generation_numbers(version):
    pattern = r"v([1-9][0-9]*):r([1-9][0-9]*)"
    parts = re.fullmatch(pattern, version) if isinstance(version, str) else None
    require(parts is not None, "Pod status version encoding differs")
    return tuple(int(value) for value in parts.groups())


def verify_generation(observed, expected_version, previous=None):
    version, revision = generation_numbers(observed)
    require(
        version == expected_version, "Pod status disagrees with the owner-confirmed version"
    )
    if previous is not None:
        _, prior_revision = generation_numbers(previous)
        require(revision > prior_revision, "mounted path revision did not advance")
    return observed


def verify_permissions(cluster, pod, expected):
    require(
        cluster.exec(pod, "id", "-u").stdout.strip() == b"65532",
        "consumer is not nonroot",
    )
    require(
        cluster.exec(pod, "stat", "-Lc", "%a", FILE).stdout.strip() == b"444",
        "wrong file permissions",
    )
    mounts = cluster.exec(pod, "cat", "/proc/self/mountinfo").stdout.decode()
    require(
        any(
            fields[4] == "/mnt/secrethub"
            and "ro" in fields[5].split(",")
            and fields[fields.index("-") + 1] == "tmpfs"
            for fields in (line.split() for line in mounts.splitlines())
        ),
        "CSI payload is not read-only tmpfs",
    )
    require(
        cluster.exec(
            pod, "touch", "/mnt/secrethub/read-only-probe", statuses=(0, 1)
        ).returncode
        == 1,
        "consumer could write its CSI volume",
    )
    cluster.exec(
        pod,
        "sh",
        "-ec",
        "test ! -e /run/secrethub-agent && test ! -e /run/secrethub-csi-providers",
    )
    require(
        cluster.exec(pod, "cat", "/mnt/secrethub/username").stdout
        == expected["username"].encode(),
        "mounted text field did not preserve its exact bytes",
    )
    return "nonroot exact text bytes, owner-socket isolation, read-only tmpfs"


def verify_api_audit(path, offset, scan, reviewer):
    counts = {"TokenReview": 0, "TokenRequest": 0, "RequestResponse": 0}
    inode, previous_size = offset
    with path.open("rb") as stream:
        stat = os.fstat(stream.fileno())
        if stat.st_ino != inode or stat.st_size < previous_size:
            raise EvidenceUnavailable(
                "API audit file rotated during the qualification window"
            )
        stream.seek(previous_size)
        for line in stream:
            if not line.endswith(b"\n"):
                break
            require(
                not scan.bytes(line),
                "application canary or workload JWT found in API audit",
            )
            event = json.loads(line)
            require(
                not scan.tree(event),
                "encoded application canary or workload JWT found in API audit",
            )
            reference = event.get("objectRef", {})
            resource = reference.get("resource")
            identity = event.get("user", {}).get("username")
            if resource == "secrets" and identity in (DRIVER_IDENTITY, reviewer):
                require(
                    event.get("verb") not in MUTATIONS,
                    "driver or reviewer attempted a native Secret write",
                )
            token_review = (
                resource == "tokenreviews"
                and reference.get("apiGroup") == "authentication.k8s.io"
            )
            token_request = (
                resource == "serviceaccounts"
                and reference.get("subresource") == "token"
            )
            if token_review or token_request:
                require(
                    event.get("level") in {"None", "Metadata"}
                    and not any(
                        key in event for key in ("requestObject", "responseObject")
                    ),
                    "Kubernetes audit kept a token body",
                )
                if token_request or identity == reviewer:
                    counts["TokenReview" if token_review else "TokenRequest"] += 1
            elif (
                event.get("level") == "RequestResponse"
                and event.get("verb") in MUTATIONS
            ):
                counts["RequestResponse"] += 1
    if not all(counts.values()):
        raise EvidenceUnavailable(
            "audit lacks reviewer TokenReview, TokenRequest, or catch-all evidence"
        )
    return counts


def scan_node_paths(paths, scan):
    if not paths:
        raise EvidenceUnavailable("node state and log paths were not supplied")
    checked = 0
    for top in paths:
        if not top.exists():
            raise EvidenceUnavailable("one requested node evidence path is unavailable")
        for file in ([top] if top.is_file() else top.rglob("*")):
            if file.is_file() and not file.is_symlink():
                checked += 1
                require(
                    not scan.bytes(os.fsencode(file)),
                    "application canary or JWT found in a node pathname",
                )
                with file.open("rb") as stream:
                    overlap = b""
                    while chunk := stream.read(1 << 20):
                        require(
                            not scan.bytes(overlap + chunk),
                            "application canary or JWT found in a node file",
                        )
                        overlap = chunk[-16_384:]
    require(checked > 0, "no node files were scanned")
    return checked


def scan_journal_units(units, since, scan):
    if not units:
        raise EvidenceUnavailable("journal unit capture was not supplied")
    counts = {}
    for unit in dict.fromkeys(units):
        entries = run(
            ["journalctl", "--boot", "--since", f"@{since}", "--no-pager", "-o", "json", f"--unit={unit}"],
            "fixture journal capture",
        ).stdout.splitlines()
        if not entries:
            raise EvidenceUnavailable("a selected journal unit did not emit captured entries")
        for entry in entries:
            require(
                not scan.bytes(entry) and not scan.tree(json.loads(entry)),
                "application canary or workload JWT found in the system journal",
            )
        counts[unit] = len(entries)
    return counts


def verify_dump_limits(pids):
    if not pids:
        raise EvidenceUnavailable(
            "fixture Agent, driver, and Core process IDs were not supplied"
        )
    for pid in pids:
        limits = Path(f"/proc/{pid}/limits").read_text()
        limit = re.search(r"^Max core file size\s+(\S+)\s+(\S+)", limits, re.MULTILINE)
        require(
            limit and limit.groups() == ("0", "0"),
            "fixture process can create a core dump",
        )
    return {"checked_processes": len(pids)}


def verify_swap(pids):
    if not Path("/proc/swaps").read_text().splitlines()[1:]:
        return "host has no active swap"
    if not pids:
        raise EvidenceUnavailable(
            "host swap is active and fixture process isolation is unverified"
        )
    cgroup_root = Path("/sys/fs/cgroup")
    for pid in pids:
        group = next(
            line[3:]
            for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines()
            if line.startswith("0::")
        )
        location = cgroup_root / group.lstrip("/")
        levels = [location, *location.parents]
        no_swap = any(
            (level / "memory.swap.max").is_file()
            and (level / "memory.swap.max").read_text().strip() == "0"
            and (level / "memory.swap.current").read_text().strip() == "0"
            for level in levels
            if level.is_relative_to(cgroup_root)
        )
        if not no_swap:
            raise EvidenceUnavailable(
                "host swap is active and a fixture process can use it"
            )
    return {"checked_processes": len(pids), "effective_swap_limit": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable", required=True, choices=["confirmed"])
    for name in (
        "kubeconfig",
        "context",
        "node",
        "kubelet-root",
        "k0s-version",
        "secrethub-revision",
    ):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--owner-socket", type=Path, required=True)
    parser.add_argument("--namespace", default="secrethub-demo")
    parser.add_argument("--service-account", default="secrethub-example")
    parser.add_argument("--spc", default="secrethub-example")
    parser.add_argument("--path", default="apps.kubernetes.demo")
    parser.add_argument("--reviewer-identity", default="secrethub-reviewer")
    parser.add_argument("--reviewer-outage", action="store_true",
                        help="temporarily suspend and restore the dedicated disposable reviewer grant")
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--sample-interval", type=float, default=1)
    parser.add_argument("--audit-log", type=Path)
    parser.add_argument("--persistent-path", type=Path, action="append", default=[])
    parser.add_argument("--journal-unit", action="append", default=[])
    parser.add_argument("--journal-since", type=int,
                        help="fixture startup Unix timestamp to include service startup and the full run")
    parser.add_argument("--node-process", type=int, action="append", default=[])
    parser.add_argument("--snapshot-command", type=Path)
    parser.add_argument("--etcd-decoder", type=Path)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 3600 or not 0.1 <= args.sample_interval <= 30:
        parser.error("observation timing outside supported range")
    if args.node_process and (
        len(set(args.node_process)) < 3 or min(args.node_process) <= 0
    ):
        parser.error(
            "provide distinct positive process IDs for Agent, driver, and Core"
        )
    cluster = Cluster(args)
    report = {"gates": {}}

    def gate(name, fn):
        try:
            evidence = fn()
        except EvidenceUnavailable as error:
            report["gates"][name] = ["BLOCKED", str(error)]
        except EvidenceError as error:
            report["gates"][name] = ["FAIL", str(error)]
        except (OSError, ValueError, KeyError, StopIteration):
            report["gates"][name] = [
                "BLOCKED",
                "fixture observation format or resource unavailable",
            ]
        else:
            report["gates"][name] = ["PASS", evidence]

    gate("topology", cluster.topology)
    if report["gates"]["topology"][0] != "PASS":
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1

    audit_offset = None
    if args.audit_log:
        try:
            stat = args.audit_log.stat()
            audit_offset = (stat.st_ino, stat.st_size)
        except OSError:
            pass

    started_at = int(time.time())
    journal_since = started_at if args.journal_since is None else args.journal_since
    if not 0 <= journal_since <= started_at:
        parser.error("journal start must precede qualification and be a Unix timestamp")
    original, first, second, recreated = (canary_data() for _ in range(4))
    generations = [original, first, second, recreated]
    recovery_generation = None
    if args.reviewer_outage:
        recovery_generation = canary_data()
        generations.append(recovery_generation)
    scan = CanaryScan(generations)
    pod = "secrethub-qualify-" + secrets.token_hex(5)
    published = False
    created = False
    current_version = None
    pod_uid = None
    version_before = None
    version_after = None
    recreated_version = None
    winning_generation = None
    rotation_started = None

    def create_source(generation):
        nonlocal published, current_version
        initial = request(
            args.owner_socket, "secret_put", path=args.path, data=generation
        )
        require(
            initial.get("status") == "ok"
            and initial["data"].get("status") == "created",
            "owner socket did not confirm source creation",
        )
        published = True
        current_version = initial["data"]["version"]
        require(current_version == 1, "owner socket did not confirm new source version 1")
        return {"confirmed_version": current_version}

    def publish_source():
        previous = request(args.owner_socket, "get_secret", path=args.path)
        require(
            previous.get("status") == "error"
            and previous.get("error", {}).get("code") == "FORBIDDEN",
            "the disposable source was already present or the owner socket is unavailable",
        )
        return create_source(original)

    def observe_initial_mount():
        nonlocal created, pod_uid, version_before
        pod_uid = cluster.create_pod(pod)
        created = True
        cluster.wait_snapshot(pod, original)
        version_before = verify_generation(
            cluster.wait_version(pod, pod_uid), current_version
        )
        return version_before

    def publish_rotation():
        nonlocal winning_generation, rotation_started, current_version
        rotation_started = time.monotonic()
        winning_generation = verify_cas(args, original, first, second, current_version)
        current_version += 1
        return "one positive-version winner and same-value unchanged"

    def observe_rotation():
        nonlocal version_after
        with cluster.rotation_reader(pod, original, first, second) as reader:
            reader.wait_for(original, timeout=min(args.timeout, 30))
            gate("publication_cas", publish_rotation)
            if winning_generation is None:
                raise EvidenceUnavailable("confirmed CAS rotation unavailable")
            first_rotated_read = reader.wait_for(winning_generation, timeout=args.timeout)
            require(
                first_rotated_read >= rotation_started,
                "mounted bundle changed before the CAS rotation",
            )
            observed_version = verify_generation(
                cluster.wait_version(pod, pod_uid, previous=version_before),
                current_version,
                previous=version_before,
            )
        samples = reader.evidence(winning_generation)
        version_after = observed_version
        return {
            "previous_version": version_before,
            "current_version": version_after,
            "observed_seconds": round(first_rotated_read - rotation_started, 2),
            **samples,
        }

    def observe_recreation():
        nonlocal created, published, current_version, pod_uid, recreated_version
        cluster.delete_pod(pod, wait=True)
        created = False
        delete_version = current_version
        # An ambiguous delete requires read-back. The finalizer must not retry it.
        published, current_version = False, None
        cleanup_source(args, delete_version)
        create_source(recreated)
        recreated_uid = cluster.create_pod(pod)
        created = True
        require(recreated_uid != pod_uid, "recreated Pod has the original UID")
        cluster.wait_snapshot(pod, recreated)
        recreated_version = verify_generation(
            cluster.wait_version(pod, recreated_uid), current_version, previous=version_after
        )
        pod_uid = recreated_uid
        return {"previous_version": version_after, "recreated_version": recreated_version}

    def reviewer_outage():
        nonlocal current_version
        fresh_pod = pod + "-review"
        fresh_uid = None
        try:
            with suspend_reviewer(cluster, args.reviewer_identity):
                deadline = time.monotonic() + min(args.timeout, 30)
                while time.monotonic() < deadline:
                    allowed = cluster.command(
                        "auth", "can-i", "create", "tokenreviews.authentication.k8s.io",
                        "--as", args.reviewer_identity, statuses=(0, 1),
                    )
                    if allowed.returncode == 1 and allowed.stdout.strip() == b"no":
                        break
                    time.sleep(args.sample_interval)
                else:
                    raise EvidenceError("fixture reviewer still has TokenReview permission")

                old_version = current_version
                current_version = None  # An unconfirmed mutation needs explicit reconciliation.
                updated = request(args.owner_socket, "secret_put", path=args.path,
                                  data=recovery_generation, expected_version=old_version)
                require(updated.get("status") == "ok" and updated.get("data") == {
                    "status": "updated", "path": args.path, "version": old_version + 1,
                }, "owner did not confirm the generation published during the reviewer outage")
                current_version = old_version + 1
                since = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                fresh_uid = cluster.create_pod(fresh_pod)
                samples = observe_reviewer_denial(
                    cluster, pod, pod_uid, fresh_pod, fresh_uid, recreated, recreated_version, since
                )
            cluster.wait_snapshot(pod, recovery_generation, recreated)
            recovered = verify_generation(
                cluster.wait_version(pod, pod_uid, previous=recreated_version),
                current_version, previous=recreated_version,
            )
            cluster.wait_snapshot(fresh_pod, recovery_generation)
            require(cluster.wait_version(fresh_pod, fresh_uid) == recovered,
                    "new and previously mounted Pods did not recover to the same generation")
            return {"retained_version": recreated_version, "restored_version": recovered,
                    "retained_samples": samples, "provider_reason": "reviewer_unauthorized"}
        finally:
            if fresh_uid is not None:
                cluster.delete_pod(fresh_pod)

    try:
        gate("publication", publish_source)
        if published:
            gate("initial_mount", observe_initial_mount)
            if version_before:
                gate(
                    "nonroot_read_only_tmpfs",
                    lambda: verify_permissions(cluster, pod, original),
                )
                gate(
                    "initial_unbound_service_account",
                    lambda: cluster.initial_binding_denial(pod + "-denied"),
                )
            else:
                for item in (
                    "nonroot_read_only_tmpfs",
                    "initial_unbound_service_account",
                ):
                    report["gates"][item] = ["BLOCKED", "initial delivery unavailable"]
            if version_before:
                gate("mount_rotation", observe_rotation)
            else:
                report["gates"]["mount_rotation"] = [
                    "BLOCKED",
                    "initial mount unavailable",
                ]
            if "publication_cas" not in report["gates"]:
                gate("publication_cas", publish_rotation)
            if version_after:
                gate("source_and_pod_recreation", observe_recreation)
            else:
                report["gates"]["source_and_pod_recreation"] = [
                    "BLOCKED",
                    "verified rotation unavailable",
                ]
            if args.reviewer_outage:
                if recreated_version:
                    gate("reviewer_outage", reviewer_outage)
                else:
                    report["gates"]["reviewer_outage"] = ["BLOCKED", "no verified mounted snapshot"]
            gate("admission", lambda: cluster.reject_non_reference_inputs(pod))
            gate("native_secret_rbac", cluster.no_secret_rbac)
            gate("api_resource_inventory", lambda: cluster.inspect_resources(scan))
            if audit_offset is None:
                report["gates"]["api_audit"] = ["BLOCKED", "API audit path unavailable"]
            else:
                gate(
                    "api_audit",
                    lambda: verify_api_audit(
                        args.audit_log, audit_offset, scan, args.reviewer_identity
                    ),
                )
            gate("node_scan", lambda: scan_node_paths(args.persistent_path, scan))
            if args.journal_unit:
                gate(
                    "node_journal",
                    lambda: scan_journal_units(args.journal_unit, journal_since, scan),
                )
            gate("node_swap", lambda: verify_swap(args.node_process))
            gate("node_dump_limits", lambda: verify_dump_limits(args.node_process))
            gate("decoded_etcd_snapshot", lambda: scan_snapshot(args, scan))
    finally:
        if created:
            gate(
                "fixture_pod_cleanup",
                lambda: cluster.delete_pod(pod),
            )
        if published and current_version:
            gate(
                "fixture_source_cleanup", lambda: cleanup_source(args, current_version)
            )
        elif published:
            report["gates"]["fixture_source_cleanup"] = [
                "BLOCKED", "source mutation requires explicit owner reconciliation"
            ]

    print(json.dumps(report, indent=2, sort_keys=True))
    return int(any(status != "PASS" for status, _ in report["gates"].values()))


def scan_snapshot(args, scan):
    if not args.snapshot_command or not args.etcd_decoder:
        raise EvidenceUnavailable(
            "snapshot capture and Kubernetes storage decoder were not supplied"
        )
    with tempfile.TemporaryDirectory(
        prefix="secrethub-csi-snapshot-", dir="/dev/shm"
    ) as root:
        try:
            captured = run(
                [args.snapshot_command.resolve(), root],
                "decoded snapshot prerequisite",
                timeout=120,
            ).stdout
            require(
                len(captured) <= 128 << 20,
                "etcd range capture too large for qualification",
            )
            decoded = run(
                [args.etcd_decoder.resolve()],
                "Kubernetes storage decoder",
                input_data=captured,
                timeout=120,
            ).stdout
        except EvidenceError:
            raise EvidenceUnavailable(
                "snapshot capture or decoded Kubernetes storage unavailable"
            ) from None
        count = 0
        for line in decoded.splitlines():
            count += 1
            require(
                not scan.bytes(line) and not scan.tree(json.loads(line)),
                "application canary or workload JWT found in decoded Kubernetes storage",
            )
        require(count > 0, "decoded snapshot inventory is empty")
        return count


def cleanup_source(args, version):
    result = request(
        args.owner_socket, "secret_delete", path=args.path, expected_version=version
    )
    require(
        result.get("status") == "ok" and result["data"].get("status") == "deleted",
        "fixture source cleanup refused or unconfirmed",
    )
    return "deleted"


if __name__ == "__main__":
    raise SystemExit(main())
