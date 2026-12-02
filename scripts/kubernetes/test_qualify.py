import base64
from contextlib import nullcontext, redirect_stdout
import io
import json
import socketserver
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, Mock, call, patch

import qualify
from qualify import CanaryScan, canary_data, request, workload_jwt


class QualificationTest(unittest.TestCase):
    def test_binary_systemd_message_is_scanned_as_bytes(self):
        secret = "encoded-fixture-value"
        message = list(b"non-UTF8 prefix: \xff" + secret.encode())
        record = SimpleNamespace(stdout=json.dumps({"MESSAGE": message}).encode())
        with patch.object(qualify, "run", return_value=record):
            with self.assertRaisesRegex(qualify.EvidenceError, "system journal"):
                qualify.scan_journal_units(["fixture"], 120, CanaryScan([{"field": secret}]))

    def test_journal_scan_requires_each_selected_unit_to_be_observable(self):
        entries = json.dumps({"MESSAGE": "fixture service active"}).encode()
        collector = Mock(side_effect=[
            SimpleNamespace(stdout=entries), SimpleNamespace(stdout=b""),
        ])
        with patch.object(qualify, "run", collector):
            with self.assertRaises(qualify.EvidenceUnavailable):
                qualify.scan_journal_units(["fixture-agent", "fixture-core"], 120, CanaryScan([]))
        self.assertEqual(collector.call_count, 2)
        for invocation, unit in zip(collector.call_args_list, ["fixture-agent", "fixture-core"]):
            self.assertIn("--unit=" + unit, invocation.args[0])
            self.assertIn("--boot", invocation.args[0])
            self.assertIn("@120", invocation.args[0])

    def test_continuous_bundle_reader_observes_both_sides_of_an_atomic_switch(self):
        previous = {"username": "original-user", "password": "original-password"}
        updated = {"username": "updated-user", "password": "updated-password"}
        losing = {"username": "losing-user", "password": "losing-password"}

        with tempfile.TemporaryDirectory() as root:
            current = Path(root, "bundle")
            replacement = Path(root, "next")
            current.write_bytes(qualify.canonical(previous))
            replacement.write_bytes(qualify.canonical(updated))
            arguments = ["sh", "-c", qualify.BUNDLE_READ_LOOP, "bundle", str(current)]
            with qualify.BundleReader(arguments, previous, updated, losing) as reader:
                previous_time = reader.wait_for(previous, timeout=5)
                replacement.replace(current)
                updated_time = reader.wait_for(updated, timeout=5)
                evidence = reader.evidence(updated)

        self.assertGreater(updated_time, previous_time)
        self.assertGreaterEqual(evidence["previous_samples"], 3)
        self.assertGreaterEqual(evidence["rotated_samples"], 3)
        self.assertEqual(
            evidence["complete_samples"],
            evidence["previous_samples"] + evidence["rotated_samples"],
        )
        self.assertNotIn("password", json.dumps(evidence))

    def test_continuous_bundle_reader_rejects_partial_mixed_and_losing_values(self):
        previous = {"username": "original-user", "password": "original-password"}
        updated = {"username": "updated-user", "password": "updated-password"}
        losing = {"username": "losing-user", "password": "losing-password"}
        bad_values = (
            qualify.canonical(updated)[:-1],
            qualify.canonical({"username": "updated-user", "password": "original-password"}),
            qualify.canonical(losing),
        )

        for index, invalid in enumerate(bad_values):
            with self.subTest(kind=index), tempfile.TemporaryDirectory() as root:
                current = Path(root, "bundle")
                replacement = Path(root, "next")
                current.write_bytes(qualify.canonical(previous))
                replacement.write_bytes(invalid)
                arguments = ["sh", "-c", qualify.BUNDLE_READ_LOOP, "bundle", str(current)]
                with qualify.BundleReader(arguments, previous, updated, losing) as reader:
                    reader.wait_for(previous, timeout=5)
                    replacement.replace(current)
                    with self.assertRaises(qualify.EvidenceError) as failure:
                        reader.wait_for(updated, timeout=5)
                    self.assertNotIn("password", str(failure.exception))

    def test_cluster_rotation_reader_keeps_canaries_out_of_the_exec_command(self):
        cluster = qualify.Cluster(
            SimpleNamespace(kubeconfig="disposable", context="test", namespace="demo")
        )
        values = (
            {"password": "source-canary"},
            {"password": "first-canary"},
            {"password": "second-canary"},
        )
        with patch.object(qualify, "BundleReader") as reader:
            cluster.rotation_reader("fixture-pod", *values)

        arguments, *expected = reader.call_args.args
        self.assertEqual(tuple(expected), values)
        self.assertEqual(arguments[-5:], [
            "sh", "-c", qualify.BUNDLE_READ_LOOP, "secrethub-bundle-reader", qualify.FILE,
        ])
        self.assertNotIn("-t", arguments)
        self.assertNotIn("-i", arguments)
        self.assertFalse(any("canary" in arg for arg in arguments))

    def test_mounted_generation_is_bound_to_the_current_pod_uid_and_class(self):
        cluster = qualify.Cluster(
            SimpleNamespace(
                kubeconfig="disposable", context="test", namespace="demo",
                spc="projection", path="apps.fixture",
            )
        )

        def status(uid, version, *, mounted=True, spc="projection", owner_api="v1"):
            return {
                "metadata": {"ownerReferences": [{
                    "apiVersion": owner_api, "kind": "Pod", "name": "same-pod", "uid": uid,
                }]},
                "status": {
                    "podName": "same-pod",
                    "mounted": mounted,
                    "secretProviderClassName": spc,
                    "objects": [{"id": "static:apps.fixture", "version": version}],
                },
            }

        stale = [
            status("old-uid", "v2:r12"),
            status("new-uid", "v2:r12", mounted=False),
            status("new-uid", "v2:r12", spc="another-projection"),
            status("new-uid", "v2:r12", owner_api="example.com/v1"),
        ]
        with patch.object(cluster, "json", return_value={"items": stale}):
            self.assertIsNone(cluster.version("same-pod", "new-uid"))
        current = status("new-uid", "v1:r14")
        with patch.object(cluster, "json", return_value={"items": stale + [current]}):
            self.assertEqual(cluster.version("same-pod", "new-uid"), "v1:r14")
        with patch.object(cluster, "json", return_value={"items": [current, current]}):
            with self.assertRaises(qualify.EvidenceError):
                cluster.version("same-pod", "new-uid")

    def test_recreated_generation_matches_owner_version_and_advances_path_revision(self):
        self.assertEqual(
            qualify.verify_generation("v1:r14", 1, previous="v2:r12"), "v1:r14"
        )
        for invalid in ("v0:r14", "v1:r0", "v2:r14", "v1:r12", "v1:r11"):
            with self.subTest(invalid=invalid), self.assertRaises(qualify.EvidenceError):
                qualify.verify_generation(invalid, 1, previous="v2:r12")

    def run_recreation(self, first_delete=None):
        original, first, second, recreated = ({"password": str(i)} for i in range(4))
        cluster = Mock(spec=qualify.Cluster, ns=["-n", "demo"])
        cluster.topology.return_value = {"k0s": "test"}
        cluster.create_pod.side_effect = ["old-uid", "new-uid"]
        cluster.delete_pod.return_value = "deleted"
        cluster.wait_version.side_effect = ["v1:r10", "v2:r11", "v1:r13"]
        cluster.wait_snapshot.return_value = 1
        reader = Mock()
        reader.wait_for.side_effect = lambda *_args, **_options: qualify.time.monotonic()
        reader.evidence.return_value = {
            "complete_samples": 6, "previous_samples": 3, "rotated_samples": 3,
        }
        cluster.rotation_reader.return_value = nullcontext(reader)
        cluster.initial_binding_denial.return_value = "denied"
        cluster.reject_non_reference_inputs.return_value = "denied"
        cluster.no_secret_rbac.return_value = "no grants"
        cluster.inspect_resources.return_value = 1
        published = {"status": "ok", "data": {"status": "created", "version": 1}}
        deleted = {"status": "ok", "data": {"status": "deleted"}}
        owner = Mock(side_effect=[
            {"status": "error", "error": {"code": "FORBIDDEN"}},
            published, first_delete or deleted, published, deleted,
        ])
        actions = Mock()
        actions.attach_mock(owner, "owner")
        actions.attach_mock(reader, "reader")
        cas = Mock(return_value=first)
        actions.attach_mock(cas, "cas")
        for method in ("create_pod", "delete_pod", "wait_snapshot", "wait_version"):
            actions.attach_mock(getattr(cluster, method), method)
        output = io.StringIO()
        with (
            patch.object(sys, "argv", [
                "qualify.py", "--disposable", "confirmed", "--kubeconfig", "fixture",
                "--context", "test", "--node", "worker", "--kubelet-root", "/fixture/kubelet",
                "--k0s-version", "test", "--secrethub-revision", "test",
                "--owner-socket", "/fixture/agent.sock", "--path", "apps.fixture",
            ]),
            patch.object(qualify, "Cluster", return_value=cluster),
            patch.object(qualify, "canary_data", side_effect=[original, first, second, recreated]),
            patch.object(qualify, "request", owner),
            patch.object(qualify, "verify_cas", cas),
            patch.object(qualify, "verify_permissions", return_value="read only"),
            redirect_stdout(output),
        ):
            qualify.main()

        pod = cluster.create_pod.call_args_list[0].args[0]
        return actions.mock_calls, pod, recreated, json.loads(output.getvalue())["gates"]

    def test_recreation_remounts_fresh_bytes_and_cleans_the_recreated_source_by_cas(self):
        actions, pod, recreated, gates = self.run_recreation()
        self.assertEqual(
            [
                action[0]
                for action in actions
                if action[0] in {"reader.wait_for", "cas", "reader.evidence"}
            ],
            ["reader.wait_for", "cas", "reader.wait_for", "reader.evidence"],
        )
        self.assertEqual(
            actions[-8:],
            [
                call.delete_pod(pod, wait=True),
                call.owner(ANY, "secret_delete", path="apps.fixture", expected_version=2),
                call.owner(ANY, "secret_put", path="apps.fixture", data=recreated),
                call.create_pod(pod),
                call.wait_snapshot(pod, recreated),
                call.wait_version(pod, "new-uid"),
                call.delete_pod(pod),
                call.owner(ANY, "secret_delete", path="apps.fixture", expected_version=1),
            ],
        )
        self.assertEqual(gates["source_and_pod_recreation"], [
            "PASS", {"previous_version": "v2:r11", "recreated_version": "v1:r13"},
        ])

    def test_recreation_does_not_retry_an_unconfirmed_source_delete(self):
        actions, pod, _, gates = self.run_recreation(
            {"status": "error", "error": {"code": "UNCONFIRMED"}}
        )
        self.assertEqual(
            actions[-2:],
            [
                call.delete_pod(pod, wait=True),
                call.owner(ANY, "secret_delete", path="apps.fixture", expected_version=2),
            ],
        )
        self.assertEqual(gates["source_and_pod_recreation"][0], "FAIL")

    def test_detects_canary_in_literal_and_embedded_binary_forms(self):
        data = canary_data()
        scanner = CanaryScan([data])
        value = data["password"].encode()
        encoded = base64.urlsafe_b64encode(b"a" + value + b"b").decode()
        self.assertTrue(scanner.bytes(b"before " + value + b" after"))
        self.assertTrue(scanner.tree({"items": [{"data": {"key": encoded}}]}))
        self.assertFalse(scanner.tree({"metadata": {"name": "canary-free-fixture"}}))

    def test_identifies_only_workload_audience_jwt(self):
        def candidate(audience):
            header = base64.urlsafe_b64encode(b'{"alg":"dummy"}').rstrip(b"=")
            claims = base64.urlsafe_b64encode(
                json.dumps({"aud": [audience]}).encode()
            ).rstrip(b"=")
            return b".".join((header, claims, b"synthetic-signature-for-scanner"))

        self.assertTrue(workload_jwt(candidate("secrethub")))
        self.assertFalse(workload_jwt(candidate("some-other-audience")))

    def test_owner_socket_uses_newline_framing_and_correlated_request(self):
        observed = []

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                body = json.loads(self.rfile.readline())
                observed.append(body)
                response = {
                    "request_id": body["request_id"],
                    "status": "ok",
                    "data": {"status": "created", "version": 1},
                }
                self.wfile.write(json.dumps(response).encode() + b"\n")

        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "agent.sock")
            with socketserver.UnixStreamServer(str(path), Handler) as server:
                thread = threading.Thread(target=server.handle_request)
                thread.start()
                result = request(
                    path,
                    "secret_put",
                    path="apps.kubernetes.demo",
                    data={"field": "fixture"},
                )
                thread.join(timeout=2)
        self.assertEqual(result["data"]["status"], "created")
        self.assertEqual(observed[0]["action"], "secret_put")
        self.assertEqual(
            observed[0]["params"],
            {"path": "apps.kubernetes.demo", "data": {"field": "fixture"}},
        )


if __name__ == "__main__":
    unittest.main()
