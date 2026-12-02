import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

import qualify


class ReviewerOutageTest(unittest.TestCase):
    def setUp(self):
        self.identity = "fixture-reviewer"
        self.subjects = [
            {"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": self.identity}
        ]
        self.binding = {
            "metadata": {"uid": "binding-uid", "resourceVersion": "4"},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": self.identity,
            },
            "subjects": self.subjects.copy(),
        }
        self.cluster = Mock()
        self.cluster.json.side_effect = lambda *args: copy.deepcopy(self.binding)
        self.cluster.command.side_effect = self.patch_binding

    def patch_binding(self, *args, **opts):
        patch = json.loads(opts["input_data"])
        self.assertEqual(patch[:2], [
            {"op": "test", "path": "/metadata/uid", "value": self.binding["metadata"]["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion",
             "value": self.binding["metadata"]["resourceVersion"]},
        ])
        self.assertEqual(patch[2]["path"], "/subjects")
        self.binding["subjects"] = patch[2]["value"]
        if not self.binding["subjects"]:
            del self.binding["subjects"]  # Kubernetes omits empty lists on readback.
            self.binding["metadata"]["annotations"] = patch[3]["value"]
        else:
            self.assertEqual(patch[3]["op"], "remove")
            del self.binding["metadata"]["annotations"]["secrethub.dev/qualification-outage"]
        self.binding["metadata"]["resourceVersion"] = str(
            1 + int(self.binding["metadata"]["resourceVersion"])
        )
        return SimpleNamespace(stdout=json.dumps(self.binding).encode())

    def test_restores_only_the_fixture_reviewer_even_if_observation_fails(self):
        with self.assertRaisesRegex(RuntimeError, "failed observation"):
            with qualify.suspend_reviewer(self.cluster, self.identity):
                self.assertNotIn("subjects", self.binding)
                raise RuntimeError("failed observation")
        self.assertEqual(self.binding["subjects"], self.subjects)
        self.assertEqual(self.cluster.command.call_count, 2)

    def test_refuses_shared_or_concurrently_changed_grants(self):
        self.binding["subjects"].append({"kind": "User", "name": "another-user"})
        with self.assertRaises(qualify.EvidenceError):
            with qualify.suspend_reviewer(self.cluster, self.identity):
                self.fail("shared binding changed")
        self.cluster.command.assert_not_called()
        self.binding["subjects"] = self.subjects.copy()
        with self.assertRaises(qualify.EvidenceError):
            with qualify.suspend_reviewer(self.cluster, self.identity):
                self.binding["subjects"] = [{"kind": "User", "name": "new-operator-grant"}]
                self.binding["metadata"]["resourceVersion"] = "9"
        self.assertEqual(self.cluster.command.call_count, 1)
        self.assertEqual(self.binding["subjects"][0]["name"], "new-operator-grant")

    def test_ambiguous_suspension_response_restores_only_the_marked_grant(self):
        calls = 0

        def lose_first_response(*args, **kwargs):
            nonlocal calls
            result = self.patch_binding(*args, **kwargs)
            calls += 1
            if calls == 1:
                raise qualify.EvidenceUnavailable("fixture API response unavailable")
            return result

        self.cluster.command.side_effect = lose_first_response
        with self.assertRaises(qualify.EvidenceUnavailable):
            with qualify.suspend_reviewer(self.cluster, self.identity):
                self.fail("unconfirmed suspension was used for the experiment")
        self.assertEqual(self.binding["subjects"], self.subjects)
        self.assertEqual(calls, 2)

    def test_masked_failure_must_belong_to_the_existing_pods_remount(self):
        signature = 'err="rpc error: code = PermissionDenied desc = reviewer_unauthorized"'
        other = f'{signature} pod="demo/other" isRemountRequest=true'
        initial = f'{signature} pod="demo/old" isRemountRequest=false'
        different_error = 'err="core_unavailable" pod="demo/old" isRemountRequest=true'
        masked = f'{signature} pod="demo/old" isRemountRequest=true'
        self.assertFalse(qualify.reviewer_remount_denied(
            "\n".join([other, initial, different_error]).encode(), "demo", "old"
        ))
        self.assertTrue(qualify.reviewer_remount_denied(masked.encode(), "demo", "old"))

    def test_retention_requires_old_bytes_and_both_pod_outcomes(self):
        c = Mock()
        c.args = SimpleNamespace(namespace="demo", node="node", timeout=10, sample_interval=0)
        c.ns = ["-n", "demo"]
        driver = {"metadata": {"name": "driver", "ownerReferences": [
            {"kind": "DaemonSet", "name": qualify.DRIVER_NAME}
        ]}}
        event = {"reason": "FailedMount", "message": "rpc error: reviewer_unauthorized"}
        c.json.side_effect = [
            {"items": [driver]}, {"items": [event]}, {"status": {"phase": "Pending"}},
        ]
        c.command.return_value.stdout = (
            b'err="rpc error: code = Unavailable desc = reviewer_unauthorized" '
            b'pod="demo/old" isRemountRequest=true'
        )
        previous = {"field": "original-fixture-value"}
        c.read.return_value = qualify.canonical(previous)
        c.version.side_effect = ["v1:r2", None]
        self.assertEqual(qualify.observe_reviewer_denial(
            c, "old", "old-uid", "new", "new-uid", previous, "v1:r2", "timestamp"
        ), 1)
        c.json.side_effect = [{"items": [driver]}]
        c.read.return_value = b"unexpected-fixture-value"
        with self.assertRaisesRegex(qualify.EvidenceError, "changed the mounted bundle"):
            qualify.observe_reviewer_denial(
                c, "old", "old-uid", "new", "new-uid", previous, "v1:r2", "timestamp"
            )
