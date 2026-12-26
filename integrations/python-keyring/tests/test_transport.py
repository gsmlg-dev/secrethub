"""Mutation outcomes through the public keyring API and real local sockets."""

import json
import os
import socket
import tempfile
import threading
from types import SimpleNamespace

import keyring
import pytest
from keyring.errors import KeyringError, PasswordDeleteError, PasswordSetError

from keyrings.secrethub import SecretHubKeyring
from keyrings.secrethub import client as client_module


class ReplyAgent:
    def __init__(self, reply):
        self.directory = tempfile.TemporaryDirectory(prefix="shk-outcome-")
        self.path = os.path.join(self.directory.name, "agent.sock")
        self.requests = []
        self.errors = []
        self.release = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(1)
        self.listener.settimeout(2)
        self.thread = threading.Thread(target=self._serve, args=(reply,), daemon=True)
        self.thread.start()

    def _serve(self, reply):
        try:
            connection, _ = self.listener.accept()
            with connection:
                connection.settimeout(2)
                raw = b""
                while b"\n" not in raw:
                    chunk = connection.recv(4096)
                    if not chunk:
                        raise AssertionError("client closed before sending its request")
                    raw += chunk
                request = json.loads(raw.split(b"\n", 1)[0])
                self.requests.append(request)
                reply(connection, request, self.release)
        except (BrokenPipeError, ConnectionResetError):
            # Expected when a bounded client refuses a late or oversized reply.
            pass
        except Exception as exc:
            self.errors.append(exc)

    def close(self):
        self.release.set()
        self.thread.join(timeout=3)
        self.listener.close()
        self.directory.cleanup()
        assert not self.thread.is_alive()
        assert not self.errors


@pytest.fixture(autouse=True)
def restore_backend():
    previous = keyring.get_keyring()
    yield
    keyring.set_keyring(previous)


@pytest.fixture
def select_reply():
    agents = []

    def select(reply, timeout=0.2):
        agent = ReplyAgent(reply)
        agents.append(agent)
        keyring.set_keyring(SecretHubKeyring(socket_path=agent.path, timeout=timeout))
        return agent

    yield select
    for agent in agents:
        agent.close()


def mutate(action):
    if action == "credential_put":
        keyring.set_password("transport-fixture", "alice", "test-only-value")
    else:
        keyring.delete_password("transport-fixture", "alice")


def success(request):
    status = "created" if request["action"] == "credential_put" else "deleted"
    return {"request_id": request["request_id"], "status": "ok", "data": {"status": status}}


def faulty_reply(mode):
    def reply(connection, request, release):
        if mode == "eof":
            return
        if mode == "timeout":
            release.wait(timeout=2)
            return
        raw = {
            "malformed": b"not-json\n",
            "invalid_utf8": b"\xff\n",
            "incomplete": b'{"status":"ok"',
            "oversized": b"x" * (client_module.MAX_FRAME + 1) + b"\n",
        }.get(mode)
        if raw is not None:
            connection.sendall(raw)
            return
        response = success(request)
        if mode == "mismatched_id":
            response["request_id"] = "another-request"
        elif mode == "invalid_data":
            response["data"] = "test-only-value"
        elif mode == "missing_status":
            response["data"] = {}
        elif mode == "invalid_status":
            response["data"]["status"] = "unexpected"
        elif mode == "invalid_error":
            response = {"request_id": request["request_id"], "status": "error", "error": {}}
        connection.sendall((json.dumps(response) + "\n").encode())

    return reply


@pytest.mark.parametrize("action, error_type", [
    ("credential_put", PasswordSetError),
    ("credential_delete", PasswordDeleteError),
])
@pytest.mark.parametrize("mode", [
    "eof", "timeout", "malformed", "invalid_utf8", "incomplete", "oversized",
    "mismatched_id", "invalid_data", "missing_status", "invalid_status", "invalid_error",
])
def test_missing_mutation_reply_is_unconfirmed(select_reply, action, error_type, mode):
    agent = select_reply(faulty_reply(mode), timeout=0.05)
    with pytest.raises(error_type, match="^UNCONFIRMED$") as exc_info:
        mutate(action)
    assert len(agent.requests) == 1
    assert agent.requests[0]["action"] == action
    assert "test-only-value" not in repr(exc_info.value)


@pytest.mark.parametrize("action, error_type", [
    ("credential_put", PasswordSetError),
    ("credential_delete", PasswordDeleteError),
])
def test_missing_socket_is_a_pre_dispatch_failure(action, error_type):
    with tempfile.TemporaryDirectory(prefix="shk-absent-") as directory:
        keyring.set_keyring(SecretHubKeyring(socket_path=os.path.join(directory, "absent.sock")))
        with pytest.raises(error_type, match="^AGENT_UNAVAILABLE$"):
            mutate(action)


@pytest.mark.parametrize("action, error_type", [
    ("credential_put", PasswordSetError),
    ("credential_delete", PasswordDeleteError),
])
def test_partial_send_failure_is_unconfirmed_without_retry(monkeypatch, action, error_type):
    sockets = []

    class FailingSocket:
        closed = False

        def __init__(self, *_):
            sockets.append(self)

        def settimeout(self, _timeout):
            pass

        def connect(self, _path):
            pass

        def sendall(self, frame):
            self.sent_prefix = frame[:20]
            raise ConnectionResetError()

        def close(self):
            self.closed = True

    monkeypatch.setattr(client_module, "socket", SimpleNamespace(
        socket=FailingSocket, AF_UNIX=socket.AF_UNIX, SOCK_STREAM=socket.SOCK_STREAM,
        timeout=socket.timeout,
    ))
    keyring.set_keyring(SecretHubKeyring())
    with pytest.raises(error_type, match="^UNCONFIRMED$"):
        mutate(action)
    assert len(sockets) == 1
    assert sockets[0].sent_prefix
    assert sockets[0].closed


@pytest.mark.parametrize("action, error_type", [
    ("credential_put", PasswordSetError),
    ("credential_delete", PasswordDeleteError),
])
def test_confirmed_rejection_is_not_unconfirmed(select_reply, action, error_type):
    def reply(connection, request, _release):
        response = {"request_id": request["request_id"], "status": "error",
                    "error": {"code": "FORBIDDEN"}}
        connection.sendall((json.dumps(response) + "\n").encode())

    agent = select_reply(reply)
    with pytest.raises(error_type, match="^FORBIDDEN$"):
        mutate(action)
    assert len(agent.requests) == 1


def test_partial_reply_does_not_extend_the_request_deadline(select_reply):
    def reply(connection, request, release):
        frame = (json.dumps(success(request)) + "\n").encode()
        # Every individual recv has data within 50 ms; the whole reply does not.
        for offset in range(0, len(frame), 10):
            if release.wait(timeout=0.015):
                return
            connection.sendall(frame[offset:offset + 10])

    select_reply(reply, timeout=0.05)
    with pytest.raises(PasswordSetError, match="^UNCONFIRMED$"):
        mutate("credential_put")


def test_a_lost_lookup_is_never_classified_as_an_unconfirmed_write(select_reply):
    select_reply(faulty_reply("eof"))
    with pytest.raises(KeyringError, match="^PROTOCOL_ERROR$"):
        keyring.get_password("transport-fixture", "alice")


def test_oversized_request_is_rejected_before_connecting(monkeypatch):
    def no_socket(*_args):
        pytest.fail("an invalid request must not be dispatched")

    monkeypatch.setattr(client_module.socket, "socket", no_socket)
    keyring.set_keyring(SecretHubKeyring())
    with pytest.raises(PasswordSetError, match="^INVALID_REQUEST$"):
        keyring.set_password("transport-fixture", "alice", "x" * client_module.MAX_FRAME)
