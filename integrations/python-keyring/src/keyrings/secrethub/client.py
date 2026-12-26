"""Minimal stdlib-only client for the SecretHub Agent local socket protocol.

One AF_UNIX stream connection is opened per request. Requests and responses
are single newline-terminated JSON documents. Secret values are never placed
in exception messages.
"""

import json
import os
import socket
import time
import uuid

DEFAULT_SOCKET_PATH = "/var/run/secrethub/agent.sock"
SOCKET_ENV = "SECRET_HUB_AGENT_SOCKET_PATH"
# Leave time for the Agent's 10-second Core deadline and terminal audit/reply.
DEFAULT_TIMEOUT = 15.0
MAX_FRAME = 65536
MUTATION_STATUSES = {
    "credential_put": ("created", "updated", "unchanged"),
    "credential_delete": ("deleted", "disabled", "absent", "unchanged"),
}


class AgentUnavailable(Exception):
    """The Agent socket could not be reached or did not answer in time."""


class AgentError(Exception):
    """An Agent error code, or UNCONFIRMED when a mutation reply was lost."""

    def __init__(self, code):
        self.code = str(code)
        super().__init__(self.code)


class ProtocolError(AgentError):
    """The Agent response violated the local protocol."""

    def __init__(self):
        super().__init__("PROTOCOL_ERROR")


def resolve_socket_path(socket_path=None):
    if socket_path:
        return socket_path
    return os.environ.get(SOCKET_ENV) or DEFAULT_SOCKET_PATH


class AgentClient:
    def __init__(self, socket_path=None, timeout=DEFAULT_TIMEOUT):
        self.socket_path = socket_path
        self.timeout = timeout

    def request(self, action, params):
        request_id = str(uuid.uuid4())
        mutation = action in MUTATION_STATUSES
        try:
            frame = (
                json.dumps(
                    {"request_id": request_id, "action": action, "params": params},
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeError):
            raise AgentError("INVALID_REQUEST") from None
        if len(frame) > MAX_FRAME:
            raise AgentError("INVALID_REQUEST")

        raw = self._exchange(
            resolve_socket_path(self.socket_path), frame, mutation=mutation
        )

        try:
            response = json.loads(raw.decode("utf-8"))
            if not isinstance(response, dict) or response.get("request_id") != request_id:
                raise ProtocolError()

            status = response.get("status")
            if status == "ok":
                data = response.get("data")
                if not isinstance(data, dict):
                    raise ProtocolError()
                if mutation and data.get("status") not in MUTATION_STATUSES[action]:
                    raise ProtocolError()
                return data
            if status != "error":
                raise ProtocolError()
            error = response.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            if not isinstance(code, str) or not code:
                raise ProtocolError()
        except (UnicodeDecodeError, ValueError, ProtocolError):
            if mutation:
                raise AgentError("UNCONFIRMED") from None
            raise ProtocolError() from None

        # A valid correlated error is a confirmed reply, not a transport loss.
        raise AgentError(code)

    def _exchange(self, path, frame, *, mutation=False):
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError:
            raise AgentUnavailable("SecretHub Agent socket unavailable") from None
        dispatched = False
        deadline = time.monotonic() + self.timeout
        try:
            self._set_timeout(sock, deadline)
            sock.connect(path)
            self._set_timeout(sock, deadline)
            # sendall can fail after a partial send, so it is already ambiguous.
            dispatched = True
            sock.sendall(frame)
            return self._read_line(sock, deadline)
        except (OSError, socket.timeout):
            if mutation and dispatched:
                raise AgentError("UNCONFIRMED") from None
            raise AgentUnavailable(
                "SecretHub Agent unavailable at " + str(path)
            ) from None
        except AgentError:
            # EOF, an incomplete frame or a frame-limit error is not an answer.
            if mutation and dispatched:
                raise AgentError("UNCONFIRMED") from None
            raise
        finally:
            sock.close()

    @staticmethod
    def _set_timeout(sock, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout()
        sock.settimeout(remaining)

    @classmethod
    def _read_line(cls, sock, deadline):
        buf = bytearray()
        while True:
            cls._set_timeout(sock, deadline)
            chunk = sock.recv(4096)
            if not chunk:
                raise ProtocolError()
            newline = chunk.find(b"\n")
            if newline >= 0:
                buf += chunk[:newline]
                if len(buf) + 1 > MAX_FRAME:
                    raise AgentError("RESPONSE_TOO_LARGE")
                return bytes(buf)
            buf += chunk
            if len(buf) >= MAX_FRAME:
                raise AgentError("RESPONSE_TOO_LARGE")
