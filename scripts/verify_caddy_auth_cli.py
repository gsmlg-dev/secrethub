"""Exercise the Unix Agent launcher without printing credentials or verifiers."""

import base64
import hashlib
import json
import os
import pty
import secrets
import subprocess
import sys


def check(executable, mode):
    args = [executable, "caddy", "auth-document", "--mode", mode, "--username", "reader"]
    master, slave = pty.openpty()
    try:
        for streams in ({"stdin": slave}, {"stdout": slave, "input": b"fixture\n"}):
            result = subprocess.run(
                args, stderr=subprocess.PIPE, timeout=10, **{"stdout": subprocess.PIPE, **streams}
            )
            if result.returncode != 2 or result.stdout:
                raise RuntimeError("authentication documents require redirected input and output")
    finally:
        os.close(slave)
        os.close(master)

    password = (secrets.token_urlsafe(28) + ":雪").encode()
    result = subprocess.run(args, input=password + b"\n", capture_output=True, timeout=30)
    if result.returncode or password in result.stdout + result.stderr:
        raise RuntimeError("authentication document generation failed")
    document = json.loads(result.stdout)
    if document["version"] != 1 or document["mode"] != mode:
        raise RuntimeError("unexpected authentication document")
    algorithm, iterations, salt, key = document["users"]["reader"].split("$")
    expected = hashlib.pbkdf2_hmac("sha256", password, base64.b64decode(salt), 600000)
    if (algorithm, iterations, base64.b64decode(key)) != ("pbkdf2-sha256", "600000", expected):
        raise RuntimeError("authentication verifier mismatch")


if __name__ == "__main__":
    for auth_mode in ("basic", "proxy"):
        check(sys.argv[1], auth_mode)
