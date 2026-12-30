#!/usr/bin/env python3
"""Exercise the normal interactive sign-in command against the loopback Proton fixture."""

import fcntl
import json
import os
import pathlib
import pty
import select
import stat
import subprocess
import sys
import tempfile
import termios
import time
import urllib.request


def sign_in(binary, env, state, expect_code):
    master, slave = pty.openpty()

    def terminal():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    child = subprocess.Popen([binary, "login"], env=env, stdin=slave, stdout=slave,
                             stderr=slave, preexec_fn=terminal)
    os.close(slave)
    remaining = [(b"Proton username:", b"fixture-user\n"),
                 (b"Proton password:", b"fixture-password\n")]
    if expect_code:
        remaining.append((b"TOTP code:", b"765432\n"))
    output = bytearray()
    try:
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if not select.select([master], [], [], 0.1)[0]:
                continue
            try:
                output.extend(os.read(master, 8192))
            except OSError:
                break
            if remaining and remaining[0][0] in output:
                prompt, answer = remaining.pop(0)
                if prompt == b"TOTP code:" and state.exists():
                    raise RuntimeError("The session was saved before the second factor")
                os.write(master, answer)
        status = child.wait(timeout=2)
        if remaining:
            transcript = output.decode(errors="replace").replace("fixture-password", "[password]").replace("765432", "[code]")
            raise RuntimeError(f"Sign-in skipped an expected prompt: {transcript}")
        return status, output.decode(errors="replace")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        os.close(master)


def main():
    binary, fixture, modulus = (str(pathlib.Path(arg).resolve()) for arg in sys.argv[1:])
    for mode in ("password", "totp", "bad-proof"):
        with tempfile.TemporaryDirectory() as work, subprocess.Popen(
            [fixture, modulus, mode], stdout=subprocess.PIPE, text=True,
        ) as upstream:
            try:
                endpoint = upstream.stdout.readline().strip()
                if not endpoint.startswith("http://127.0.0.1:"):
                    raise RuntimeError("The fixture failed to bind on loopback")
                administrator = pathlib.Path(work, "admin-token")
                administrator.write_text("fixture-admin-token-with-at-least-32-characters")
                administrator.chmod(0o600)
                env = {
                    "ENVIRONMENT": "local",
                    "STATE_DIR": work,
                    "PROTON_API_URL": endpoint,
                    "PROTONPACK_SERVER": "true",
                    "PROTONPACK_TUNNEL": "false",
                    "PROTONPACK_ADMIN_TOKEN_FILE": str(administrator),
                }
                state = pathlib.Path(work, "session.json")
                status, output = sign_in(binary, env, state, mode == "totp")
                if mode == "bad-proof":
                    assert status == 1 and not state.exists() and "server proof does not match" in output
                else:
                    assert status == 0 and json.loads(state.read_text())["uid"] == "fixture-session"
                    assert stat.S_IMODE(state.stat().st_mode) == 0o600
                if mode == "totp":
                    with urllib.request.urlopen(f"{endpoint}/fixture/totp", timeout=2) as response:
                        assert response.status == 204
                print(f"Interactive sign-in: {mode} passed")
            finally:
                upstream.terminate()
                upstream.wait(timeout=5)


if __name__ == "__main__":
    main()
