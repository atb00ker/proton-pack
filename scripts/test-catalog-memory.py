#!/usr/bin/env python3
"""Measure broker peak resident memory while fetching a synthetic 15,000-server catalog."""

import argparse
import http.server
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

SERVER_COUNT = 15_000
GROWTH_LIMIT_KIB = 16 * 1024
PUBLIC_KEY = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
ADMIN_TOKEN = "fixture-admin-token-with-at-least-32-characters"


def catalog():
    servers = [
        {
            "Name": f"CH#{index}",
            "ExitCountry": "CH",
            "Tier": 2,
            "Status": 1,
            "Load": 15,
            "Score": index / 100,
            "Servers": [{"EntryIP": "192.0.2.1", "X25519PublicKey": PUBLIC_KEY, "Status": 1}],
        }
        for index in range(SERVER_COUNT)
    ]
    return json.dumps({"Code": 1000, "LogicalServers": servers}, separators=(",", ":")).encode()


class StandIn(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer fixture-access":
            self.send_error(401)
            return
        if self.path == "/vpn/v2":
            value = b'{"Code":1000,"VPN":{"MaxTier":2}}'
        elif self.path.startswith("/vpn/v1/logicals?"):
            value = self.server.catalog
        else:
            self.send_error(404)
            return
        self.reply(value)

    def do_POST(self):
        if self.path != "/vpn/v1/certificate" or self.headers.get("Authorization") != "Bearer fixture-access":
            self.send_error(404)
            return
        self.rfile.read(int(self.headers["Content-Length"]))
        self.reply(b'{"Code":1000,"ExpirationTime":4102444800}')

    def reply(self, value):
        self.send_response(200)
        self.send_header("Content-Length", str(len(value)))
        self.end_headers()
        self.wfile.write(value)

    def log_message(self, *_):
        pass


def call(port, path, token=None, data=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data, headers)
    try:
        with urllib.request.urlopen(request, timeout=1) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def wait_for(predicate, description):
    until = time.monotonic() + 10
    while time.monotonic() < until:
        try:
            if predicate():
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for {description}")


def memory(pid, name):
    status = pathlib.Path(f"/proc/{pid}/status").read_text().splitlines()
    return int(next(row.split()[1] for row in status if row.startswith(name + ":")))


def measure(source, fixture):
    with tempfile.TemporaryDirectory(prefix="protonpack-catalog-") as temporary:
        root = pathlib.Path(temporary)
        (root / "admin-token").write_text(ADMIN_TOKEN)
        (root / "admin-token").chmod(0o600)
        with socket.socket() as vacant:
            vacant.bind(("127.0.0.1", 0))
            port = vacant.getsockname()[1]
        env = {
            "ENVIRONMENT": "production",
            "LOG_LEVEL": "error",
            "HOST": "127.0.0.1",
            "PORT": str(port),
            "STATE_DIR": temporary,
            "PROTONPACK_ADMIN_TOKEN_FILE": str(root / "admin-token"),
            "PROTONPACK_SERVER": "true",
            "PROTONPACK_TUNNEL": "false",
            "PROTON_API_URL": f"http://127.0.0.1:{fixture.server_port}",
        }
        command = [source.binary]
        if source.image:
            command = [
                "docker", "run", "--rm", "--name", root.name, "--network", "host", "--read-only",
                "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{root}:{root}",
            ]
            for name, value in env.items():
                command.extend(("-e", f"{name}={value}"))
            command.append(source.image)
        child_env = {**os.environ, **env} if source.image else env
        broker = subprocess.Popen(command, env=child_env, cwd=root)
        try:
            wait_for(lambda: call(port, "/health")[0] == 200, "the broker")
            status, registration = call(port, "/v1/clients", ADMIN_TOKEN, {
                "name": "router", "publicKey": PUBLIC_KEY,
            })
            if status != 201:
                raise RuntimeError(f"Could not register the fixture client: HTTP {status}")
            client = registration["data"]["token"]
            if call(port, "/v1/countries", client)[0] != 422:
                raise RuntimeError("The fixture must start without a session")
            pid = broker.pid
            if source.image:
                pid = int(subprocess.check_output(["docker", "inspect", "-f", "{{.State.Pid}}", root.name]))
            idle = memory(pid, "VmRSS")
            state = root / "session.tmp"
            state.write_text(json.dumps({
                "uid": "fixture", "accessToken": "fixture-access", "refreshToken": "fixture-refresh",
            }))
            state.chmod(0o600)
            state.rename(root / "session.json")
            wait_for(lambda: call(port, "/v1/countries", client)[0] == 200, "the catalog after sign-in")
            status, countries = call(port, "/v1/countries", client)
            if status != 200 or countries["items"][0]["servers"] != SERVER_COUNT:
                raise RuntimeError("The broker did not load the complete fixture catalog")
            peak = memory(pid, "VmHWM")
            print(f"{SERVER_COUNT} servers: idle {idle} KiB, peak {peak} KiB, growth {peak - idle} KiB", flush=True)
            if peak - idle > GROWTH_LIMIT_KIB:
                raise RuntimeError(f"Catalog loading exceeded {GROWTH_LIMIT_KIB} KiB of growth")
        finally:
            if source.image:
                subprocess.run(["docker", "stop", "--time", "10", root.name], check=False)
            elif broker.poll() is None:
                broker.terminate()
            broker.wait(timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary", type=lambda path: str(pathlib.Path(path).resolve()))
    source.add_argument("--image")
    args = parser.parse_args()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), StandIn) as fixture:
        fixture.catalog = catalog()
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        try:
            measure(args, fixture)
        finally:
            fixture.shutdown()


if __name__ == "__main__":
    main()
