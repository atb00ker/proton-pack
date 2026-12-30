#!/usr/bin/env bash
# Run as root inside a fresh network namespace, with an absolute server path.
set -euo pipefail

server=$1
fixture=$(mktemp -d)
peer_pid=
listener_pid=
server_pid=
cleanup() {
  for pid in "$server_pid" "$listener_pid" "$peer_pid"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf -- "$fixture"
}
trap cleanup EXIT

unshare --net sleep infinity &
peer_pid=$!
peer_ns="/proc/$peer_pid/ns/net"
here_ns=$(readlink /proc/self/ns/net)
peer_ready() {
  local namespace
  namespace=$(readlink "$peer_ns") && [[ "$namespace" != "$here_ns" ]]
}
for _ in {1..50}; do
  peer_ready && break
  sleep 0.1
done
peer_ready
peer() { nsenter --net="$peer_ns" -- "$@"; }

# Both destinations are served by the isolated peer, with no route to the Internet.
lan=192.168.248.2
external=198.51.100.2
ip link set lo up
ip link add api-test type veth peer name fixture-test netns "$peer_pid"
ip addr add 192.168.248.1/24 dev api-test
ip link set api-test up
peer ip addr add "$lan/24" dev fixture-test
peer ip addr add "$external/32" dev fixture-test
peer ip link set fixture-test up
ip route add "$external/32" dev api-test

nsenter --net="$peer_ns" -- python3 - "$fixture/listening" <<'PY' &
import pathlib
import selectors
import socket
import sys

selector = selectors.DefaultSelector()
for kind, port in [(socket.SOCK_STREAM, 8080), (socket.SOCK_STREAM, 53), (socket.SOCK_DGRAM, 53)]:
    listener = socket.socket(socket.AF_INET, kind)
    listener.bind(("0.0.0.0", port))
    if kind == socket.SOCK_STREAM:
        listener.listen()
    selector.register(listener, selectors.EVENT_READ)
pathlib.Path(sys.argv[1]).touch()
while True:
    for key, _ in selector.select():
        listener = key.fileobj
        if listener.type == socket.SOCK_STREAM:
            with listener.accept()[0] as connection:
                connection.sendall(b"fixture")
        else:
            message, sender = listener.recvfrom(1024)
            listener.sendto(message, sender)
PY
listener_pid=$!
for _ in {1..50}; do
  [[ ! -e "$fixture/listening" ]] || break
  sleep 0.1
done
[[ -e "$fixture/listening" ]]

probe() {
  python3 - "$@" <<'PY'
import socket
import sys

expected, protocol, destination, port = sys.argv[1:]
kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
with socket.socket(socket.AF_INET, kind) as connection:
    connection.settimeout(1)
    try:
        connection.connect((destination, int(port)))
        if protocol == "udp":
            connection.send(b"fixture")
        received = connection.recv(1024)
    except (TimeoutError, PermissionError):
        if expected != "blocked":
            raise
    else:
        if expected != "allowed" or received != b"fixture":
            sys.exit(f"Expected {expected}: {protocol} to {destination}:{port}, received {received!r}")
PY
}

# Verify the routes and listeners before installing the policy. DNS targets the LAN so
# dropping unknown destinations alone cannot satisfy the DNS checks.
probe allowed tcp "$external" 8080
probe allowed tcp "$lan" 8080
probe allowed tcp "$lan" 53
probe allowed udp "$lan" 53

mkdir "$fixture/state"
printf 'ci-fixture-administrator-token-123\n' > "$fixture/token"
(
  cd "$fixture"
  exec env -i PATH="$PATH" ENVIRONMENT=local STATE_DIR="$fixture/state" \
    HOST=127.0.0.1 PORT=3000 PROTON_API_URL=http://127.0.0.1:9 \
    PROTONPACK_SERVER=false PROTONPACK_TUNNEL=true \
    PROTONPACK_LOCAL_NETWORKS=192.168.248.0/24 PROTONPACK_CONTROL_DNS="$lan" \
    PROTONPACK_ADMIN_TOKEN_FILE="$fixture/token" "$server"
) &
server_pid=$!
healthy() { curl --fail --silent --max-time 1 --noproxy '*' http://127.0.0.1:3000/health >/dev/null; }
for _ in {1..50}; do
  healthy && break
  kill -0 "$server_pid"
  sleep 0.1
done
healthy

probe allowed tcp "$lan" 8080
probe blocked tcp "$external" 8080
probe blocked tcp "$lan" 53
probe blocked udp "$lan" 53
