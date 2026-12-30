#!/usr/bin/env bash
# Run as root inside a disposable mount and network namespace.
set -Eeuo pipefail
umask 077

broker_bin=$(realpath "$1")
desktop_bin=$(realpath "$2")
fixture=$(realpath "$3")
tailnet_tools=${4:-}
work=$(mktemp -d)
pids=()

cleanup() {
  local result=$?
  trap - ERR
  set +e
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null; done
  ip netns del client 2>/dev/null
  ip netns del desktop 2>/dev/null
  ip netns del peer 2>/dev/null
  rm -rf -- "$work"
  return "$result"
}
fail() {
  echo "FAIL: $*" >&2
  for log in "$work/"*.log; do
    if [[ -f "$log" ]]; then tail -n 25 "$log" >&2; fi
  done
  in_desktop ip -4 rule show >&2 || true
  in_desktop nft list table inet proton_pack_desktop >&2 || true
  exit 1
}
trap cleanup EXIT
trap 'fail "a command failed at ${BASH_SOURCE[0]}:$LINENO"' ERR
in_desktop() { ip netns exec desktop "$@"; }
desk() { in_desktop "$desktop_bin" "$@"; }
wait_for() {
  local retries=$1
  shift
  local attempt
  for ((attempt=0; attempt<retries; attempt++)); do
    if "$@"; then return 0; fi
    sleep 1
  done
  return 1
}
attach() {
  local node=$1 subnet=$2
  ip netns add "$node"
  ip link add "host-$node" type veth peer name eth0 netns "$node"
  ip addr add "$subnet.1/24" dev "host-$node"
  ip link set "host-$node" up
  ip -n "$node" link set lo up
  ip -n "$node" addr add "$subnet.2/24" dev eth0
  ip -n "$node" link set eth0 up
  ip -n "$node" route add default via "$subnet.1"
}

# Avoid sharing control sockets, stored preferences or DNS state with the caller.
mount -t tmpfs -o mode=0755 tmpfs /run
mkdir -p /run/proton-pack
install -d -m 0755 /run/systemd /run/systemd/resolve
chown systemd-resolve:systemd-resolve /run/systemd/resolve
mkdir "$work/state" "$work/wireguard"
mount --bind "$work/state" /var/lib/proton-pack-desktop
mount --bind "$work/wireguard" /etc/wireguard
ip link set lo up
attach desktop 192.168.77
ip -6 addr add fd21:1::1/64 dev host-desktop nodad
ip -n desktop -6 addr add fd21:1::2/64 dev eth0 nodad
ip -n desktop -6 route add default via fd21:1::1
ip -n desktop -6 route add fd21:2::/64 nexthop via fd21:1::1 dev eth0 nexthop via fd21:1::3 dev eth0
ip -6 addr add 2001:db8:34::1/128 dev lo nodad
public_ipv6() { in_desktop ping -6 -c1 -W2 2001:db8:34::1 >/dev/null 2>&1; }
public_ipv6 || fail "No direct IPv6 baseline"
ip addr add 198.19.34.99/32 dev lo
ip addr add 198.19.34.100/32 dev lo
in_desktop ping -c1 -W2 198.19.34.99 >/dev/null || fail "No direct baseline"

# A second namespace represents a client of an already configured desktop router.
ip netns add client
ip -n desktop link add client-veth type veth peer name eth0 netns client
ip -n desktop addr add 192.168.79.1/24 dev client-veth
ip -n desktop link set client-veth up
ip -n client addr add 192.168.79.2/24 dev eth0
ip -n client link set eth0 up
ip -n client route add default via 192.168.79.1
ip route add 192.168.79.0/24 via 192.168.77.2
in_desktop sysctl -qw net.ipv4.ip_forward=1
client_ping() { ip netns exec client ping -c1 -W2 "$1" >/dev/null 2>&1; }
client_ping 198.19.34.99 || fail "No forwarded baseline"

if [[ -n "$tailnet_tools" ]]; then
  # The same suite runs with and without Tailscale.
  # shellcheck source=apps/desktop/tests/tailnet.sh
  source "$(dirname "$0")/tailnet.sh"
  setup_tailnet
fi

export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/desktop-proof-bus
# Start the real resolver inside the desktop namespace and give it an isolated bus.
dbus-daemon --system --nofork --nopidfile --address="$DBUS_SYSTEM_BUS_ADDRESS" >"$work/dbus.log" 2>&1 &
pids+=("$!")
wait_for 10 test -S /run/desktop-proof-bus || fail "The isolated D-Bus socket did not start"
ip netns exec desktop /usr/lib/systemd/systemd-resolved >"$work/resolved.log" 2>&1 &
pids+=("$!")
resolver_ready() {
  busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager --no-legend list 2>/dev/null |
    awk '$1 == "org.freedesktop.resolve1" && $2 ~ /^[0-9]+$/ {found=1} END {exit !found}'
}
wait_for 15 resolver_ready || fail "systemd-resolved did not start"

wg genkey > "$work/peer.key"
wg genkey > "$work/desktop.key"
ip link add wg-peer type wireguard
ip addr add 10.2.0.1/32 dev wg-peer
ip link set wg-peer up
printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.2.0.2/32\n' \
  "$(cat "$work/peer.key")" "$(wg pubkey < "$work/desktop.key")" > /etc/wireguard/fixture.conf
wg setconf wg-peer /etc/wireguard/fixture.conf
ip route add 10.2.0.2/32 dev wg-peer
cat > "$work/fixture.nft" <<'NFT'
table inet desktop_fixture {
  counter tunneled {}
  counter direct {}
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "wg-peer" ip daddr 198.19.34.99 icmp type echo-request counter name tunneled
    iifname "host-desktop" ip daddr 198.19.34.99 icmp type echo-request counter name direct
  }
}
NFT
nft -f "$work/fixture.nft"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Desktop fixture CA' \
  -keyout "$work/ca.key" -out "$work/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=broker.fixture.test' \
  -keyout "$work/tls.key" -out "$work/tls.csr" >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:broker.fixture.test' 'extendedKeyUsage=serverAuth' > "$work/tls.ext"
openssl x509 -req -days 1 -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial \
  -extfile "$work/tls.ext" -in "$work/tls.csr" -out "$work/tls.crt" >/dev/null 2>&1
printf '%s\n' "$(($(date +%s) + 130))" > "$work/expiry"
"$fixture" "$work/tls.crt" "$work/tls.key" "$(wg pubkey < "$work/peer.key")" \
  192.168.77.1 198.19.34.100 "$work/expiry" >"$work/fixture.log" 2>&1 &
pids+=("$!")

mkdir "$work/broker"
printf '%s\n' 'ci-administrator-token-1234567890' > "$work/admin"
printf '%s\n' '{"uid":"fixture","accessToken":"disposable-access-token","refreshToken":"fixture-refresh"}' \
  > "$work/broker/session.json"
export ENVIRONMENT=local STATE_DIR="$work/broker" PORT=13686 HOST=127.0.0.1
export PROTONPACK_ADMIN_TOKEN_FILE="$work/admin" PROTON_API_URL=http://127.0.0.1:13685
export SSL_CERT_FILE="$work/ca.crt"
start_broker() {
  "$broker_bin" >"$work/broker.log" 2>&1 &
  broker=$!
  pids+=("$broker")
  wait_for 15 grep -q 'api.servers.refreshed' "$work/broker.log" || fail "Broker catalog unavailable"
}
start_broker
"$broker_bin" clients add desktop "$("$desktop_bin" key "$work/desktop.key")" > "$work/token"
cat > "$work/desktop.json" <<JSON
{"brokerUrl":"https://broker.fixture.test:13687","brokerAddress":"192.168.77.1",
"client":"desktop","brokerKey":"$("$broker_bin" key)","tokenFile":"$work/token",
"privateKeyFile":"$work/desktop.key"}
JSON

start_desktop() {
  ip netns exec desktop "$desktop_bin" serve "$work/desktop.json" >>"$work/desktop.log" 2>&1 &
  client=$!
  pids+=("$client")
  ready() { desk status >/dev/null 2>&1; }
  wait_for 15 ready || fail "Desktop control socket unavailable"
}
stop_desktop() {
  kill "$client"
  wait "$client" || true
  unset 'pids[-1]'
}
direct_dns() { in_desktop "$fixture" dns 192.168.77.1:53 >/dev/null 2>&1; }
tunneled() {
  in_desktop ping -c1 -W2 198.19.34.99 >/dev/null 2>&1 &&
    wg show wg-peer latest-handshakes | awk '$2 > 0 {ok=1} END {exit !ok}'
}
private_paths() {
  in_desktop ping -c1 -W2 192.168.77.1 >/dev/null || fail "Direct private IPv4 stopped"
  in_desktop ping -6 -c1 -W2 fd21:1::1 >/dev/null || fail "Direct private IPv6 stopped"
  if [[ -n "$tailnet_tools" ]]; then
    wait_for 12 tail_reaches || fail "Tailscale peer traffic stopped"
  fi
}
forwarding_policy() {
  client_ping 192.168.77.1 || fail "Forwarded local traffic stopped"
  if client_ping 198.19.34.99; then fail "Forwarded public traffic used the uplink"; fi
}
in_desktop sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.eth0.rp_filter=1
direct_dns || fail "No direct DNS baseline"
start_desktop
in_desktop ip -4 rule add pref 5290 lookup main
if desk on >/dev/null 2>&1; then fail "A foreign routing rule should prevent activation"; fi
if in_desktop nft list table inet proton_pack_desktop >/dev/null 2>&1; then
  fail "Rejected activation left the guard on"
fi
desk status | grep -q '"enabled":false' || fail "Rejected activation reported itself as enabled"
in_desktop ip -4 rule del pref 5290 lookup main
desk country ch >/dev/null
if desk country zz >/dev/null 2>&1; then fail "Accepted a country the broker refused"; fi
desk status | grep -q '"country":"CH"' || fail "Saved a refused country while disabled"
desk countries | grep -q '"CH"' || fail "The local control did not list Switzerland"
nft reset counter inet desktop_fixture direct >/dev/null
desk on >/dev/null || fail "Enable refused"
wait_for 15 tunneled || fail "Real WireGuard did not carry traffic"
nft list counter inet desktop_fixture tunneled | grep -Eq 'packets [1-9][0-9]*' || fail "The public probe did not enter through WireGuard"
desk status | grep -q '"routed":true' || fail "Desktop status did not show a live route"
desk country ch >/dev/null || fail "Could not repeat the current country"
if desk country zz >/dev/null 2>&1; then fail "Country command hid the broker error"; fi
desk status | grep -q '"country":"CH"' || fail "Lost the selected country"
desk status | grep -q '"routed":true' || fail "Rejected selection dropped the tunnel"
grep -q 'desktop.state.changed.*uid=0' "$work/desktop.log" || fail "No control user in the service log"
grep -q 'desktop.control.refused' "$work/desktop.log" || fail "Missing broker refusal log"
if grep -Fqf "$work/token" "$work/desktop.log"; then
  echo "FAIL: Token in service log" >&2
  exit 1
fi
in_desktop resolvectl dns protonpack0 | grep -q '10.2.0.1' || fail "Tunnel DNS was not configured"
in_desktop resolvectl domain protonpack0 | grep -q '~\.' || fail "Tunnel DNS lacks a default domain"
in_desktop resolvectl query --type=A internet.fixture.test | grep -q '198.19.34.99' ||
  fail "The host resolver could not reach Proton DNS"
private_paths
forwarding_policy

if public_ipv6; then fail "Direct public IPv6 was reachable"; fi
if direct_dns; then fail "The directly attached DNS server was reachable"; fi

# The IPv6 policy and the nftables guard have separate lifecycles.
in_desktop ip -6 rule show pref 5303 | grep -q 'iif lo unreachable' ||
  fail "Missing independent IPv6 policy"
if in_desktop ip -6 route get 2001:db8:34::1 >/dev/null 2>&1; then
  fail "Public IPv6 has a direct route while the service is enabled"
fi
in_desktop nft delete table inet proton_pack_desktop
guard_ready() {
  in_desktop nft list chain inet proton_pack_desktop forward 2>/dev/null | grep -q 'policy drop'
}
wait_for 12 guard_ready || fail "The service did not restore its traffic guard"
desk status | grep -q '"routed":true' || fail "The restored guard did not preserve the live tunnel"

# Keep the fixture resolver and peer online while the real broker is stopped.
kill "$broker"
wait "$broker" || true
unset 'pids[-2]'
if desk countries >/dev/null 2>&1; then fail "Broker was still reachable"; fi

# The public fixture address still answers on the direct uplink after the peer disappears.
peer_key=$(wg pubkey < "$work/desktop.key")
wg set wg-peer peer "$peer_key" remove
nft reset counter inet desktop_fixture direct >/dev/null
if in_desktop ping -c1 -W2 198.19.34.99 >/dev/null 2>&1; then
  fail "Public traffic escaped after the WireGuard server dropped the peer"
fi
nft list counter inet desktop_fixture direct | grep -q 'packets 0' ||
  fail "The outage probe appeared on the direct path"
private_paths
forwarding_policy

# Drop the stale handshake so the service must recover without a fresh broker grant.
in_desktop wg set protonpack0 peer "$(wg pubkey < "$work/peer.key")" remove
wg set wg-peer peer "$peer_key" allowed-ips 10.2.0.2/32
wait_for 40 tunneled || fail "The tunnel did not recover during the broker outage"
stop_desktop
# The resolver's control socket may appear after the desktop starts.
mv /run/desktop-proof-bus /run/desktop-bus-wait
start_desktop
desk status | grep -q '"routed":false' || fail "Reported a route without resolver setup"
mv /run/desktop-bus-wait /run/desktop-proof-bus
wait_for 40 tunneled || fail "The service did not retry the signed peer without the broker"
desk status | grep -q '"routed":true' || fail "The cached tunnel is not routed"
stop_desktop
nft reset counter inet desktop_fixture tunneled >/dev/null
tunneled || fail "The tunnel stopped before the signed deadline"
nft list counter inet desktop_fixture tunneled | grep -Eq 'packets [1-9][0-9]*' ||
  fail "The pre-expiry probe did not enter through WireGuard"
[[ $(date +%s) -lt $(cat "$work/expiry") ]] || fail "No time left to test the deadline"

# Deadline enforcement must survive the service going away without cleanup.
while [[ $(date +%s) -le $(cat "$work/expiry") ]]; do sleep 1; done
if in_desktop ping -c1 -W2 198.19.34.99 >/dev/null 2>&1; then
  fail "Public traffic escaped after the certificate expired"
fi
private_paths
start_desktop
if tunneled; then fail "Restart reused an expired certificate"; fi
stop_desktop

printf '%s\n' "$(($(date +%s) + 120))" > "$work/expiry"
start_broker
start_desktop
wait_for 65 tunneled || fail "Stored enabled state did not recover after restart"
desk off >/dev/null || fail "Disable refused"
[[ $(in_desktop sysctl -n net.ipv4.conf.eth0.rp_filter) == 1 ]] || fail "Changed strict filtering"
[[ -z $(in_desktop ip -4 rule show pref 5289) ]] || fail "Endpoint rule survived disable"
public_ipv6 || fail "Disable failed to restore IPv6 routing"
direct_dns || fail "Disable failed to restore direct DNS"
client_ping 198.19.34.99 || fail "Disable failed to restore forwarded routing"
in_desktop ping -c1 -W2 198.19.34.99 >/dev/null || fail "Disable failed to restore direct routing"
nft list counter inet desktop_fixture direct | grep -Eq 'packets [1-9][0-9]*' || fail "Traffic did not return to the direct path"
stop_desktop
check_recovery() {
  local problem=$1
  start_desktop
  desk status | grep -q '"enabled":true' || fail "Disabled after $problem"
  desk status | grep -q '"failure":"' || fail "No reason for $problem"
  if desk on >/dev/null 2>&1; then fail "Accepted on with $problem"; fi
  if in_desktop ping -c1 -W2 198.19.34.99 >/dev/null 2>&1; then
    fail "Unprotected after $problem"
  fi
  desk off | grep -q '"enabled":false' || fail "Cannot disable after $problem"
  grep -q '"enabled":false' "$work/state/state.json" || fail "Did not save off after $problem"
  in_desktop ping -c1 -W2 198.19.34.99 >/dev/null || fail "Still blocked after $problem"
  stop_desktop
}
printf '%s\n' '{"enabled":true}' > "$work/state/state.json"
mv "$work/token" "$work/saved-token"
check_recovery "missing token"
mv "$work/saved-token" "$work/token"
printf '%s\n' '{"enabled":true}' > "$work/state/state.json"
mv "$work/desktop.json" "$work/saved-settings"
printf '%s\n' '{"typo":1}' > "$work/desktop.json"
check_recovery "invalid settings"
mv "$work/saved-settings" "$work/desktop.json"
printf '%s\n' '{' > "$work/state/state.json"
check_recovery "damaged state"
printf '%s\n' '{"enabled":true}' > "$work/state/state.json"
in_desktop ip -6 rule add pref 5303 lookup main
if desk guard-at-start >/dev/null 2>&1; then fail "Boot guard ignored an IPv6 conflict"; fi
check_recovery "IPv6 routing conflict"
in_desktop ip -6 rule show pref 5303 | grep -q 'lookup main' || fail "Removed a foreign routing rule"
in_desktop ip -6 rule del pref 5303 lookup main
start_desktop
desk status | grep -q '"failure":null' || fail "Could not read the repaired state"
echo "Verified WireGuard, private paths, certificate expiry, recovery and resolver configuration"
