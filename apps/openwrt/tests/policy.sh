#!/usr/bin/env bash
# Config and lifecycle checks use fake OpenWrt tools. Run --kernel as root in a fresh netns.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
files="$here/../files"
if [[ ${1:-} == --kernel ]]; then
  kernel_ip=$(command -v ip)
  kernel_nft=$(command -v nft)
fi
FAKE=$(mktemp -d)
export FAKE
export PATH="$FAKE/bin:$here/bin:$PATH"
export PROTONPACK_UCI_CONFIG_DIR="$FAKE/etc/config"
export PROTONPACK_RUN_DIR="$FAKE/run"
export PROTONPACK_STATE_DIR="$FAKE/persistent"
export PROTONPACK_UPTIME_FILE="$FAKE/uptime"
children=()
cleanup() {
  for child in "${children[@]}"; do
    kill "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  done
  rm -rf -- "$FAKE"
}
trap cleanup EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
get() { uci -q get "$1"; }
expect() {
  local actual
  actual=$(get "$1") || fail "missing $1"
  [[ "$actual" == "$2" ]] || fail "$1 expected '$2', got '$actual'"
}

mkdir -p "$PROTONPACK_UCI_CONFIG_DIR" "$FAKE/answers" "$FAKE/bin"
printf '%s\n' 'network.guest=interface' 'network.lan=interface' >"$PROTONPACK_UCI_CONFIG_DIR/network"
printf '%s\n' 'firewall.@zone[0].name=visitors' 'firewall.@zone[0].network=guest' >"$PROTONPACK_UCI_CONFIG_DIR/firewall"
cat >"$PROTONPACK_UCI_CONFIG_DIR/proton-pack" <<'CONFIG'
proton-pack.main.enabled=1
proton-pack.main.source=guest
proton-pack.main.local_prefix=203.0.113.0/24 2001:db8:20::/64
proton-pack.main.broker=http://192.0.2.10:3000
proton-pack.main.token=router-token
proton-pack.main.client=router
proton-pack.main.broker_key=dGVzdC1rZXk=
CONFIG
printf 'router-token\n' >"$FAKE/token"
cat >"$FAKE/interfaces.json" <<'JSON'
{"interface":[
  {"interface":"guest","l3_device":"br-guest","proto":"static"},
  {"interface":"lan","l3_device":"br-lan","proto":"static"}
]}
JSON

# Redirect the package's installed paths into the fixture; the hooks run as POSIX scripts.
ln -s "$files/proton-pack" "$FAKE/bin/proton-pack"
sed -e 's,/etc/,./etc/,g' -e 's,/usr/sbin/proton-pack,proton-pack,g' "$files/proton-pack.defaults" >"$FAKE/defaults"
(cd "$FAKE" && sh defaults)
expect network.proton interface
expect network.proton.proto wireguard
expect network.proton.private_key private
expect network.proton.ip4table 1000
expect firewall.proton zone
expect firewall.proton.name proton
expect firewall.proton.input REJECT
expect firewall.proton.output ACCEPT
expect firewall.proton.forward REJECT
expect firewall.proton.masq 1
grep -Fxq 'firewall.proton.network+=proton' "$PROTONPACK_UCI_CONFIG_DIR/firewall" || fail 'tunnel missing from zone'

# A failed guard transaction must stop apply before activating the routing policy.
touch "$FAKE/nft-fails-once"
if sh "$files/proton-pack" apply; then
  fail 'apply succeeded after nft rejected the guard'
fi
[[ ! -e "$FAKE/nft-fails-once" && ! -e "$FAKE/guard" ]] || fail 'guard transaction was not rejected'
[[ -f "$PROTONPACK_RUN_DIR/apply-pending" ]] || fail 'failed apply was not queued for retry'
if get network.protonpack_tunnel >/dev/null; then
  fail 'routing configured before its guard'
fi
sh "$files/proton-pack" apply
expect network.protonpack_dns_route.priority 5299
expect network.protonpack_tunnel.priority 5301
expect network.protonpack_refuse6.priority 5301
expect network.protonpack_refuse6.action unreachable
expect network.protonpack_dns_route.dest 10.2.0.1/32
expect firewall.protonpack_dns.chain dstnat
expect firewall.protonpack_dns6.chain input
grep -Fxq 'ip -4 rule add pref 5300 iif br-guest to 203.0.113.0/24 lookup 1001 protocol 99' "$FAKE/log" ||
  fail 'missing IPv4 local-route priority'
grep -Fxq 'ip -6 rule add pref 5300 iif br-guest to 2001:db8:20::/64 lookup 1001 protocol 99' "$FAKE/log" ||
  fail 'missing IPv6 local-route priority'
grep -Fxq 'define protonpack_dns = 10.2.0.1' "$PROTONPACK_RUN_DIR/fw4-devices.nft" ||
  fail 'wrong tunnel DNS destination'
diff -u - "$PROTONPACK_RUN_DIR/fw4-dns4.nft" <<'RULE'
iifname $protonpack_source ip saddr != @protonpack_brokers meta l4proto { tcp, udp } th dport 53 dnat ip to $protonpack_dns
RULE
diff -u - "$PROTONPACK_RUN_DIR/fw4-dns6.nft" <<'RULE'
iifname $protonpack_source meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 reject with icmpv6 type admin-prohibited
RULE

sed 's,/usr/sbin/proton-pack,proton-pack,g' "$files/proton-pack.iface" >"$FAKE/iface"
sed '/^delete table inet proton_pack_router$/d' "$FAKE/guard" >"$FAKE/initial-guard.nft"
for action in ifup ifupdate ifdown; do
  rm "$FAKE/guard"
  ACTION=$action sh "$FAKE/iface"
  sed '/^delete table inet proton_pack_router$/d' "$FAKE/guard" | diff -u "$FAKE/initial-guard.nft" -
done

# A peer that has never answered gets its first-handshake grace period, then rotates.
uci set 'network.protonpack_server.description=NL#1'
printf '0\n' >"$FAKE/handshake"
printf '1000\n' >"$FAKE/now"
printf '1000.00 0.00\n' >"$PROTONPACK_UPTIME_FILE"
sh "$files/proton-pack" check
printf '1029\n' >"$FAKE/now"
printf '1029.00 0.00\n' >"$PROTONPACK_UPTIME_FILE"
sh "$files/proton-pack" check
[[ ! -e "$FAKE/requests" ]] || fail 'switched peers before the handshake grace period expired'
# The router URL-encodes # as %23. The fake broker maps % to an underscore.
cat >"$FAKE/answers/_v1_peer_avoid_NL_231" <<'PEER'
200
{"data":{"serverName":"NL#2","country":"NL","endpoint":"198.51.100.2:51820","serverPublicKey":"key-NL-2"}}
PEER
printf '1030\n' >"$FAKE/now"
printf '1030.00 0.00\n' >"$PROTONPACK_UPTIME_FILE"
sh "$files/proton-pack" check
expect network.protonpack_server.description 'NL#2'
grep -Fxq '/v1/peer?avoid=NL%231' "$FAKE/requests" || fail 'rotation did not avoid the silent peer'

[[ ${1:-} == --kernel ]] || exit 0

start_peer() {
  local namespace=$1 current peer actual
  unshare --net sleep infinity &
  peer=$!
  children+=("$peer")
  printf -v "$namespace" '%s' "$peer"
  current=$(readlink /proc/self/ns/net)
  for _ in {1..50}; do
    if actual=$(readlink "/proc/$peer/ns/net") && [[ "$actual" != "$current" ]]; then
      return
    fi
    sleep 0.1
  done
  fail 'could not start isolated router test peer'
}

in_peer() {
  local namespace=$1
  shift
  nsenter --net="/proc/$namespace/ns/net" -- "$@"
}

link() {
  local router_if=$1 peer_if=$2 peer=$3 router_addr=$4 peer_addr=$5
  "$kernel_ip" link add "$router_if" type veth peer name "$peer_if" netns "$peer"
  "$kernel_ip" addr add "$router_addr" dev "$router_if"
  "$kernel_ip" link set "$router_if" up
  in_peer "$peer" "$kernel_ip" addr add "$peer_addr" dev "$peer_if"
  in_peer "$peer" "$kernel_ip" link set "$peer_if" up
}

client=
destination=
start_peer client
start_peer destination
link br-guest guest-end "$client" 192.0.2.1/24 192.0.2.2/24
link eth-wan wan-end "$destination" 198.51.100.1/24 198.51.100.2/24
link proton tunnel-end "$destination" 203.0.113.1/24 203.0.113.2/24
in_peer "$client" "$kernel_ip" route add default via 192.0.2.1
in_peer "$destination" "$kernel_ip" route add 192.0.2.0/24 via 203.0.113.1
in_peer "$destination" "$kernel_ip" route add 192.0.2.0/24 via 198.51.100.1 table 100
in_peer "$destination" "$kernel_ip" rule add from 198.51.100.2 lookup 100
sysctl -qw net.ipv4.ip_forward=1

probe() { in_peer "$client" ping -n -c 1 -W 1 "$1"; }
probe 198.51.100.2
probe 203.0.113.2
"$kernel_nft" -f "$FAKE/initial-guard.nft"
for chain in forward input; do
  "$kernel_nft" -j list chain inet proton_pack_router "$chain" |
    jq -e --arg hook "$chain" 'any(.nftables[]; .chain.hook == $hook and .chain.prio == -10)' >/dev/null
done
probe 203.0.113.2
if probe 198.51.100.2; then
  fail 'the guard allowed protected forwarding to the WAN fixture'
fi
