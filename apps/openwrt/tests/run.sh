#!/usr/bin/env bash
# Runs files/proton-pack under a POSIX shell against fake uci, wg, uclient-fetch and jsonfilter
# (tests/bin). Needs jq. Usage: bash apps/openwrt/tests/run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/../files/proton-pack"
export PATH="$here/bin:$PATH"
FAKE=$(mktemp -d)
export FAKE
export PROTONPACK_UCI_CONFIG_DIR="$FAKE/config"
export PROTONPACK_RUN_DIR="$FAKE/run"
export PROTONPACK_STATE_DIR="$FAKE/persistent"
export PROTONPACK_UPTIME_FILE="$FAKE/uptime"
trap 'rm -rf -- "$FAKE"' EXIT
failures=0

fail() {
	echo "FAIL: $*" >&2
	failures=$((failures + 1))
}

set_time() {
	printf '%s\n' "$1" >"$FAKE/now"
	printf '%s.00 0.00\n' "$1" >"$PROTONPACK_UPTIME_FILE"
}

reset() {
	rm -rf "${FAKE:?}"/*
	mkdir -p "$FAKE/answers" "$PROTONPACK_UCI_CONFIG_DIR"
	echo "router-token" >"$FAKE/token"
	set_time 1000
	ln -s "$PROTONPACK_UCI_CONFIG_DIR/proton-pack" "$FAKE/uci"
	cat >"$FAKE/uci" <<'CONFIG'
proton-pack.main.enabled=1
proton-pack.main.broker=http://192.0.2.10:3000
proton-pack.main.token=router-token
proton-pack.main.client=router
proton-pack.main.broker_key=dGVzdC1rZXk=
proton-pack.main.interface=proton
CONFIG
	cat >"$PROTONPACK_UCI_CONFIG_DIR/network" <<'CONFIG'
network.proton=interface
network.proton.private_key=private
network.lan=interface
network.lan.device=br-lan
network.guest=interface
CONFIG
	cat >"$PROTONPACK_UCI_CONFIG_DIR/firewall" <<'CONFIG'
firewall.@zone[0].name=lan
firewall.@zone[0].network=lan
firewall.@zone[1].name=visitors
firewall.@zone[1].network=iot guest
CONFIG
	cat >"$FAKE/interfaces.json" <<'CONFIG'
{"interface":[
  {"interface":"lan","l3_device":"br-lan","proto":"static"},
  {"interface":"guest","l3_device":"br-guest","proto":"static"},
  {"interface":"wan","l3_device":"eth-wan","proto":"dhcp"},
  {"interface":"internet","l3_device":"remote","proto":"static"}
]}
CONFIG
}

answer() {
	local file
	file="$FAKE/answers/$(echo "$1" | tr '/?&=%' '_____')"
	printf '%s\n%s\n' "$2" "${3:-}" >"$file"
}

peer() {
	printf '{"data":{"serverName":"%s","country":"%s","endpoint":"%s:51820","serverPublicKey":"key-%s","address":"10.2.0.2/32","dns":"10.2.0.1"}}' "$1" "$2" "$3" "$1"
}

run() {
	set +e
	output=$(sh "$script" "$@" 2>&1)
	code=$?
	set -e
}

get() { PATH="$here/bin:$PATH" uci -q get "$1" || true; }
get_state() { uci -q -P /var/state get "$1" || true; }

requests() { cat "$FAKE/requests" 2>/dev/null || true; }

expect_eq() {
	[ "$1" = "$2" ] || fail "$3: expected '$2', got '$1'"
}

# Connects to the best server when nothing was chosen.
reset
answer /v1/peer 200 "$(peer 'NL#3' NL 198.51.100.3)"
run check
expect_eq "$code" 0 "first check exit"
expect_eq "$(get network.protonpack_server.endpoint_host)" 198.51.100.3 "endpoint host"
expect_eq "$(get network.protonpack_server.endpoint_port)" 51820 "endpoint port"
expect_eq "$(get network.protonpack_server.public_key)" key-NL#3 "server key"
expect_eq "$(get network.protonpack_server)" wireguard_proton "peer section"
expect_eq "$(get_state proton-pack.main.server)" 'NL#3' "remembered server"
grep -q "ifup proton" "$FAKE/log" || fail "interface not brought up"

reset
answer /v1/peer 200 "$(peer 'NL#3' NL 198.51.100.3)"
printf '%s\n' 65536 >"$FAKE/response-size"
run connect
expect_eq "$code" 0 "accepts a response at the byte limit"
printf '%s\n' 65537 >"$FAKE/response-size"
answer '/v1/peer?avoid=NL%233' 200 "$(peer 'GB#7' GB 198.51.100.7)"
run connect
expect_eq "$code" 4 "rejects a response over the byte limit"
expect_eq "$(get network.protonpack_server.endpoint_host)" 198.51.100.3 "keeps previous peer after size rejection"
rm "$FAKE/response-size"

# Even a syntactically valid peer must carry the right signed request context.
for problem in unsigned-peer wrong-nonce wrong-country wrong-client wrong-signature; do
	touch "$FAKE/$problem"
	answer '/v1/peer?avoid=NL%233' 200 "$(peer 'GB#7' GB 198.51.100.7)"
	run connect
	expect_eq "$code" 4 "rejected $problem"
	expect_eq "$(get network.protonpack_server.endpoint_host)" 198.51.100.3 "previous peer after $problem"
	rm "$FAKE/$problem"
done

# Signed grants must match the installed client key, country, and validity period.
printf '%s\n' public-of-other >"$FAKE/grant-key"
run connect
expect_eq "$code" 4 "rejected grant for another key"
case "$output" in *"different router WireGuard key"*) ;; *) fail "grant key reason: $output" ;; esac
rm "$FAKE/grant-key"
answer '/v1/peer?country=DE' 200 "$(peer 'GB#7' GB 198.51.100.7)"
run country de
expect_eq "$code" 4 "rejected peer in another country"
case "$output" in *"different country"*) ;; *) fail "peer country reason: $output" ;; esac
printf '%s\n' 1000 >"$FAKE/grant-expiry"
run connect
expect_eq "$code" 4 "rejected grant at its expiration"
case "$output" in *"expired certificate end date"*) ;; *) fail "grant expiry reason: $output" ;; esac
expect_eq "$(get network.protonpack_server.description)" 'NL#3' "previous peer after grant rejection"
rm "$FAKE/grant-expiry"

# A fresh handshake leaves the server alone.
set_time 1100
echo 1090 >"$FAKE/handshake"
: >"$FAKE/requests"
run check
expect_eq "$(requests)" "" "requests while fresh"

# Stale handshakes move away from the current server.
set_time 1400
answer '/v1/peer?avoid=NL%233' 200 "$(peer 'NL#4' NL 198.51.100.4)"
run check
expect_eq "$(requests)" '/v1/peer?avoid=NL%233' "stale request"
expect_eq "$(get network.protonpack_server.endpoint_host)" 198.51.100.4 "moved endpoint"

# A broker that cannot be reached keeps the current server.
touch "$FAKE/down"
set_time 2000
run check
expect_eq "$code" 5 "unreachable exit"
expect_eq "$(get network.protonpack_server.endpoint_host)" 198.51.100.4 "kept endpoint"
rm "$FAKE/down"

# Rotation every hour while the server answers.
reset
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
echo "proton-pack.main.rotate_hours=1" >>"$FAKE/uci"
run check
set_time 4700
echo 4690 >"$FAKE/handshake"
answer '/v1/peer?avoid=CH%231' 200 "$(peer 'CH#2' CH 198.51.100.2)"
: >"$FAKE/requests"
run check
expect_eq "$(requests)" '/v1/peer?avoid=CH%231' "rotation request"

# The shell interprets leading zeros as octal unless the watcher strips them.
for hours in 08 09 5h ''; do
	reset
	answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
	run check
	set_time 4700
	echo 4690 >"$FAKE/handshake"
	: >"$FAKE/requests"
	printf 'proton-pack.main.rotate_hours=%s\n' "$hours" >>"$FAKE/uci"
	run check
	expect_eq "$code" 0 "rotation value '$hours' exit"
	expect_eq "$(requests)" "" "rotation value '$hours' keeps the peer"
	if [ "$hours" = 5h ]; then
		case "$output" in *"Ignoring rotate_hours"*) ;; *) fail "invalid rotation warning: $output" ;; esac
	fi
done

reset
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run check
answer '/v1/peer?avoid=CH%231' 200 "$(peer 'CH#2' CH 198.51.100.2)"
printf '%s\n' 'proton-pack.main.rotate_hours=010' >>"$FAKE/uci"
set_time 33400
echo 33390 >"$FAKE/handshake"
: >"$FAKE/requests"
run check
expect_eq "$(requests)" "" "010 hours has not elapsed at nine hours"
set_time 37000
echo 36990 >"$FAKE/handshake"
run check
expect_eq "$code" 0 "010 hours exit after rotation"
expect_eq "$(requests)" '/v1/peer?avoid=CH%231' "010 hours rotates at ten hours"

# After a reboot the configured server stays while it answers.
reset
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run check
rm "$FAKE/state"
echo 1010 >"$FAKE/handshake"
: >"$FAKE/requests"
run check
expect_eq "$(requests)" "" "requests after reboot"
expect_eq "$(get_state proton-pack.main.server)" 'CH#1' "server after reboot"

# Wall-clock corrections neither end the first handshake grace period nor
# rotate a peer with a recent handshake. Genuine elapsed uptime still counts.
reset
echo 'proton-pack.main.rotate_hours=1' >>"$FAKE/uci"
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run check
expect_eq "$code" 0 "initial peer before clock correction"
: >"$FAKE/requests"
echo 5000 >"$FAKE/now"
printf '1005.00 0.00\n' >"$PROTONPACK_UPTIME_FILE"
run check
expect_eq "$(requests)" "" "clock correction during first handshake grace"
echo 5005 >"$FAKE/handshake"
echo 5010 >"$FAKE/now"
printf '1010.00 0.00\n' >"$PROTONPACK_UPTIME_FILE"
run check
expect_eq "$code" 0 "sample the recent handshake"
echo 10000 >"$FAKE/now"
printf '1020.00 0.00\n' >"$PROTONPACK_UPTIME_FILE"
run check
expect_eq "$(requests)" "" "clock correction after a fresh handshake"
answer '/v1/peer?avoid=CH%231' 200 "$(peer 'CH#2' CH 198.51.100.2)"
printf '1200.00 0.00\n' >"$PROTONPACK_UPTIME_FILE"
run check
expect_eq "$code" 0 "genuinely stale handshake rotates the peer"
expect_eq "$(get network.protonpack_server.description)" 'CH#2' "new peer after elapsed uptime"

# Switching country stores it only when a server there was handed out.
reset
mkdir -p "$FAKE/staged"
echo 'proton-pack.main.description=operator_pending' >"$FAKE/staged/proton-pack"
answer '/v1/peer?country=DE' 200 "$(peer 'DE#1' DE 198.51.100.5)"
run country de
expect_eq "$code" 0 "country exit"
expect_eq "$(get proton-pack.main.country)" DE "stored country"
expect_eq "$(get network.protonpack_server.protonpack_country)" DE "country stored with peer"
expect_eq "$(cat "$FAKE/staged/proton-pack" 2>/dev/null || true)" \
	'proton-pack.main.description=operator_pending' "unrelated Proton Pack delta still staged"
if grep -q operator_pending "$PROTONPACK_UCI_CONFIG_DIR/proton-pack"; then
	fail "unrelated Proton Pack delta was committed"
fi
answer '/v1/peer?country=XX' 422
answer /v1/countries 200 '{"items":[{"code":"CH","servers":2},{"code":"DE","servers":1}],"total":2}'
run country xx
expect_eq "$code" 3 "unknown country exit"
expect_eq "$(get proton-pack.main.country)" DE "country after refusal"
case "$output" in *"country XX"*) ;; *) fail "unknown country message: $output" ;; esac

# A country with servers but no answer points at the broker's session.
answer '/v1/peer?country=CH' 422
run country ch
expect_eq "$code" 4 "broker refusal exit"

# A country change made during a slow check is applied after that check's peer.
reset
echo 'proton-pack.main.country=CH' >>"$FAKE/uci"
answer '/v1/peer?country=CH' 200 "$(peer 'CH#1' CH 198.51.100.1)"
run check
expect_eq "$code" 0 "initial CH peer"
set_time 1500
echo 1000 >"$FAKE/handshake"
answer '/v1/peer?country=CH&avoid=CH%231' 200 "$(peer 'CH#2' CH 198.51.100.2)"
answer '/v1/peer?country=DE' 200 "$(peer 'DE#1' DE 198.51.100.5)"
printf '%s\n' '/v1/peer?country=CH&avoid=CH%231' >"$FAKE/held-path"
mkfifo "$FAKE/hold-request"
sh "$script" check >"$FAKE/check-output" 2>&1 &
watcher=$!
for (( attempt=0; attempt<100; attempt++ )); do
	[ ! -e "$FAKE/request-waiting" ] || break
	sleep 0.02
done
if [ -e "$FAKE/request-waiting" ]; then
	sh "$script" country de >"$FAKE/country-output" 2>&1 &
	operator=$!
	sleep 0.1
	expect_eq "$(get proton-pack.main.country)" CH "country while watcher holds the peer lock"
	printf '%s\n' go >"$FAKE/hold-request"
	wait "$operator" || fail "country change: $(cat "$FAKE/country-output")"
else
	fail "watcher did not start its pending request"
fi
wait "$watcher" || fail "watcher check: $(cat "$FAKE/check-output")"
expect_eq "$(get network.protonpack_server.description)" 'DE#1' "peer after overlapping country change"
expect_eq "$(get network.protonpack_server.protonpack_country)" DE "selection after overlapping country change"
echo 1500 >"$FAKE/handshake"
: >"$FAKE/requests"
run check
expect_eq "$(requests)" "" "chosen country remains on the next check"

# Changing the setting directly is visible in status even with a fresh handshake.
run apply
echo 'proton-pack.main.country=CH' >>"$FAKE/uci"
run status
expect_eq "$code" 1 "country mismatch status"
case "$output" in *"state: connecting"*"reason:"*"waiting for the next check"*) ;;
	*) fail "country mismatch reason: $output" ;;
esac
run check
expect_eq "$code" 0 "check reconciles country setting"
expect_eq "$(get network.protonpack_server.description)" 'CH#1' "peer after country reconciliation"

# A refused token is its own failure, and the token never shows up in output or logs.
reset
echo "other" >"$FAKE/token"
run check
expect_eq "$code" 2 "refused token exit"
if grep -rq router-token "$FAKE/log" || [[ "$output" == *router-token* ]]; then
	fail "token printed"
fi

# Status, and the public key for registration.
reset
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run check
run apply
echo 1005 >"$FAKE/handshake"
run status
expect_eq "$code" 0 "status exit while up"
case "$output" in *"state: up"*"server: CH#1"*) ;; *) fail "status output: $output" ;; esac
grep -q 'route get 1.1.1.1 from 192.168.11.3 iif br-lan' "$FAKE/log" ||
	fail "status did not use a non-router source host in its IPv4 lookup"
grep -q 'route get 208.67.222.222 from 192.168.11.3 iif br-lan' "$FAKE/log" ||
	fail "missing second IPv4 lookup"
grep -q 'route get 3000::1 iif br-lan from fd90::1' "$FAKE/log" || fail "missing source-specific IPv6 lookup"
run key
expect_eq "$output" "public-of-private" "public key"

touch "$FAKE/flowtable"
run status
expect_eq "$code" 6 "active firewall flow offloading"
case "$output" in *"flow offloading prevents verifying"*) ;; *) fail "offload status reason: $output" ;; esac
rm "$FAKE/flowtable"
echo eth-wan >"$FAKE/status-egress"
run status
expect_eq "$code" 6 "fresh handshake with WAN egress"
case "$output" in *"state: not routed"*"uses eth-wan"*) ;; *) fail "WAN status reason: $output" ;; esac
rm "$FAKE/status-egress"
touch "$FAKE/ipv6-egress"
run status
expect_eq "$code" 6 "fresh handshake with an effective IPv6 route"
case "$output" in *"IPv6 traffic"*"eth-wan"*) ;; *) fail "IPv6 status reason: $output" ;; esac
rm "$FAKE/ipv6-egress"
touch "$FAKE/ipv6-missing"
run status
expect_eq "$code" 6 "fresh handshake with missing IPv6 rule"
rm "$FAKE/ipv6-missing"
touch "$FAKE/ipv4-unreachable"
run status
expect_eq "$code" 6 "fresh handshake with no effective IPv4 route"
set_time 1500
run status
expect_eq "$code" 1 "stale handshake with the kill switch active"
case "$output" in *"state: down"*) ;; *) fail "down status: $output" ;; esac
rm "$FAKE/ipv4-unreachable"

echo 'proton-pack.main.enabled=0' >>"$FAKE/uci"
run status
expect_eq "$code" 6 "disabled status with a recorded handshake"
case "$output" in *"Routing is disabled"*) ;; *) fail "disabled status reason: $output" ;; esac
echo 'proton-pack.main.enabled=1' >>"$FAKE/uci"
echo 'proton-pack.main.source=unknown' >>"$FAKE/uci"
run status
expect_eq "$code" 6 "unknown source with a recorded handshake"
case "$output" in *"Available networks: proton lan guest"*) ;; *) fail "unknown source status: $output" ;; esac
echo 'proton-pack.main.source=lan' >>"$FAKE/uci"
rm "$FAKE/guard"
run status
expect_eq "$code" 6 "missing forward guard"
case "$output" in *"forward guard is missing"*) ;; *) fail "missing guard reason: $output" ;; esac

# Failed apply keeps the previous guard through subsequent hotplug refreshes.
reset
run apply
echo 'proton-pack.main.source=guest' >>"$FAKE/uci"
touch "$FAKE/fail-reload"
run apply
expect_eq "$code" 1 "failed reload during source transition"
case "$output" in *"existing Proton Pack forward guard remains"*) ;; *) fail "reload failure reason: $output" ;; esac
run refresh-routing
grep -q 'iifname "br-lan"' "$FAKE/guard" || fail "failed apply lost the previous source guard"
rm "$FAKE/fail-reload"
run apply
expect_eq "$code" 0 "successful source transition"
grep -q 'iifname "br-guest"' "$FAKE/guard" || fail "missing replacement source guard"
if grep -q 'iifname "br-lan"' "$FAKE/guard"; then fail "stale guard after successful apply"; fi
reset
echo 'proton-pack.main.source=unknown' >>"$FAKE/uci"
run apply
case "$output" in *"No Proton Pack forward guard is installed"*"can use the WAN"*) ;;
	*) fail "unguarded apply failure reason: $output" ;;
esac

# Startup protection is available before interface discovery; a later check
# completes the pending configuration and loads the live includes.
reset
cp "$FAKE/interfaces.json" "$FAKE/interfaces-ready.json"
printf '{"interface":[]}\n' > "$FAKE/interfaces.json"
run boot-guard
expect_eq "$code" 0 "guard installed before source is up"
grep -q 'input iifname "br-lan".*dport 53 counter drop' "$FAKE/guard" || fail "startup DNS guard"
grep -q 'forward iifname "br-lan" counter drop' "$FAKE/guard" || fail "startup forward guard"
for file in fw4-devices.nft fw4-forward.nft fw4-dns4.nft fw4-dns6.nft; do
	[ -f "$PROTONPACK_RUN_DIR/$file" ] || fail "missing startup include $file"
done
run check
expect_eq "$code" 1 "pending check while the source is unavailable"
[ -f "$PROTONPACK_RUN_DIR/apply-pending" ] || fail "source readiness was not queued for retry"
mv "$FAKE/interfaces-ready.json" "$FAKE/interfaces.json"
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run check
expect_eq "$code" 0 "watcher applies policy when the source becomes available"
[ ! -f "$PROTONPACK_RUN_DIR/apply-pending" ] || fail "completed apply is still pending"
grep -q '^service firewall reload$' "$FAKE/log" || fail "retried apply did not reload firewall"
grep -q 'define protonpack_source = "br-lan"' "$PROTONPACK_RUN_DIR/fw4-devices.nft" ||
	fail "retried apply did not install active includes"

# Only the chosen network's device is routed into the tunnel's table.
reset
echo "proton-pack.main.source=guest" >>"$FAKE/uci"
echo "proton-pack.main.local_prefix=203.0.113.0/24 198.51.100.0/24 2001:db8:20::/64" >>"$FAKE/uci"

run apply
expect_eq "$code" 0 "apply exit"
expect_eq "$(get network.protonpack_tunnel.in)" guest "routed network"
expect_eq "$(get network.protonpack_tunnel.lookup)" "$(get network.protonpack_blackhole.table)" "fallback table"
expect_eq "$(get network.protonpack_blackhole.type)" blackhole "fallback"
expect_eq "$(get network.protonpack_refuse6.action)" unreachable "IPv6"
expect_eq "$(get network.protonpack_local)$(get network.protonpack_local6)" "" "no broad main-table shortcut"
expect_eq "$(get network.proton.nohostroute)" 1 "no peer host route"
expect_eq "$(get network.protonpack_dns_route.dest)" "10.2.0.1/32" "DNS always uses the tunnel table"
expect_eq "$(get firewall.protonpack_devices.position)" table-prepend "shared device definitions"
expect_eq "$(get firewall.protonpack_forward.chain)" forward "exact forwarding hook"
expect_eq "$(get firewall.protonpack_dns.chain)" dstnat "IPv4 DNS hook"
expect_eq "$(get firewall.protonpack_dns6.chain)" input "IPv6 DNS hook"
expect_eq "$(get firewall.protonpack_forward.src)$(get firewall.protonpack_dns.src)$(get firewall.protonpack_dns6.src)" "" "no zone-wide forwarding or DNS"
grep -q 'define protonpack_source = "br-guest"' "$PROTONPACK_RUN_DIR/fw4-devices.nft" || fail "DNS source device"
grep -Fq "iifname \$protonpack_source oifname \$protonpack_tunnel" "$PROTONPACK_RUN_DIR/fw4-forward.nft" ||
	fail "forwarding should match both devices"
grep -Fq "iifname \$protonpack_source ip saddr != @protonpack_brokers" "$PROTONPACK_RUN_DIR/fw4-dns4.nft" ||
	fail "IPv4 DNS should match the source device"
grep -Fq "iifname \$protonpack_source meta nfproto ipv6" "$PROTONPACK_RUN_DIR/fw4-dns6.nft" ||
	fail "IPv6 DNS should match the source device"
expect_eq "$(grep -c '^service ' "$FAKE/log")" 2 "reloads"
grep -q 'iifname "br-guest" oifname "br-lan" ip daddr 203.0.113.0/24 accept' "$FAKE/guard" ||
	fail "guard must match both the destination prefix and local device"
grep -q 'iifname "br-guest" counter drop' "$FAKE/guard" || fail "missing forwarding fallback"
grep -q 'to 192.168.11.0/24 lookup 1001' "$FAKE/log" || fail "missing local route"
if grep -q '172.0.0.0/8\|192.0.2.0/24' "$FAKE/log" "$FAKE/guard"; then
	fail "unconfigured nonlocal route was installed"
fi
grep -q 'ip -4 rule add pref 5300 iif br-guest to 203.0.113.0/24 lookup 1001 protocol 99' "$FAKE/log" ||
	fail "missing trusted IPv4 prefix rule"
grep -q 'ip -6 rule add pref 5300 iif br-guest to 2001:db8:20::/64 lookup 1001 protocol 99' "$FAKE/log" ||
	fail "missing delegated IPv6 prefix rule"
grep -q 'ip -4 route replace 198.51.100.0/24 dev br-lan table 1001 proto 99 metric 10 via 203.0.113.2' "$FAKE/log" ||
	fail "missing configured local route"
if grep -q '10.2.0.0/24\|eth-wan\|remote' "$FAKE/log" "$FAKE/guard"; then
	fail "WAN route or device added to the local exception"
fi

# Interface refresh updates the guard and local prefix rules without reloading netifd.
sed -i 's/br-guest/br-renamed/g' "$FAKE/interfaces.json"
run refresh-routing
expect_eq "$code" 0 "interface refresh exit"
grep -q 'iifname "br-renamed"' "$FAKE/guard" || fail "stale protected device"
grep -q 'ip -4 rule del pref 5300 iif br-guest' "$FAKE/log" || fail "stale local route rule"
grep -q 'define protonpack_source = "br-renamed"' "$PROTONPACK_RUN_DIR/fw4-devices.nft" ||
	fail "stale firewall include device"
expect_eq "$(grep -c '^service network reload$' "$FAKE/log")" 1 "no network reload during interface refresh"
expect_eq "$(grep -c '^service firewall reload$' "$FAKE/log")" 2 "firewall loaded the refreshed device"

# Nothing changed: nothing reloads.
run apply
expect_eq "$(grep -c '^service ' "$FAKE/log")" 3 "reloads without a change"

# The router's own resolver, then a network that does not exist, then off.
echo "proton-pack.main.dns=0" >>"$FAKE/uci"
run apply
expect_eq "$(get firewall.protonpack_dns)$(get firewall.protonpack_dns6)" "" "DNS left to the router"
expect_eq "$(get network.protonpack_dns_route)" "" "DNS route removed"
cp "$FAKE/uci" "$FAKE/before"
echo "proton-pack.main.source=nowhere" >>"$FAKE/uci"
run apply
expect_eq "$code" 1 "unknown network exit"
case "$output" in *"no network 'nowhere'"*) ;; *) fail "unknown network message: $output" ;; esac
expect_eq "$(get network.protonpack_tunnel.in)" guest "routing after a refused apply"
cp "$FAKE/before" "$FAKE/uci"
echo "proton-pack.main.enabled=0" >>"$FAKE/uci"
run apply
if grep -q '^[a-z]*\.protonpack_' "$PROTONPACK_UCI_CONFIG_DIR/network" "$PROTONPACK_UCI_CONFIG_DIR/firewall"; then
	fail "settings left after turning it off"
fi
[ ! -f "$FAKE/guard" ] || fail "forward guard left after turning off"
[ ! -f "$PROTONPACK_RUN_DIR/fw4-devices.nft" ] || fail "firewall include left after turning off"

# A broker on the protected device gets only its current HTTPS and DNS exception.
reset
echo 'proton-pack.main.broker=http://broker.example.test:3000' >>"$FAKE/uci"
printf '192.168.11.50\n192.0.2.10\n' >"$FAKE/broker-addresses"
run apply
expect_eq "$code" 0 "cold-start broker policy"
expect_eq "$(grep -c 'rule add pref 5290 iif br-lan from 192.168.11.50/32' "$FAKE/log")" 3 "broker route count"
grep -q 'ipproto tcp dport 443 lookup main' "$FAKE/log" || fail "broker HTTPS missing"
grep -q 'ipproto tcp dport 53 lookup main' "$FAKE/log" || fail "broker TCP DNS missing"
grep -q 'ipproto udp dport 53 lookup main' "$FAKE/log" || fail "broker UDP DNS missing"
grep -q 'ip saddr @broker_hosts oifname @broker_uplinks tcp dport { 53, 443 } accept' "$FAKE/guard" ||
	fail "broker HTTPS/DNS guard exception is too broad or missing"
grep -q 'add element inet proton_pack_router broker_uplinks { "eth-wan" }' "$FAKE/guard" ||
	fail "broker may only leave through a WAN device"
if grep -q '192.0.2.10' "$FAKE/guard"; then fail "broker exception added for a routed address"; fi
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run connect
expect_eq "$code" 0 "broker connection on protected LAN"
expect_eq "$(grep -c 'rule add pref 5290' "$FAKE/log")" 3 "unchanged broker rules"
echo 1005 >"$FAKE/handshake"
set_time 1010

# A network service restart can clear the live policy without deleting runtime files.
touch "$FAKE/local-guest"
run refresh-routing
expect_eq "$code" 0 "local path refresh before network restart"
grep -q '"dst":"192.168.22.0"' "$FAKE/rules-4" || fail "missing IPv4 local rule"
grep -q '"dst":"fd22::"' "$FAKE/rules-6" || fail "missing IPv6 local rule"
cp "$FAKE/rules-4" "$FAKE/expected-rules-4"
cp "$FAKE/rules-6" "$FAKE/expected-rules-6"
operator_rule='{"priority":5300,"iif":"br-lan","src":"all","dst":"192.168.22.0","dstlen":24,"table":"1001","protocol":"42"}'
printf '%s\n' "$operator_rule" >"$FAKE/rules-4"
printf '%s\n' "$operator_rule" >>"$FAKE/expected-rules-4"
rm "$FAKE/rules-6" "$FAKE/guard"
run check
expect_eq "$code" 0 "regular check repairs cleared kernel policy"
expect_eq "$(sort "$FAKE/rules-4")" "$(sort "$FAKE/expected-rules-4")" "restored IPv4 and broker rules"
expect_eq "$(sort "$FAKE/rules-6")" "$(sort "$FAKE/expected-rules-6")" "restored IPv6 rules"
[ -f "$FAKE/guard" ] || fail "regular check did not restore the guard table"
cp "$FAKE/log" "$FAKE/before"
run check
expect_eq "$code" 0 "regular check accepts healthy kernel policy"
cmp -s "$FAKE/log" "$FAKE/before" || fail "regular check rewrote healthy rules"

rm "$FAKE/rules-6"
run check
expect_eq "$code" 0 "regular check detects missing rules with guard still present"
expect_eq "$(sort "$FAKE/rules-6")" "$(sort "$FAKE/expected-rules-6")" "restored IPv6 rules with guard present"

sed -i '/forward iifname "br-lan" counter drop$/d' "$FAKE/guard"
run check
expect_eq "$code" 0 "regular check detects missing ingress guard with table present"
grep -q 'forward iifname "br-lan" counter drop$' "$FAKE/guard" || fail "regular check did not restore the ingress guard"

printf '192.168.11.51\n' >"$FAKE/broker-addresses"
run check
expect_eq "$code" 0 "broker hostname refresh during a healthy tunnel"
expect_eq "$(grep -c 'rule del pref 5290 iif br-lan from 192.168.11.50/32' "$FAKE/log")" 3 "old broker rules removed"
grep -q '192.168.11.51' "$PROTONPACK_RUN_DIR/fw4-devices.nft" || fail "new broker address missing from fw4"
if grep -q '192.168.11.50' "$FAKE/guard"; then fail "old broker address still permitted"; fi
: >"$FAKE/broker-addresses"
run check
expect_eq "$code" 0 "temporary broker resolution failure"
expect_eq "$(grep -c 'rule del pref 5290 iif br-lan from 192.168.11.51/32' "$FAKE/log")" 3 "unresolved broker rules removed"
if grep -q 'broker_hosts' "$FAKE/guard"; then fail "unresolved broker retained a bypass"; fi

# Own writes must never commit or discard an operator's staged changes.
reset
mkdir -p "$FAKE/staged"
echo 'network.lan.description=operator_pending' >"$FAKE/staged/network"
echo 'firewall.operator_pending=rule' >"$FAKE/staged/firewall"
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run connect
expect_eq "$code" 0 "connect with staged changes"
expect_eq "$(get network.protonpack_server.description)" 'CH#1' "peer committed"
echo 'proton-pack.main.source=unknown' >>"$FAKE/uci"
run apply
expect_eq "$code" 1 "failed apply with staged changes"
expect_eq "$(cat "$FAKE/staged/network" 2>/dev/null || true)" \
	'network.lan.description=operator_pending' "network delta still staged"
expect_eq "$(cat "$FAKE/staged/firewall" 2>/dev/null || true)" \
	'firewall.operator_pending=rule' "firewall delta still staged"
if grep -q operator_pending "$PROTONPACK_UCI_CONFIG_DIR/network" "$PROTONPACK_UCI_CONFIG_DIR/firewall"; then
	fail "operator delta appeared in committed configuration"
fi

# Resume an install that saved the WireGuard interface before adding its zone.
reset
sed -i 's/^network.proton.private_key=private$/network.proton.private_key=existing-router-key/' \
	"$PROTONPACK_UCI_CONFIG_DIR/network"
run install-defaults
expect_eq "$code" 0 "installation resumes after saving the WireGuard key"
expect_eq "$(get network.proton.private_key)" existing-router-key "existing key preserved"
expect_eq "$(get firewall.proton)" zone "missing firewall zone installed"
expect_eq "$(get firewall.proton.name)" proton "installed firewall zone name"
sed -i '/^network.proton.private_key=/d' "$PROTONPACK_UCI_CONFIG_DIR/network"
echo 'firewall.proton.description=keep-this' >>"$PROTONPACK_UCI_CONFIG_DIR/firewall"
run install-defaults
expect_eq "$code" 0 "installation repairs a missing WireGuard key"
expect_eq "$(get network.proton.private_key)" private "missing key generated"
expect_eq "$(get firewall.proton.description)" keep-this "existing firewall zone preserved"

# A hotplug refresh arriving while policy is locked is handled on the next check.
reset
run apply
expect_eq "$code" 0 "apply before interface event"
exec {routing_fd}<"$PROTONPACK_RUN_DIR"
flock -x "$routing_fd"
sed -i 's/br-lan/br-changed/g' "$FAKE/interfaces.json"
run refresh-routing
expect_eq "$code" 0 "hotplug exits while routing is locked"
[ -f "$PROTONPACK_RUN_DIR/routing-refresh-pending" ] || fail "busy interface event was lost"
flock -u "$routing_fd"
exec {routing_fd}<&-
answer /v1/peer 200 "$(peer 'CH#1' CH 198.51.100.1)"
run check
expect_eq "$code" 0 "regular check handles queued interface event"
[ ! -f "$PROTONPACK_RUN_DIR/routing-refresh-pending" ] || fail "processed interface event is still pending"
grep -q 'iifname "br-changed"' "$FAKE/guard" || fail "queued interface device is unprotected"

if [ "$failures" -gt 0 ]; then
	echo "$failures failure(s)" >&2
	exit 1
fi
echo "openwrt: all checks passed"
