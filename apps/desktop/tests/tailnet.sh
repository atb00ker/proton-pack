#!/usr/bin/env bash
# Sourced by run.sh in the optional real Tailscale test.
hs() { "$tailnet_tools/headscale" -c "$work/headscale.yaml" "$@"; }
ts() {
  local node=$1
  shift
  ip netns exec "$node" "$tailnet_tools/tailscale" --socket="$work/$node/socket" "$@"
}
tail_reaches() { in_desktop ping -c1 -W2 "$peer_ip" >/dev/null 2>&1; }
setup_tailnet() {
  attach peer 192.168.78
  sysctl -qw net.ipv4.ip_forward=1
  cat > "$work/headscale.yaml" <<YAML
server_url: http://192.168.77.1:8080
listen_addr: 192.168.77.1:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: $work/noise.key
prefixes:
  v4: 100.64.0.0/10
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: lab
    region_name: Test
    stun_listen_addr: 192.168.77.1:3478
    private_key_path: $work/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 192.168.77.1
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: $work/headscale.db
dns:
  magic_dns: true
  base_domain: tailnet.example
  override_local_dns: false
unix_socket: $work/headscale.sock
disable_check_updates: true
YAML
  "$tailnet_tools/headscale" -c "$work/headscale.yaml" serve >"$work/headscale.log" 2>&1 &
  pids+=("$!")
  headscale_ready() { hs users list >/dev/null 2>&1; }
  wait_for 15 headscale_ready || fail "Headscale did not start"
  hs users create ci --email ci@example.test >/dev/null
  local node key
  for node in desktop peer; do
    mkdir "$work/$node"
    ip netns exec "$node" "$tailnet_tools/tailscaled" --no-logs-no-support \
      --state="$work/$node/state" --statedir="$work/$node" --socket="$work/$node/socket" \
      --tun=tailscale0 >"$work/$node.log" 2>&1 &
    pids+=("$!")
    wait_for 15 test -S "$work/$node/socket" || fail "Tailscale did not start for $node"
    key=$(hs preauthkeys create --user 1 --expiration 1h | tail -n 1)
    ts "$node" up --timeout=45s --login-server=http://192.168.77.1:8080 --auth-key="$key" \
      --hostname="$node" --accept-dns=false || fail "Tailscale enrollment failed"
  done
  peer_ip=$(ts peer ip -4)
  wait_for 30 tail_reaches || fail "No baseline peer traffic over Tailscale"
}
