# OpenWrt Package

`proton-pack` keeps a WireGuard interface on an OpenWrt router pointed at a Proton VPN server that the `protonvpn` container hands out ([router API](../../docs/deployment-container.md#registering-a-client)). The router holds only its own WireGuard key and a client token. It never signs in to Proton, so it needs no Python, no SRP and no account password.

| File | Installed as | Job |
| --- | --- | --- |
| `files/proton-pack` | `/usr/sbin/proton-pack` | Fetches a peer, writes it into `/etc/config/network`, watches handshakes, routes the chosen network |
| `files/proton-pack.config` | `/etc/config/proton-pack` | Broker URL, token, network, country, rotation |
| `files/proton-pack.init` | `/etc/init.d/proton-pack` | Runs `proton-pack apply`, then `proton-pack watch` under procd while enabled |
| `files/proton-pack.defaults` | `/etc/uci-defaults/90-proton-pack` | First install: interface `proton` with a new key and its own routing table, firewall zone `proton` |

Dependencies are `kmod-wireguard`, `wireguard-tools`, `jsonfilter` and `uclient-fetch`; the last two ship with OpenWrt. An `https` broker URL also needs an SSL library for `uclient-fetch` (`libustream-mbedtls`); a broker on the LAN over `http` does not.

## Install

Build the package with the [OpenWrt SDK](https://openwrt.org/docs/guide-developer/toolchain/using_the_sdk) for the router's release, linking this directory as `package/proton-pack`, then copy the package to the router and install it.

```bash
ln -s "$PWD/apps/openwrt" <sdk>/package/proton-pack
make -C <sdk> package/proton-pack/compile
```

Without the SDK, install the dependencies on the router and copy the files by hand.

```bash
# on the router (opkg on OpenWrt 24.10 and older, apk from 25.12)
opkg update && opkg install kmod-wireguard wireguard-tools
# from a computer with this repository
scp apps/openwrt/files/proton-pack root@router:/usr/sbin/proton-pack
scp apps/openwrt/files/proton-pack.config root@router:/etc/config/proton-pack
scp apps/openwrt/files/proton-pack.init root@router:/etc/init.d/proton-pack
scp apps/openwrt/files/proton-pack.defaults root@router:/tmp/90-proton-pack
ssh root@router 'chmod +x /usr/sbin/proton-pack /etc/init.d/proton-pack && sh /tmp/90-proton-pack && /etc/init.d/network restart'
```

The restart makes the network service load WireGuard support; connections drop for a moment.

## Register and Connect

Print the router's public key, register it on the broker with the administrator token, and store the client token the broker answers with.

```bash
ssh root@router proton-pack key
curl --fail -X POST http://192.168.1.2:3000/v1/clients \
  -H "Authorization: Bearer $(sudo cat /etc/proton-pack/admin-token)" \
  -H 'Content-Type: application/json' \
  -d '{"name":"router","publicKey":"<key from the router>"}'
```

On the router, set the broker, the token, the network to send through Proton and a country (empty for the best server anywhere), then start the service.

```bash
uci set proton-pack.main.broker='http://192.168.1.2:3000'
uci set proton-pack.main.token='<client token>'
uci set proton-pack.main.source='guest'
uci set proton-pack.main.country='CH'
uci set proton-pack.main.enabled='1'
uci commit proton-pack
/etc/init.d/proton-pack enable
/etc/init.d/proton-pack start
proton-pack status
```

`proton-pack country DE` switches countries (`any` for the best server); the country is stored only when the broker found a server there. `rotate_hours` moves to another server every N hours.

## Behavior

- The watcher checks every minute. Without a handshake for three minutes (30 seconds for a new server) it asks the broker for another server in the same country, avoiding the current one.
- When the broker cannot be reached, the current server stays configured, so the tunnel keeps working while the container is down or restarting. After a reboot the configured server is kept while it answers.
- Failures are told apart in `logread -e proton-pack` and in the exit code: 2 the token was refused, 3 no servers in that country, 4 the broker cannot hand out a server (check its `/v1/status`), 5 the broker is unreachable. `proton-pack status` exits 0 only while handshakes are fresh.
- The token is sent as the HTTP Basic password, because `uclient-fetch` cannot set headers, and is never printed or logged. It appears briefly in the process list while a request runs; on a router only root can run commands. The private key and the token live in `/etc/config/network` and `/etc/config/proton-pack`, both mode `0600`.

## One Network Through the Tunnel

`source` names the one network in `/etc/config/network` whose traffic uses Proton: `lan` by default, or for example `guest`. Every other network, and the router itself, keeps the WAN. `proton-pack apply` writes this and the service runs it at each start and after a change to `/etc/config/proton-pack`:

| Setting | Job |
| --- | --- |
| Interface `proton` with `ip4table 1000` | The tunnel's default route stays out of the main table |
| `rule` priority 5300 | Traffic from the source network to other local networks uses the main table, but not its default route |
| `rule` priority 5301 | Everything else from the source network uses the tunnel's table |
| `route` type `blackhole` in that table | Kill switch: with the tunnel down, traffic is dropped instead of leaving through the WAN |
| `rule6` | Proton is IPv4 only, so the source network's IPv6 internet traffic is refused, not sent through the WAN |
| Firewall `forwarding` | From the source network's zone to `proton` |
| Firewall `redirect` and `rule` | The source network's IPv4 DNS goes to Proton's resolver in the tunnel, and the router's IPv6 DNS is closed to it |

The priorities come after the rules of `tailscaled` (5210 to 5270), so tailnet addresses stay out of the tunnel when the router also runs Tailscale.

With the DNS redirect the source network cannot resolve local names. `dns 0` leaves DNS to the router's resolver, which knows them but asks the internet provider's servers over the WAN.

The kill switch stays while the service is stopped. `enabled 0` followed by `/etc/init.d/proton-pack restart` removes these settings, and the source network uses the WAN again.

```bash
uci set proton-pack.main.source='guest'
uci commit proton-pack
/etc/init.d/proton-pack restart
```

## Footprint

The package adds 11.5 KB of shell and configuration. The rest is WireGuard itself (`kmod-wireguard`, `wireguard-tools`), which any WireGuard setup on OpenWrt needs. At runtime the watcher is one `ash` process that sleeps between checks, plus a short `uclient-fetch` when it changes servers. These numbers have not been measured on a router yet; measure on the target with `df /overlay` before and after installing, `free`, and `grep VmRSS /proc/$(pgrep -f 'proton-pack watch')/status`.

## Limits

- IPv4 only, like the addresses Proton hands out.
- One tunnel per router, for one network; per-device routing is out of scope.
- A port forwarded from the WAN to a device on the source network does not work, because its answers go into the tunnel.
- `tests/run.sh` runs the script under a POSIX shell against fake `uci`, `wg`, `uclient-fetch` and `jsonfilter` (`make test-openwrt`). ZTNET's `scripts/test-openwrt.sh` runs the package in a booted OpenWrt 25.12 container beside `tailscaled`. It has not run on a router yet.
