# OpenWrt Package

`proton-pack` keeps a WireGuard interface on an OpenWrt router pointed at a Proton VPN server that the `protonvpn` container hands out ([router API](../../docs/deployment-container.md#registering-a-client)). The router holds only its own WireGuard key and a client token. It never signs in to Proton, so it needs no Python, no SRP and no account password.

| File | Installed as | Job |
| --- | --- | --- |
| `files/proton-pack` | `/usr/sbin/proton-pack` | Fetches a peer, writes it into `/etc/config/network`, watches handshakes |
| `files/proton-pack.config` | `/etc/config/proton-pack` | Broker URL, token, country, rotation |
| `files/proton-pack.init` | `/etc/init.d/proton-pack` | Runs `proton-pack watch` under procd while enabled |
| `files/proton-pack.defaults` | `/etc/uci-defaults/90-proton-pack` | First install: interface `proton` with a new key, firewall zone `proton`, LAN forwarding into it |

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
ssh root@router 'chmod +x /usr/sbin/proton-pack /etc/init.d/proton-pack && sh /tmp/90-proton-pack'
```

## Register and Connect

Print the router's public key, register it on the broker with the administrator token, and store the client token the broker answers with.

```bash
ssh root@router proton-pack key
curl --fail -X POST http://192.168.1.2:3000/v1/clients \
  -H "Authorization: Bearer $(sudo cat /etc/proton-pack/admin-token)" \
  -H 'Content-Type: application/json' \
  -d '{"name":"router","publicKey":"<key from the router>"}'
```

On the router, set the broker, the token and a country (empty for the best server anywhere), then start the watcher.

```bash
uci set proton-pack.main.broker='http://192.168.1.2:3000'
uci set proton-pack.main.token='<client token>'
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

## Kill Switch

Switching servers runs `ifup proton`, and the LAN still has its usual forwarding to the WAN zone. To keep LAN traffic off the WAN while the tunnel is down, delete that forwarding so the `proton` zone is the only way out.

```bash
uci show firewall | grep -B2 "dest='wan'"   # find the forwarding with src='lan'
uci delete firewall.<that section>
uci commit firewall && /etc/init.d/firewall restart
```

The router itself still reaches the broker on the LAN and the WireGuard endpoint over the WAN.

## Footprint

The package adds 7.8 KB of shell and configuration. The rest is WireGuard itself (`kmod-wireguard`, `wireguard-tools`), which any WireGuard setup on OpenWrt needs. At runtime the watcher is one `ash` process that sleeps between checks, plus a short `uclient-fetch` when it changes servers. These numbers have not been measured on a router yet; measure on the target with `df /overlay` before and after installing, `free`, and `grep VmRSS /proc/$(pgrep -f 'proton-pack watch')/status`.

## Limits

- IPv4 only, like the addresses Proton hands out.
- One tunnel per router. The tunnel carries all LAN traffic; per-device routing is out of scope.
- `tests/run.sh` runs the script under a POSIX shell against fake `uci`, `wg`, `uclient-fetch` and `jsonfilter` (`make test-openwrt`). It has not run on a router yet.
