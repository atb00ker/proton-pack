# OpenWrt Package

`proton-pack` keeps a WireGuard interface on an OpenWrt router pointed at a Proton VPN server that the `protonvpn` container hands out ([router API](../../docs/deployment-container.md#registering-a-client)). The router holds only its own WireGuard key and a client token. It never signs in to Proton, so it needs no Python, no SRP and no account password.

| File | Installed as | Job |
| --- | --- | --- |
| `files/proton-pack` | `/usr/sbin/proton-pack` | Fetches a peer, writes it into `/etc/config/network`, watches handshakes, routes the chosen network |
| `files/proton-pack.config` | `/etc/config/proton-pack` | Broker URL, token, network, country, rotation |
| `files/proton-pack.init` | `/etc/init.d/proton-pack` | Installs startup protection and runs the routing watcher under procd while enabled |
| `files/proton-pack.defaults` | `/etc/uci-defaults/90-proton-pack` | First install: interface `proton` with a new key and its own routing table, firewall zone `proton` |
| `files/proton-pack.iface` | `/etc/hotplug.d/iface/99-proton-pack` | Refreshes routing when interfaces or their addresses change |

Dependencies are `kmod-wireguard`, `wireguard-tools`, `ip-full`, `firewall4`, `resolveip`, `jsonfilter`, `uclient-fetch`, `coreutils-timeout` and `usign`. An `https` broker URL also needs an SSL library for `uclient-fetch` (`libustream-mbedtls`).

## Install

Build the package with the [OpenWrt SDK](https://openwrt.org/docs/guide-developer/toolchain/using_the_sdk) for the router's release, linking this directory as `package/proton-pack`, then copy the package to the router and install it.

```bash
ln -s "$PWD/apps/openwrt" <sdk>/package/proton-pack
make -C <sdk> package/proton-pack/compile
```

Without the SDK, install the dependencies on the router and copy the files by hand. OpenSSH's `scp -O` uses the SCP protocol supported by OpenWrt. Use `apk add` with the same package names instead of `opkg install` on OpenWrt 25.12 and newer.

```bash
# on the router (opkg on OpenWrt 24.10 and older, apk from 25.12)
opkg update && opkg install kmod-wireguard wireguard-tools ip-full firewall4 resolveip jsonfilter uclient-fetch coreutils-timeout usign
# from a computer with this repository
scp -O apps/openwrt/files/proton-pack root@router:/usr/sbin/proton-pack
scp -O apps/openwrt/files/proton-pack.config root@router:/tmp/proton-pack.config
ssh root@router 'umask 077; test -f /etc/config/proton-pack || cp /tmp/proton-pack.config /etc/config/proton-pack'
scp -O apps/openwrt/files/proton-pack.init root@router:/etc/init.d/proton-pack
scp -O apps/openwrt/files/proton-pack.defaults root@router:/tmp/90-proton-pack
scp -O apps/openwrt/files/proton-pack.iface root@router:/etc/hotplug.d/iface/99-proton-pack
ssh root@router 'chmod +x /usr/sbin/proton-pack /etc/init.d/proton-pack /etc/hotplug.d/iface/99-proton-pack && sh /tmp/90-proton-pack && /etc/init.d/network restart'
```

The restart makes the network service load WireGuard support; connections drop for a moment.

## Register and Connect

Print the router's WireGuard public key. On the broker host, register it and read the broker's signing public key. Copy the signing key directly from the trusted host as part of setup.

```bash
ssh root@router proton-pack key
sudo docker exec protonvpn /server clients add router '<key from the router>'
sudo docker exec protonvpn /server key
```

On the router, set the broker, its pinned signing key, the client name and token, and the network and country to use.

```bash
uci set proton-pack.main.broker='http://192.168.1.2:3000'
uci set proton-pack.main.token='<client token>'
uci set proton-pack.main.client='router'
uci set proton-pack.main.broker_key='<public key printed by /server key>'
uci set proton-pack.main.source='guest'
uci set proton-pack.main.country='CH'
uci set proton-pack.main.enabled='1'
uci commit proton-pack
/etc/init.d/proton-pack enable
/etc/init.d/proton-pack start
proton-pack status
```

`proton-pack country DE` switches countries (`any` for the best server); the country is stored only when the broker found a server there. `rotate_hours` moves to another server every N hours.

Before changing peers, the router checks the broker signature, request challenge, client WireGuard key, requested country, and certificate expiry. A stolen client token can request peers, countries, and status for that registration. It cannot register or remove clients or sign a peer as the broker.

## Behavior

- The watcher checks every minute using UCI settings, the stored peer, `wg show`, and broker route refreshes. A new peer also requires an HTTP request, signature verification, and WireGuard and UCI updates. Without a handshake for three minutes (30 seconds for a new server) it asks the broker for another server in the same country, avoiding the current one.
- When the broker cannot be reached, the current server stays configured, so the tunnel keeps working while the container is down or restarting. After a reboot the configured server is kept while it answers.
- Handshake grace periods and rotation use system uptime, so correcting the wall clock does not trigger a server change.
- Exit codes identify a refused token (2), a country without servers (3), a broker that cannot hand out a server (4), and an unreachable broker (5). Logs are available through `logread -e proton-pack`.
- `proton-pack status` reports `up` and exits 0 when a fresh handshake, the source forward guard, IPv4 routes through the tunnel, and the IPv6 block all agree. It reports `not routed` with a reason and exits 6 when the source protection cannot be verified.
- The token is sent as the HTTP Basic password, because `uclient-fetch` cannot set headers, and is never printed or logged. It appears briefly in the process list while a request runs; on a router only root can run commands. The private key and the token live in `/etc/config/network` and `/etc/config/proton-pack`, both mode `0600`.

## One Network Through the Tunnel

`source` names the one network in `/etc/config/network` whose traffic uses Proton: `lan` by default, or for example `guest`. Every other network, and the router itself, keeps the WAN. `proton-pack apply` writes this and the service runs it at each start and after a change to `/etc/config/proton-pack`:

| Setting | Job |
| --- | --- |
| Interface `proton` with `ip4table 1000` and `nohostroute 1` | The tunnel default goes into its own table and the peer endpoint uses ordinary router routing |
| DNS rule at priority 5299 | When DNS redirection is enabled, Proton DNS always uses the tunnel table |
| Source rules at priority 5300 | Known local IPv4 and IPv6 destinations use the dedicated local table 1001 |
| Source rule at priority 5301 | Other IPv4 destinations use the tunnel table |
| `route` type `blackhole` in that table | Kill switch: with the tunnel down, traffic is dropped instead of leaving through the WAN |
| IPv6 source rule at priority 5301 | Nonlocal IPv6 traffic is refused |
| Early nftables forward guard | Traffic received on the selected source device may leave only through the tunnel, a trusted local device, or Tailscale |
| Firewall4 forward include | Allows forwarding from the source device to `proton` |
| Firewall4 DNS includes | The source device's IPv4 DNS goes to Proton's resolver in the tunnel and its access to the router's IPv6 DNS is closed |

The priorities come after the rules of `tailscaled` (5210 to 5270), so tailnet addresses use `tailscale0` when the router also runs Tailscale.

When the broker is on the source network, its current local IPv4 addresses can reach the WAN on TCP 443 and TCP or UDP 53. This lets the broker contact Proton and resolve names while the tunnel is down. Its DNS requests skip the tunnel DNS redirect. The router resolves the broker again before fetching a peer and during its regular checks, so changes to the broker hostname or address update the exception. Other source devices remain subject to the tunnel routing and forward guard.

The local table uses private, shared, and link-local prefixes on static local interfaces. To preserve a route outside those ranges, list its exact kernel prefix with `uci add_list proton-pack.main.local_prefix=2001:db8:20::/64`. The route must still be on an eligible local device. To include a local interface with another protocol, use `uci add_list proton-pack.main.local_network=iot` with its logical network name. Keep uplinks out of this list. The router refreshes these exceptions when interfaces change.

Disable Firewall4 software and hardware flow offloading before enabling Proton Pack routing. Offloaded connections can bypass the forward guard.

With the DNS redirect the source network cannot resolve local names. `dns 0` leaves DNS to the router's resolver, which knows them but asks the internet provider's servers over the WAN. Other networks in the same firewall zone retain their own DNS and forwarding. Device changes refresh the Firewall4 includes. For first-boot protection, set the source
network's `device` in `/etc/config/network` to a stable device name. If netifd provides the
name dynamically, subsequent boots can reuse the last successfully applied device. The
watcher retries incomplete setup while waiting for netifd.

The kill switch stays while the service is stopped. `enabled 0` followed by `/etc/init.d/proton-pack restart` removes these settings, and the source network uses the WAN again.

```bash
uci set proton-pack.main.source='guest'
uci commit proton-pack
/etc/init.d/proton-pack restart
```

## Update or Remove

For an update, install the new package with the package manager or repeat the manual file copy.
The manual copy keeps `/etc/config/proton-pack` if it already exists, including its token, pinned
broker key and enabled setting. Restart `/etc/init.d/proton-pack` after updating and check
`proton-pack status`. Back up `/etc/config/proton-pack` and `/etc/config/network` privately before
an update. The latter contains the WireGuard private key.

Before uninstalling, set the service to disabled and apply that setting while its program is
still installed. This removes its routing policy and returns the source network to its WAN route.

```sh
uci set proton-pack.main.enabled='0'
uci commit proton-pack
proton-pack apply && /etc/init.d/proton-pack stop && /etc/init.d/proton-pack disable
```

After a successful apply, use `opkg remove proton-pack` or `apk del proton-pack` for a packaged
installation. For a manual installation remove the files listed above. To also drop the default
interface and zone, remove `network.proton`, `network.protonpack_server` and `firewall.proton` from
UCI, commit `network` and `firewall`, and reload both services. Keep a private configuration backup
if the router will use the same registration again.

## Footprint

The package installs shell and configuration files. Its additional disk use depends on whether WireGuard, Firewall4, and `ip-full` are already installed. At runtime the watcher is one `ash` process that sleeps between checks, plus `uclient-fetch` when it changes servers. Measure installed disk and memory use on the target with `df /overlay` before and after installing, `free`, and `grep VmRSS /proc/$(pgrep -f 'proton-pack watch')/status`.

## Limits

- IPv4 only, like the addresses Proton hands out.
- One tunnel per router, for one network; per-device routing is out of scope.
- A port forwarded from the WAN to a device on the source network does not work, because its answers go into the tunnel.
- `tests/run.sh` runs the script under a POSIX shell against fake `uci`, `wg`, `uclient-fetch` and `jsonfilter` (`make test-openwrt`). ZTNET's `scripts/test-openwrt.sh` runs the package in a booted OpenWrt 25.12 container beside `tailscaled`. It has not run on a router yet.

## Development layout

The router CLI stays in one installed script so manual and packaged upgrades replace its
broker, routing and diagnostics code together. The init and hotplug entry points already
call that script separately.
