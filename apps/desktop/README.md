# Linux Desktop

The enrollment check verifies a registered Linux device can get a signed WireGuard peer from the
Proton Pack broker. The commands report enrollment and available countries. They perform no routing
changes.

Build it with `cargo build --locked -p proton-pack-desktop`. Generate the device's private key
with `wg genkey` and keep the resulting file private. Use `proton-pack-desktop key <private-key-file>`
to print its public key. An administrator registers the public key with `server clients add` and
gives the device its client token and the key printed by `server key` on the trusted broker host.

Give the broker an HTTPS endpoint with a certificate trusted by the desktop, for example through a
reverse proxy on the broker host. Use a private token file and the WireGuard private-key file.
Both files must have mode `0600` or stricter. Save the settings as JSON.

```json
{
  "brokerUrl": "https://vpn.example.net",
  "client": "desktop",
  "brokerKey": "<public key from server key>",
  "tokenFile": "/home/user/.config/proton-pack/token",
  "privateKeyFile": "/home/user/.config/proton-pack/wireguard.key"
}
```

Set `brokerAddress` to an IP address when the HTTPS hostname should resolve to a specific broker.
The connection still verifies the HTTPS hostname and pins the broker's separate signing key.

Run `proton-pack-desktop countries <config>` for the country list or
`proton-pack-desktop check <config> CH` to verify enrollment for a specific country.
Omit the country for the broker's best choice. A successful answer identifies the verified peer
and its signed certificate expiry.

## Route a Linux Desktop

The host service uses the same enrollment. It needs Linux WireGuard, nftables, iproute2,
wireguard-tools, coreutils and systemd-resolved. The broker still runs on the always-on host
and renews Proton certificates. Pin its reachable IPv4 address in `brokerAddress` when using
an HTTPS hostname. The service can use a broker reached through Tailscale.

Install the binary to `/usr/local/bin/proton-pack-desktop` and both supplied units to
`/etc/systemd/system/`. Create the system group `proton-pack`
and add the users allowed to control host routing. Keep the configuration and its directory
under root control. Write the JSON to `/etc/proton-pack/desktop.json` and point it at
root-owned private token and WireGuard key files. Run
`sudo systemctl enable proton-pack-desktop-guard.service` and
`sudo systemctl enable --now proton-pack-desktop.service`. The guard runs before the uplink on
hosts managed by NetworkManager or systemd-networkd. On those systems, a failed boot guard
also prevents the network manager from starting.

Use `proton-pack-desktop on`, `off`, `status`, `countries` and `country CH`. Use
`country any` for the broker's preferred server. The service remembers the enabled state and
country. A country change requires a signed peer from the broker, even when Proton is off.
A rejected selection returns a nonzero exit code and keeps the previous country.
Use `journalctl -u proton-pack-desktop.service` to see state changes, the local user ID
for control actions and the reason a broker request failed. An enabled status reports the user's intent. The separate `routed` field reports a
recent WireGuard handshake, a valid certificate, the tunnel route and both traffic protections.
While enabled, the service restores its nftables guard if it changes. An independent IPv6
policy denies public destinations. If the host already forwards traffic for other devices,
the guard also limits their egress to the tunnel and permitted local destinations.
The service saves the signed peer in its private state file. If the broker is unreachable,
the service can restore that peer after a short outage or restart. It checks the signature,
device key, client, country and deadline before reuse. Turning Proton off clears the saved peer.
Public IPv4 stays blocked when the tunnel is unavailable or the deadline passes. Public IPv6 and
direct DNS are blocked while Proton is on. The host can still reach directly attached private
networks and Tailscale peers. Ordinary routing returns after `off`. Turn Proton off before
disabling and removing both units.

### Recover a Blocked Desktop

If the token, settings or saved state cannot be read, use `proton-pack-desktop status` to
see the failure. The service treats a damaged state file as enabled. Run
`proton-pack-desktop off` to restore ordinary routing and write a disabled state file.
Correct any settings or file permissions, then restart the service before turning Proton on.

If systemd has stopped retrying, run `sudo systemctl reset-failed proton-pack-desktop.service`
and `sudo systemctl start proton-pack-desktop.service`. If the service still cannot start,
stop it and run the installed binary in the foreground.

```sh
sudo systemctl stop proton-pack-desktop.service
sudo install -d -m 0750 -g proton-pack /run/proton-pack
sudo /usr/local/bin/proton-pack-desktop serve /etc/proton-pack/desktop.json
```

In a second terminal run `sudo proton-pack-desktop off` and check that
`sudo proton-pack-desktop status` shows `enabled: false`. Then press Ctrl+C in the first
terminal. Restart the systemd service once the settings are fixed.

### Update or Remove

Build the new binary from the trusted checkout. Turn off the running desktop client before
replacing the binary and the systemd units. Reload systemd, restart the service and turn Proton
back on if desired. Keep `/etc/proton-pack/desktop.json`, the token and private key it references,
and `/var/lib/proton-pack-desktop` in a private backup if you plan to restore the enrollment.

To uninstall, run `proton-pack-desktop off` first and confirm `status` reports `enabled: false`.
Then disable both services and remove the binaries and unit files you installed.

```sh
sudo systemctl disable --now proton-pack-desktop.service proton-pack-desktop-guard.service
sudo rm /etc/systemd/system/proton-pack-desktop.service \
  /etc/systemd/system/proton-pack-desktop-guard.service /usr/local/bin/proton-pack-desktop
sudo systemctl daemon-reload
```

### Local Control

Authorized users can send a single UTF-8 JSON request followed by a newline to
`/run/proton-pack/control.sock`. The available requests are `{"op":"on"}`, `{"op":"off"}`,
`{"op":"status"}`, `{"op":"countries"}`, `{"op":"country","country":"CH"}` and
`{"op":"country","country":null}` for the broker's preferred country. Each reply is one JSON
line with an `ok` boolean and a `result` or `error` field. A result always contains
`version: 1`. The countries result contains the broker's country list. All other results contain
`enabled`, `routed`, `country`, `server`, `serverCountry`, `certificateExpiresAt` in Unix
seconds, and `failure`. Country, server and expiry fields may be null. The `failure` field
contains the latest connection error or null.
