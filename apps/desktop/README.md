# Linux Desktop Enrollment Check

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
