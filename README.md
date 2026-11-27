# splitwarp

Opens sites blocked by SNI filtering on macOS. Only the sites you list are touched; all
other traffic goes direct.

> Not a privacy or anonymity tool. When the WARP fallback is used, Cloudflare sees which
> sites you connect to, not the content.

## How it works

- **Split:** the site name at the start of an HTTPS connection is sent in two pieces, so the
  filter cannot read it. The connection goes straight to the site.
- **WARP fallback:** if that fails, or the app only speaks TLS 1.2, the connection goes
  through Cloudflare WARP. WARP is built in (WireGuard in userspace): no VPN interface, no
  conflict with other VPNs.
- **Only listed sites:** a PAC file sends the listed domains to splitwarp's local proxy. For
  apps that ignore proxy settings, `/etc/resolver` points only those domains at splitwarp.
  Connections are passed on, never decrypted.
- Listed domains are looked up over encrypted DNS (DNS-over-HTTPS).

## Install

Needs macOS and Go 1.27+ (`brew install go`).

```bash
git clone https://github.com/dogukanaycicek/splitwarp.git
cd splitwarp
go build -o splitwarp .
./splitwarp install
```

It runs as your user and starts at login. It asks for your password once, for
`/etc/resolver`. Restart apps that were already open.

### WARP fallback (optional)

```bash
wgcf register && wgcf generate
./splitwarp import-warp wgcf-profile.conf
```

[wgcf](https://github.com/ViRb3/wgcf) is an unofficial WARP client. Any WireGuard config
for WARP works.

## Usage

```text
splitwarp list | status | logs
splitwarp enable <service> | disable <service>
splitwarp new <name> <domain>...     e.g. splitwarp new reddit reddit.com redd.it
splitwarp start | stop
splitwarp uninstall
```

Services are JSON files in `~/Library/Application Support/splitwarp/services/`:

```json
{
  "name": "discord",
  "enabled": true,
  "mode": "auto",
  "domains": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"]
}
```

- Domains include their subdomains.
- `mode`: `auto` (split, then WARP), `split` or `warp`.
- Bundled: `discord` (on), `twitter`, `youtube`, `instagram` (off).
- To find a site's domains, look at the failing requests in your browser's developer tools
  (Network tab).

## What it changes

| Where | What |
| --- | --- |
| `~/Library/Application Support/splitwarp/` | Program, services, WARP profile |
| `~/Library/LaunchAgents/local.splitwarp.plist` | Background agent |
| `~/Library/Logs/splitwarp.log` | Log |
| System Settings → Network → Proxies | PAC file on every active network service |
| `/etc/resolver/<domain>` | One file per listed domain |
| `127.0.0.1:47890`, `127.0.0.1:47853` (UDP) | Local proxy and PAC file, DNS |
| Port 443 | Apps that ignore the proxy; connections from other machines are dropped |

`splitwarp uninstall` reverts all of it except the folder with your services.

## Limitations

- UDP is not handled; it goes direct (Discord voice works unless its servers are blocked).
- Apps that ignore the proxy and also use their own DNS or fixed IPs are not covered.
- While splitwarp is stopped, listed sites do not open. Use `uninstall` to turn it off.

## License

[The Unlicense](LICENSE): public domain, do whatever you want with it.
