# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

A small container that turns [Cloudflare WARP](https://one.one.one.one/) into a SOCKS5 proxy (TCP and UDP).

- Consumer WARP (no account), WARP+ and Cloudflare Zero Trust (service token)
- IPv4 and IPv6 egress, even on an IPv4-only host
- Kernel WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server); no official client
- ~5 MB distroless image, ~8 MiB memory at idle
- Registers once and keeps the identity; repairs the tunnel on its own

## How it works

```
client ──SOCKS5──▶ hev-socks5-server ──▶ wg0 (kernel WireGuard) ──▶ Cloudflare WARP ──▶ internet
                   (uid 65532)            policy routing by uid
```

`warpsocks` registers a device with Cloudflare, configures `wg0` inside the container's network namespace and
routes everything the SOCKS server sends (including its DNS lookups) through it. Nothing else in the container,
and nothing on the host, is routed through WARP. A watchdog probes the tunnel every 30 seconds and switches
endpoints, re-registers a deleted device, or restarts the container when needed.

## Requirements

- Linux host with kernel 5.6+ (built-in WireGuard) and nftables support
- Docker with Compose; the container needs `NET_ADMIN`

## Quick start

```sh
mkdir warpsocks && cd warpsocks
curl -fsSLO https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/compose.yaml
curl -fsSL https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/.env.example -o .env
docker compose up -d

curl -x socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

The output should contain `warp=on`. The identity is stored in `./data`; keep it to avoid registering a new
device on every start.

## Configuration

Set variables in `.env`. Secrets also accept a `*_FILE` variant (Docker secrets).

| Variable | Default | Description |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | Host address the ports are published on (see [Exposing the proxy](#exposing-the-proxy)) |
| `SOCKS_PORT` | `1080` | SOCKS5 port (TCP) and first UDP relay port |
| `UDP_PORT_COUNT` / `UDP_PORT_LAST` | `32` / `1111` | UDP relay ports `SOCKS_PORT`..`UDP_PORT_LAST`; keep both consistent |
| `SOCKS_USER` / `SOCKS_PASS` | | Enable username/password authentication |
| `WARP_MODE` | `consumer` | `consumer` or `zerotrust` |
| `WARP_LICENSE` | | WARP+ license key (consumer) |
| `ZT_TEAM` | | Zero Trust team name |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust service token |
| `WARP_EGRESS` | `auto` | `auto` (IPv4 + IPv6), `ipv4` or `ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`, `v4`, `v6` or a fixed `IP:port` |
| `WARP_MTU` | `1280` | Tunnel MTU; `1420` can be slightly faster |
| `WARP_DNS` | Cloudflare | Comma-separated resolvers for SOCKS domain names (queried through WARP) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

UDP: each UDP relay port carries one association per client IP at a time, so `UDP_PORT_COUNT` is the number of
concurrent UDP associations per client. Host and container port numbers must be identical.

## Zero Trust

1. **Create a service token**: Zero Trust → Access controls → Service credentials → *Create Service Token*.
   Save the Client ID (`….access`) and Client Secret.
2. **Create a policy**: Access controls → Policies → *Add a policy*, **Action: Service Auth**,
   Include → *Service Token* → the token from step 1.
3. **Allow enrollment**: Team & Resources → Devices → Management → Device enrollment permissions → *Manage*,
   add the policy and *Save*.
4. Set in `.env`:

   ```dotenv
   WARP_MODE=zerotrust
   ZT_TEAM=<team>              # <team>.cloudflareaccess.com
   ZT_CLIENT_ID=<id>.access
   ZT_CLIENT_SECRET=<secret>
   ```

Device profile settings (split tunnels, local domain fallback, service mode) apply to the official client only and
are ignored. Keep the profile's tunnel protocol on WireGuard. Gateway policies are optional; without them the
trace shows `gateway=off`, which is expected.

## Exposing the proxy

By default the ports are published on `127.0.0.1` and only the host can use the proxy. To share it, set
`BIND_IP` to a public or tailnet address and enable authentication.

- **Host firewalls do not protect published ports.** Docker DNATs them in `prerouting`, so the traffic takes the
  `forward` path and an `input` chain with `policy drop` (nftables or ufw) never sees it. To restrict access,
  add a forward chain, for example in your own nftables table:

  ```nft
  chain forward {
      type filter hook forward priority filter; policy accept;
      ct status dnat ct original proto-dst 1080-1111 iifname != "tailscale0" drop
  }
  ```

  Do not use `flush ruleset` in `/etc/nftables.conf`; it removes Docker's rules on reload.
- **Tailnet address**: the address must exist when the container starts. Order Docker after Tailscale:

  ```ini
  # /etc/systemd/system/docker.service.d/tailscale.conf
  [Unit]
  After=tailscaled.service
  Wants=tailscaled.service
  ```

## Commands

```sh
docker exec warpsocks warpsocks status        # registration, tunnel, IPv4/IPv6 egress
docker exec warpsocks warpsocks healthcheck   # handshake + TCP + UDP through SOCKS5
docker exec warpsocks warpsocks diag          # links, rules, routes, nftables, WireGuard
docker exec warpsocks warpsocks license <key> # bind a WARP+ license
docker exec warpsocks warpsocks unregister    # delete the device at Cloudflare
```

## Performance

Measured on a 1 vCPU / 2 GB VPS (Debian 13, kernel 6.12):

| | Result |
|---|---|
| Single-stream download | ~40 MB/s, on par with the host's direct connection |
| Multi-stream | CPU-bound at roughly 300–450 Mbit/s, spent in kernel WireGuard crypto |
| Memory | ~8 MiB at idle; ~9.5 MiB for hev with 2,000 open connections |
| Recovery | blocked endpoint or deleted Zero Trust device: back in about 1 minute |

## Building

```sh
docker build -t warpsocks .
go test -race ./...
```

Release archives contain the static `warpsocks` and `hev-socks5-server` binaries for running outside Docker
(root or `CAP_NET_ADMIN` required).

## Acknowledgements

- [hev-socks5-server](https://github.com/heiher/hev-socks5-server) — the SOCKS5 server
- [wgcf](https://github.com/ViRb3/wgcf) — consumer registration API and TLS fingerprint
- [wgcf-mesh](https://github.com/AnimMouse/wgcf-mesh) — Zero Trust service token enrollment

## Disclaimer

This project is not affiliated with Cloudflare. Use of WARP is subject to Cloudflare's terms of service; it is
intended for personal use.

## License

[MIT](LICENSE)
