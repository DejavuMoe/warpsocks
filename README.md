# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

A small container that turns [Cloudflare WARP](https://one.one.one.one/) into a SOCKS5 proxy (TCP and UDP).

- Consumer WARP (no account), WARP+ and Cloudflare Zero Trust (service token)
- IPv4 and IPv6 egress, even on an IPv4-only host
- Kernel WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server); no official client
- ~3.3 MB image download, ~2 MiB memory at idle; about twice the download speed of the official client on one vCPU
- Registers once and keeps the identity; repairs the tunnel on its own

## How it works

```mermaid
flowchart LR
    client(["SOCKS5 client"]) -- "TCP · UDP" --> hev
    subgraph ns["warpsocks container · own network namespace"]
        direction LR
        hev["hev-socks5-server<br/>uid 65532"] -- "policy route<br/>uid 65532 → table 51820" --> wg0["wg0<br/>kernel WireGuard"]
        ctl["warpsocks<br/>control plane · root"] -. "netlink · nftables" .-> wg0
        ctl -. "supervise" .-> hev
    end
    wg0 -- "WireGuard over UDP" --> edge["Cloudflare WARP"] --> net(("Internet"))
    ctl -- "register · refresh<br/>HTTPS, main table" --> api["Cloudflare API"]
```

`warpsocks` registers a device with Cloudflare, configures `wg0` inside the container's network namespace and
routes everything the SOCKS server sends (including its DNS lookups) through it. Nothing else in the container,
and nothing on the host, is routed through WARP. The data path is the kernel and hev; `warpsocks` only sets it up
and watches it. The control plane, hev and kernel WireGuard are all C: static musl binaries, no Go runtime.
nftables rules are replaced atomically, and a fail-closed UID policy rule stays in place while the tunnel is
rebuilt, so the SOCKS server never falls back to the main routing table.

```mermaid
flowchart LR
    start(["start"]) --> id{"identity.json?"}
    id -- "no" --> reg["register device<br/>consumer · Zero Trust"] --> up
    id -- "yes" --> up["configure wg0, routes,<br/>nftables, resolv.conf"]
    up --> run["start hev as uid 65532"] --> probe{{"watchdog · every 30 s<br/>handshake + CONNECT through SOCKS"}}
    probe -- "healthy" --> probe
    probe -- "failing" --> repair
    subgraph repair["repair · next step on each failed check"]
        direction TB
        s1["check registration<br/>re-register if deleted"] --> s2["rotate endpoint<br/>4 ports × IPv4/IPv6"] --> s3["refetch config<br/>rebuild tunnel"] --> s4(["exit<br/>Docker restarts it"])
    end
    repair -. "recovered" .-> probe
```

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

If you create `./data` yourself, keep it owned by root (`sudo chown root:root data && sudo chmod 700 data`): the container runs
without `CAP_DAC_OVERRIDE` and cannot write to a directory owned by another user.

## Configuration

Set variables in `.env`. `ZT_CLIENT_ID`, `ZT_CLIENT_SECRET`, `ZT_JWT`, `SOCKS_USER` and `SOCKS_PASS`
also accept a `*_FILE` variant (Docker secrets).

| Variable | Default | Description |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | Host address the ports are published on (see [Exposing the proxy](#exposing-the-proxy)) |
| `SOCKS_PORT` | `1080` | SOCKS5 port (TCP) and first UDP relay port |
| `UDP_PORT_LAST` | `1111` | Last UDP relay port: the relay ports are `SOCKS_PORT`..`UDP_PORT_LAST` (at most 1024) |
| `UDP_PORT_COUNT` | derived | Optional; when set, warpsocks refuses to start unless it matches `UDP_PORT_LAST` |
| `SOCKS_USER` / `SOCKS_PASS` | | Enable username/password authentication |
| `WARP_MODE` | `consumer` | `consumer` or `zerotrust` |
| `WARP_LICENSE` | | WARP+ license key (consumer); bound automatically at start |
| `ZT_TEAM` | | Zero Trust team name |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust service token |
| `ZT_JWT` | | One-off Access JWT instead of a service token (cannot re-register on its own) |
| `WARP_EGRESS` | `auto` | `auto` (IPv4 + IPv6), `ipv4` or `ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`, `v4`, `v6` or a fixed `IP:port` |
| `WARP_MTU` | `1280` | Tunnel MTU; `1420` can be slightly faster |
| `WARP_DNS` | Cloudflare | Comma-separated resolvers for SOCKS domain names (queried through WARP) |
| `WARP_RESERVED` | `on` | Write the client ID into WireGuard's reserved bytes, like the official client |
| `SOCKS_WORKERS` | `0` | hev worker threads; `0` = min(CPUs, 4) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

UDP: each UDP relay port carries one association per client IP at a time, so the number of relay ports is
the number of concurrent UDP associations per client. Host and container port numbers must be identical.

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

```mermaid
sequenceDiagram
    participant W as warpsocks
    participant A as team.cloudflareaccess.com
    participant D as Cloudflare device API
    W->>A: GET /warp (service token headers)
    A-->>W: 302 com.cloudflare.warp://…?token=JWT
    W->>D: POST /v0/reg (WireGuard public key, JWT)
    D-->>W: device id, addresses, peer key, endpoints
    Note over W: identity.json (0600), tunnel up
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
docker exec warpsocks warpsocks status        # registration, tunnel, IPv4/IPv6 egress; exit 1 when degraded
docker exec warpsocks warpsocks status --json # the same as JSON (for scripts and monitoring)
docker exec warpsocks warpsocks healthcheck   # storage + refresh + handshake + TCP + UDP through SOCKS5
docker exec warpsocks warpsocks diag          # links, rules, routes, nftables, WireGuard
docker exec warpsocks warpsocks register      # register now if there is no identity yet
docker exec -i warpsocks warpsocks license - < key.txt  # bind a WARP+ license (key on stdin)
docker exec warpsocks warpsocks unregister    # delete the device at Cloudflare
docker exec warpsocks warpsocks version
```

Startup, `healthcheck` and registered `status` checks create and remove an empty temporary file in `DATA_DIR`. Fix the host directory permissions if startup retries. Two consecutive identity refresh failures also degrade health until a refresh succeeds or the service restarts.

`license <key>` also works, but puts the key in your shell history; setting `WARP_LICENSE` is simpler still.
After `unregister` the running service registers a new device on its next health check: stop the container
(`docker compose down`) if you want it gone for good.

## Performance

Compared with [cmj2002/warp-docker](https://github.com/cmj2002/warp-docker) (official `warp-svc` + GOST) on the
same 1 vCPU VPS (warpsocks v0.1.x; Geekbench 5 single-core ≈ 400, 2 GB RAM, Debian 13, kernel 6.12, consumer WARP via LAX), one
container at a time. Each figure is the mean of 5 rounds; latency is the mean of 50 samples. Memory is the
container's cgroup usage without page cache, as `docker stats` reports it.

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#b8b8b8, #f38020"}}}}%%
xychart-beta
    title "Memory, MiB (lower is better) · orange: warpsocks, grey: warp-docker"
    x-axis ["idle", "4 downloads", "1,000 connections"]
    y-axis "MiB" 0 --> 150
    bar [78.2, 84.0, 145.0]
    bar [5.1, 10.4, 23.3]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#f38020, #b8b8b8"}}}}%%
xychart-beta
    title "Throughput, MB/s (higher is better) · orange: warpsocks, grey: warp-docker"
    x-axis ["download", "upload", "4 parallel downloads"]
    y-axis "MB/s" 0 --> 50
    bar [43.7, 41.1, 32.7]
    bar [22.6, 26.3, 17.3]
```

| | warpsocks v0.1.x | warp-docker |
|---|---|---|
| Image download (amd64, compressed) | **5.1 MB** | 386.4 MB |
| Memory: idle / 4 downloads / 1,000 connections | **5.1 / 10.4 / 23.3 MiB** | 78.2 / 84.0 / 145.0 MiB |
| CPU at idle | **0.24 %** | 2.0 % |
| Download / upload, one stream | **43.7 / 41.1 MB/s** | 22.6 / 26.3 MB/s |
| Download, 4 streams (host CPU) | **32.7 MB/s** (84 %) | 17.3 MB/s (81 %) |
| TLS handshake through the proxy (direct: 25 ms) | **33.9 ms** | 40.1 ms |
| UDP DNS round trip (direct: 1.7 ms) | **2.8 ms** | no reply |
| Restart until traffic flows | 3.8–24 s, median 9.2 s | 13.1–13.6 s |

The host's own connection measured 48–91 MB/s in the same runs. With one vCPU, kernel WireGuard crypto is the
limit, so four streams get less than one. warpsocks configures the tunnel within 0.1 s of starting; when the device
was connected moments before, Cloudflare sometimes holds back data for about 15 s, which is where the restart
range comes from. After a blocked endpoint or a deleted Zero Trust device, traffic is back in about a minute.

Since v0.2.0, the C11 control-plane rewrite further reduces the amd64 compressed image download to 3.3 MB and idle
memory to about 2 MiB, with the same kernel WireGuard + hev data path and a drop-in compatible configuration and
identity.

## Building

```sh
docker build -t warpsocks .
make test
```

`make test` runs all C11 unit tests with ASan + UBSan and needs `gcc`, `make` and the OpenSSL development headers;
`make static` builds the static binary. Release archives contain the static `warpsocks` and `hev-socks5-server` binaries for running outside Docker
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
