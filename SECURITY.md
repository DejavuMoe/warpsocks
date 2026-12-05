# Security Policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/DejavuMoe/warpsocks/security/advisories/new).
Do not open a public issue.

Include the affected version, your configuration (with secrets removed) and steps to reproduce.
You will get an initial response within 7 days.

## Scope

In scope: warpsocks itself, its container image and release archives, including the bundled
hev-socks5-server build. Issues in Cloudflare WARP itself should be reported to Cloudflare.

## Hardening notes

- The proxy is published on `127.0.0.1` by default. When exposing it, set `SOCKS_USER` / `SOCKS_PASS`
  and restrict access with a `forward` firewall rule (host `input` rules do not apply to Docker-published ports).
- `data/identity.json` contains the WireGuard private key and API token. It is written with mode `0600`;
  keep the directory private.
- The SOCKS server runs as an unprivileged user (uid 65532) with a minimal, isolated environment, so secrets in
  warpsocks' own environment are not inherited; only the control process holds `NET_ADMIN`.
- A fail-closed UID policy rule keeps that uid from using the main routing table while the tunnel is rebuilt, and
  secrets held in memory are zeroized after use.
