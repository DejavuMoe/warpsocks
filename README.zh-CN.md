# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

一个轻量容器，把 [Cloudflare WARP](https://one.one.one.one/) 变成 SOCKS5 代理（TCP 和 UDP）。

- 支持普通 WARP（无需账号）、WARP+ 和 Cloudflare Zero Trust（service token）
- IPv4 和 IPv6 出口，纯 IPv4 主机也能获得 IPv6 出口
- 内核 WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server)，不使用官方客户端
- distroless 镜像约 5 MB，空闲内存约 8 MiB
- 只注册一次并持久保存身份，隧道异常时自动修复

## 工作原理

```
客户端 ──SOCKS5──▶ hev-socks5-server ──▶ wg0（内核 WireGuard）──▶ Cloudflare WARP ──▶ 互联网
                   （uid 65532）          按 uid 策略路由
```

`warpsocks` 向 Cloudflare 注册设备，在容器的网络命名空间中配置 `wg0`，并把 SOCKS 服务器发出的所有流量
（包括它的 DNS 查询）路由进隧道。容器内的其它流量和宿主机都不经过 WARP。看门狗每 30 秒探测一次隧道，
必要时切换端点、重新注册被删除的设备，或重启容器。

## 环境要求

- Linux 主机，内核 5.6+（内置 WireGuard），支持 nftables
- Docker 及 Compose；容器需要 `NET_ADMIN`

## 快速开始

```sh
mkdir warpsocks && cd warpsocks
curl -fsSLO https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/compose.yaml
curl -fsSL https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/.env.example -o .env
docker compose up -d

curl -x socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

输出中应包含 `warp=on`。身份保存在 `./data`，请保留该目录，避免每次启动都注册新设备。

## 配置

在 `.env` 中设置。敏感项也支持 `*_FILE` 形式（Docker secrets）。

| 变量 | 默认值 | 说明 |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | 端口发布到宿主机的地址（见[对外提供代理](#对外提供代理)） |
| `SOCKS_PORT` | `1080` | SOCKS5 端口（TCP），也是第一个 UDP 中继端口 |
| `UDP_PORT_COUNT` / `UDP_PORT_LAST` | `32` / `1111` | UDP 中继端口 `SOCKS_PORT`..`UDP_PORT_LAST`，两者需保持一致 |
| `SOCKS_USER` / `SOCKS_PASS` | | 启用用户名/密码认证 |
| `WARP_MODE` | `consumer` | `consumer` 或 `zerotrust` |
| `WARP_LICENSE` | | WARP+ 授权码（consumer） |
| `ZT_TEAM` | | Zero Trust 团队名 |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust service token |
| `WARP_EGRESS` | `auto` | `auto`（IPv4 + IPv6）、`ipv4` 或 `ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`、`v4`、`v6` 或固定的 `IP:端口` |
| `WARP_MTU` | `1280` | 隧道 MTU；`1420` 可能略快 |
| `WARP_DNS` | Cloudflare | SOCKS 域名解析使用的 DNS，逗号分隔（经 WARP 查询） |
| `LOG_LEVEL` | `info` | `debug`、`info`、`warn` 或 `error` |

UDP：每个 UDP 中继端口同一时间只承载同一客户端 IP 的一个关联，因此 `UDP_PORT_COUNT` 即每个客户端可同时使用的
UDP 关联数。宿主机与容器的端口号必须相同。

## Zero Trust

1. **创建 service token**：Zero Trust → Access controls → Service credentials → *Create Service Token*，
   记下 Client ID（`….access`）和 Client Secret。
2. **创建策略**：Access controls → Policies → *Add a policy*，**Action 选 Service Auth**，
   Include → *Service Token* → 选择第 1 步的 token。
3. **允许注册**：Team & Resources → Devices → Management → Device enrollment permissions → *Manage*，
   添加该策略并 *Save*。
4. 在 `.env` 中设置：

   ```dotenv
   WARP_MODE=zerotrust
   ZT_TEAM=<team>              # <team>.cloudflareaccess.com
   ZT_CLIENT_ID=<id>.access
   ZT_CLIENT_SECRET=<secret>
   ```

Device profile 中的设置（Split tunnels、Local domain fallback、Service mode）只对官方客户端生效，会被忽略；
隧道协议保持 WireGuard 即可。Gateway 策略不是必需的，未配置时 trace 显示 `gateway=off`，属于正常现象。

## 对外提供代理

默认端口只发布在 `127.0.0.1`，仅宿主机可用。如需共享，把 `BIND_IP` 设为公网或 tailnet 地址，并启用认证。

- **宿主机防火墙不保护已发布的端口。** Docker 在 `prerouting` 对其做 DNAT，流量走 `forward` 路径，
  `input` 链的 `policy drop`（nftables 或 ufw）根本看不到这些流量。如需限制访问，请添加 forward 链，
  例如在你自己的 nftables 表中：

  ```nft
  chain forward {
      type filter hook forward priority filter; policy accept;
      ct status dnat ct original proto-dst 1080-1111 iifname != "tailscale0" drop
  }
  ```

  不要在 `/etc/nftables.conf` 中使用 `flush ruleset`，否则重新加载时会清除 Docker 的规则。
- **tailnet 地址**：容器启动时该地址必须已存在。让 Docker 在 Tailscale 之后启动：

  ```ini
  # /etc/systemd/system/docker.service.d/tailscale.conf
  [Unit]
  After=tailscaled.service
  Wants=tailscaled.service
  ```

## 命令

```sh
docker exec warpsocks warpsocks status        # 注册信息、隧道、IPv4/IPv6 出口
docker exec warpsocks warpsocks healthcheck   # 握手 + 经 SOCKS5 的 TCP 与 UDP
docker exec warpsocks warpsocks diag          # 网卡、路由规则、路由、nftables、WireGuard
docker exec warpsocks warpsocks license <key> # 绑定 WARP+ 授权码
docker exec warpsocks warpsocks unregister    # 在 Cloudflare 删除设备
```

## 性能

在 1 vCPU / 2 GB 的 VPS（Debian 13，内核 6.12）上测得：

| | 结果 |
|---|---|
| 单流下载 | 约 40 MB/s，与宿主机直连相当 |
| 多流 | 受 CPU 限制，约 300–450 Mbit/s，开销在内核 WireGuard 加解密 |
| 内存 | 空闲约 8 MiB；2000 个连接时 hev 约 9.5 MiB |
| 自愈 | 端点被封或 Zero Trust 设备被删后约 1 分钟恢复 |

## 构建

```sh
docker build -t warpsocks .
go test -race ./...
```

发布包中包含静态的 `warpsocks` 与 `hev-socks5-server` 二进制，可在 Docker 之外运行（需要 root 或 `CAP_NET_ADMIN`）。

## 致谢

- [hev-socks5-server](https://github.com/heiher/hev-socks5-server) — SOCKS5 服务器
- [wgcf](https://github.com/ViRb3/wgcf) — consumer 注册 API 与 TLS 指纹
- [wgcf-mesh](https://github.com/AnimMouse/wgcf-mesh) — Zero Trust service token 注册流程

## 免责声明

本项目与 Cloudflare 无关。使用 WARP 须遵守 Cloudflare 的服务条款，本项目仅供个人使用。

## 许可证

[MIT](LICENSE)
