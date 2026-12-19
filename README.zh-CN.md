# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

一个轻量容器，把 [Cloudflare WARP](https://one.one.one.one/) 变成 SOCKS5 代理（TCP 和 UDP）。

- 支持普通 WARP（无需账号）、WARP+ 和 Cloudflare Zero Trust（service token）
- IPv4 和 IPv6 出口，纯 IPv4 主机也能获得 IPv6 出口
- 内核 WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server)，不使用官方客户端
- 镜像下载约 3.3 MB，空闲内存约 2 MiB；单 vCPU 下下载速度约为官方客户端的两倍
- 只注册一次并持久保存身份，隧道异常时自动修复

## 工作原理

```mermaid
flowchart LR
    client(["SOCKS5 客户端"]) -- "TCP · UDP" --> hev
    subgraph ns["warpsocks 容器 · 独立网络命名空间"]
        direction LR
        hev["hev-socks5-server<br/>uid 65532"] -- "策略路由<br/>uid 65532 → 表 51820" --> wg0["wg0<br/>内核 WireGuard"]
        ctl["warpsocks<br/>控制面 · root"] -. "netlink · nftables" .-> wg0
        ctl -. "守护" .-> hev
    end
    wg0 -- "WireGuard over UDP" --> edge["Cloudflare WARP"] --> net(("互联网"))
    ctl -- "注册 · 刷新<br/>HTTPS，走 main 表" --> api["Cloudflare API"]
```

`warpsocks` 向 Cloudflare 注册设备，在容器的网络命名空间中配置 `wg0`，并把 SOCKS 服务器发出的所有流量
（包括它的 DNS 查询）路由进隧道。容器内的其它流量和宿主机都不经过 WARP。数据通路只有内核和 hev，`warpsocks`
只负责配置和看护。控制面、hev 与内核 WireGuard 均为 C：静态 musl 二进制，无 Go 运行时。nftables 规则原子替换，
重建隧道期间保留 fail-closed 的 UID 策略规则，SOCKS 服务器不会回落到 main 路由表。

```mermaid
flowchart LR
    start(["启动"]) --> id{"identity.json？"}
    id -- "无" --> reg["注册设备<br/>普通 WARP · Zero Trust"] --> up
    id -- "有" --> up["配置 wg0、路由、<br/>nftables、resolv.conf"]
    up --> run["以 uid 65532 启动 hev"] --> probe{{"看门狗 · 每 30 秒<br/>握手 + 经 SOCKS CONNECT"}}
    probe -- "健康" --> probe
    probe -- "失败" --> repair
    subgraph repair["修复 · 每次检查失败执行下一步"]
        direction TB
        s1["检查注册<br/>被删则重新注册"] --> s2["轮换端点<br/>4 个端口 × IPv4/IPv6"] --> s3["重新获取配置<br/>重建隧道"] --> s4(["退出<br/>由 Docker 重启"])
    end
    repair -. "已恢复" .-> probe
```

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

如果自行创建 `./data`，请保持其属主为 root（`sudo chown root:root data && sudo chmod 700 data`）：容器不具备 `CAP_DAC_OVERRIDE`，
无法写入属于其他用户的目录。

## 配置

在 `.env` 中设置。`ZT_CLIENT_ID`、`ZT_CLIENT_SECRET`、`ZT_JWT`、`SOCKS_USER` 与 `SOCKS_PASS` 也支持
`*_FILE` 形式（Docker secrets）。

| 变量 | 默认值 | 说明 |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | 端口发布到宿主机的地址（见[对外提供代理](#对外提供代理)） |
| `SOCKS_PORT` | `1080` | SOCKS5 端口（TCP），也是第一个 UDP 中继端口 |
| `UDP_PORT_LAST` | `1111` | 最后一个 UDP 中继端口：中继端口为 `SOCKS_PORT`..`UDP_PORT_LAST`（最多 1024 个） |
| `UDP_PORT_COUNT` | 自动推算 | 可选；若设置，与 `UDP_PORT_LAST` 不一致时拒绝启动 |
| `SOCKS_USER` / `SOCKS_PASS` | | 启用用户名/密码认证 |
| `WARP_MODE` | `consumer` | `consumer` 或 `zerotrust` |
| `WARP_LICENSE` | | WARP+ 授权码（consumer）；启动时自动绑定 |
| `ZT_TEAM` | | Zero Trust 团队名 |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust service token |
| `ZT_JWT` | | 一次性 Access JWT，可代替 service token（无法自行重新注册） |
| `WARP_EGRESS` | `auto` | `auto`（IPv4 + IPv6）、`ipv4` 或 `ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`、`v4`、`v6` 或固定的 `IP:端口` |
| `WARP_MTU` | `1280` | 隧道 MTU；`1420` 可能略快 |
| `WARP_DNS` | Cloudflare | SOCKS 域名解析使用的 DNS，逗号分隔（经 WARP 查询） |
| `WARP_RESERVED` | `on` | 像官方客户端一样把 client ID 写入 WireGuard 保留字节 |
| `SOCKS_WORKERS` | `0` | hev 工作线程数；`0` = min(CPU 数, 4) |
| `LOG_LEVEL` | `info` | `debug`、`info`、`warn` 或 `error` |

UDP：每个 UDP 中继端口同一时间只承载同一客户端 IP 的一个关联，因此中继端口数即每个客户端可同时使用的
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

```mermaid
sequenceDiagram
    participant W as warpsocks
    participant A as team.cloudflareaccess.com
    participant D as Cloudflare 设备 API
    W->>A: GET /warp（携带 service token）
    A-->>W: 302 com.cloudflare.warp://…?token=JWT
    W->>D: POST /v0/reg（WireGuard 公钥 + JWT）
    D-->>W: 设备 ID、地址、对端公钥、端点
    Note over W: 写入 identity.json（0600），建立隧道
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
docker exec warpsocks warpsocks status        # 注册信息、隧道、IPv4/IPv6 出口；异常时退出码为 1
docker exec warpsocks warpsocks status --json # 同上，JSON 格式（便于脚本与监控）
docker exec warpsocks warpsocks healthcheck   # 存储 + 刷新 + 握手 + 经 SOCKS5 的 TCP 与 UDP
docker exec warpsocks warpsocks diag          # 网卡、路由规则、路由、nftables、WireGuard
docker exec warpsocks warpsocks register      # 尚无身份时立即注册
docker exec -i warpsocks warpsocks license - < key.txt  # 绑定 WARP+ 授权码（从标准输入读取）
docker exec warpsocks warpsocks unregister    # 在 Cloudflare 删除设备
docker exec warpsocks warpsocks version
```

启动时、执行 `healthcheck` 时，以及 `status` 检测到已有身份时，程序会在 `DATA_DIR` 创建并删除空临时文件。若因权限不足而反复重试，请修复宿主机目录权限。身份连续刷新失败两次也会导致健康检查失败，直到刷新成功或服务重启。

`license <key>` 依然可用，但授权码会留在 shell 历史中；直接设置 `WARP_LICENSE` 更简单。
`unregister` 之后，运行中的服务会在下一次健康检查时注册新设备；如需彻底停用，请停止容器（`docker compose down`）。

## 性能

与 [cmj2002/warp-docker](https://github.com/cmj2002/warp-docker)（官方 `warp-svc` + GOST）在同一台 1 vCPU VPS 上对比
（warpsocks v0.1.x；Geekbench 5 单核约 400，2 GB 内存，Debian 13，内核 6.12，普通 WARP，LAX 节点），两个容器轮流运行。每项数据为 5 轮
平均值，延迟为 50 次采样平均值。内存为容器 cgroup 用量（不含页缓存），与 `docker stats` 口径一致。

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#b8b8b8, #f38020"}}}}%%
xychart-beta
    title "内存 MiB（越低越好）· 橙色 warpsocks，灰色 warp-docker"
    x-axis ["空闲", "4 路下载", "1000 个连接"]
    y-axis "MiB" 0 --> 150
    bar [78.2, 84.0, 145.0]
    bar [5.1, 10.4, 23.3]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#f38020, #b8b8b8"}}}}%%
xychart-beta
    title "吞吐 MB/s（越高越好）· 橙色 warpsocks，灰色 warp-docker"
    x-axis ["下载", "上传", "4 路并行下载"]
    y-axis "MB/s" 0 --> 50
    bar [43.7, 41.1, 32.7]
    bar [22.6, 26.3, 17.3]
```

| | warpsocks v0.1.x | warp-docker |
|---|---|---|
| 镜像下载体积（amd64，压缩后） | **5.1 MB** | 386.4 MB |
| 内存：空闲 / 4 路下载 / 1000 个连接 | **5.1 / 10.4 / 23.3 MiB** | 78.2 / 84.0 / 145.0 MiB |
| 空闲 CPU | **0.24%** | 2.0% |
| 单流下载 / 上传 | **43.7 / 41.1 MB/s** | 22.6 / 26.3 MB/s |
| 4 路下载（宿主 CPU） | **32.7 MB/s**（84%） | 17.3 MB/s（81%） |
| 经代理的 TLS 握手（直连 25 ms） | **33.9 ms** | 40.1 ms |
| UDP DNS 往返（直连 1.7 ms） | **2.8 ms** | 无响应 |
| 重启到恢复通行 | 3.8–24 秒，中位数 9.2 秒 | 13.1–13.6 秒 |

同批测试中宿主机直连为 48–91 MB/s。单 vCPU 下瓶颈是内核 WireGuard 加解密，因此 4 路总和反而低于单流。warpsocks
启动后 0.1 秒内即配置好隧道；若设备片刻前刚连过，Cloudflare 有时会扣住数据约 15 秒，这就是重启时间波动的来源。
端点被封或 Zero Trust 设备被删除后，约 1 分钟恢复。

自 v0.2.0 起，C11 控制面重写将 amd64 压缩镜像下载进一步降至 3.3 MB，空闲内存降至约 2 MiB，数据通路仍是同样的内核
WireGuard + hev，配置与身份文件可直接沿用。

## 构建

```sh
docker build -t warpsocks .
make test
```

`make test` 以 ASan + UBSan 运行全部 C11 单元测试，需要 `gcc`、`make` 和 OpenSSL 开发头文件；`make static` 构建静态二进制。
发布包中包含静态的 `warpsocks` 与 `hev-socks5-server` 二进制，可在 Docker 之外运行（需要 root 或 `CAP_NET_ADMIN`）。

## 致谢

- [hev-socks5-server](https://github.com/heiher/hev-socks5-server) — SOCKS5 服务器
- [wgcf](https://github.com/ViRb3/wgcf) — consumer 注册 API 与 TLS 指纹
- [wgcf-mesh](https://github.com/AnimMouse/wgcf-mesh) — Zero Trust service token 注册流程

## 免责声明

本项目与 Cloudflare 无关。使用 WARP 须遵守 Cloudflare 的服务条款，本项目仅供个人使用。

## 许可证

[MIT](LICENSE)
