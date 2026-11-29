# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [日本語](README.ja.md)

一個輕量容器，將 [Cloudflare WARP](https://one.one.one.one/) 轉為 SOCKS5 代理（TCP 與 UDP）。

- 支援一般 WARP（無需帳號）、WARP+ 與 Cloudflare Zero Trust（service token）
- IPv4 與 IPv6 出口，僅有 IPv4 的主機也能取得 IPv6 出口
- 核心 WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server)，不使用官方用戶端
- distroless 映像檔約 5 MB，閒置記憶體約 8 MiB
- 只註冊一次並保存身分，通道異常時自動修復

## 運作方式

```
用戶端 ──SOCKS5──▶ hev-socks5-server ──▶ wg0（核心 WireGuard）──▶ Cloudflare WARP ──▶ 網際網路
                   （uid 65532）          依 uid 策略路由
```

`warpsocks` 向 Cloudflare 註冊裝置，在容器的網路命名空間中設定 `wg0`，並將 SOCKS 伺服器送出的所有流量
（包含其 DNS 查詢）路由進通道。容器內的其他流量與主機皆不經過 WARP。看門狗每 30 秒探測一次通道，
必要時切換端點、重新註冊被刪除的裝置，或重新啟動容器。

## 環境需求

- Linux 主機，核心 5.6+（內建 WireGuard），支援 nftables
- Docker 與 Compose；容器需要 `NET_ADMIN`

## 快速開始

```sh
mkdir warpsocks && cd warpsocks
curl -fsSLO https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/compose.yaml
curl -fsSL https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/.env.example -o .env
docker compose up -d

curl -x socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

輸出應包含 `warp=on`。身分保存在 `./data`，請保留此目錄，避免每次啟動都註冊新裝置。

## 設定

在 `.env` 中設定。敏感項目也支援 `*_FILE` 形式（Docker secrets）。

| 變數 | 預設值 | 說明 |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | 連接埠發布到主機的位址（見[對外提供代理](#對外提供代理)） |
| `SOCKS_PORT` | `1080` | SOCKS5 連接埠（TCP），也是第一個 UDP 中繼連接埠 |
| `UDP_PORT_COUNT` / `UDP_PORT_LAST` | `32` / `1111` | UDP 中繼連接埠 `SOCKS_PORT`..`UDP_PORT_LAST`，兩者需保持一致 |
| `SOCKS_USER` / `SOCKS_PASS` | | 啟用使用者名稱/密碼驗證 |
| `WARP_MODE` | `consumer` | `consumer` 或 `zerotrust` |
| `WARP_LICENSE` | | WARP+ 授權金鑰（consumer） |
| `ZT_TEAM` | | Zero Trust 團隊名稱 |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust service token |
| `WARP_EGRESS` | `auto` | `auto`（IPv4 + IPv6）、`ipv4` 或 `ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`、`v4`、`v6` 或固定的 `IP:連接埠` |
| `WARP_MTU` | `1280` | 通道 MTU；`1420` 可能略快 |
| `WARP_DNS` | Cloudflare | SOCKS 網域解析使用的 DNS，以逗號分隔（經 WARP 查詢） |
| `LOG_LEVEL` | `info` | `debug`、`info`、`warn` 或 `error` |

UDP：每個 UDP 中繼連接埠同一時間只承載同一用戶端 IP 的一個關聯，因此 `UDP_PORT_COUNT` 即每個用戶端可同時使用的
UDP 關聯數。主機與容器的連接埠號碼必須相同。

## Zero Trust

1. **建立 service token**：Zero Trust → Access controls → Service credentials → *Create Service Token*，
   記下 Client ID（`….access`）與 Client Secret。
2. **建立政策**：Access controls → Policies → *Add a policy*，**Action 選 Service Auth**，
   Include → *Service Token* → 選擇第 1 步的 token。
3. **允許註冊**：Team & Resources → Devices → Management → Device enrollment permissions → *Manage*，
   加入該政策並 *Save*。
4. 在 `.env` 中設定：

   ```dotenv
   WARP_MODE=zerotrust
   ZT_TEAM=<team>              # <team>.cloudflareaccess.com
   ZT_CLIENT_ID=<id>.access
   ZT_CLIENT_SECRET=<secret>
   ```

Device profile 中的設定（Split tunnels、Local domain fallback、Service mode）僅對官方用戶端生效，會被忽略；
通道協定維持 WireGuard 即可。Gateway 政策並非必要，未設定時 trace 顯示 `gateway=off`，屬正常現象。

## 對外提供代理

預設連接埠只發布在 `127.0.0.1`，僅主機可使用。如需分享，將 `BIND_IP` 設為公網或 tailnet 位址，並啟用驗證。

- **主機防火牆不保護已發布的連接埠。** Docker 在 `prerouting` 對其做 DNAT，流量走 `forward` 路徑，
  `input` 鏈的 `policy drop`（nftables 或 ufw）完全看不到這些流量。如需限制存取，請加入 forward 鏈，
  例如在你自己的 nftables 表中：

  ```nft
  chain forward {
      type filter hook forward priority filter; policy accept;
      ct status dnat ct original proto-dst 1080-1111 iifname != "tailscale0" drop
  }
  ```

  請勿在 `/etc/nftables.conf` 中使用 `flush ruleset`，否則重新載入時會清除 Docker 的規則。
- **tailnet 位址**：容器啟動時該位址必須已存在。讓 Docker 在 Tailscale 之後啟動：

  ```ini
  # /etc/systemd/system/docker.service.d/tailscale.conf
  [Unit]
  After=tailscaled.service
  Wants=tailscaled.service
  ```

## 指令

```sh
docker exec warpsocks warpsocks status        # 註冊資訊、通道、IPv4/IPv6 出口
docker exec warpsocks warpsocks healthcheck   # 交握 + 經 SOCKS5 的 TCP 與 UDP
docker exec warpsocks warpsocks diag          # 網路介面、路由規則、路由、nftables、WireGuard
docker exec warpsocks warpsocks license <key> # 綁定 WARP+ 授權金鑰
docker exec warpsocks warpsocks unregister    # 在 Cloudflare 刪除裝置
```

## 效能

於 1 vCPU / 2 GB 的 VPS（Debian 13，核心 6.12）測得：

| | 結果 |
|---|---|
| 單一串流下載 | 約 40 MB/s，與主機直連相當 |
| 多串流 | 受 CPU 限制，約 300–450 Mbit/s，開銷在核心 WireGuard 加解密 |
| 記憶體 | 閒置約 8 MiB；2000 個連線時 hev 約 9.5 MiB |
| 自動修復 | 端點被封鎖或 Zero Trust 裝置被刪除後約 1 分鐘恢復 |

## 建置

```sh
docker build -t warpsocks .
go test -race ./...
```

發布檔中包含靜態的 `warpsocks` 與 `hev-socks5-server` 執行檔，可於 Docker 之外執行（需要 root 或 `CAP_NET_ADMIN`）。

## 致謝

- [hev-socks5-server](https://github.com/heiher/hev-socks5-server) — SOCKS5 伺服器
- [wgcf](https://github.com/ViRb3/wgcf) — consumer 註冊 API 與 TLS 指紋
- [wgcf-mesh](https://github.com/AnimMouse/wgcf-mesh) — Zero Trust service token 註冊流程

## 免責聲明

本專案與 Cloudflare 無關。使用 WARP 須遵守 Cloudflare 的服務條款，本專案僅供個人使用。

## 授權

[MIT](LICENSE)
