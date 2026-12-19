# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [日本語](README.ja.md)

一個輕量容器，將 [Cloudflare WARP](https://one.one.one.one/) 轉為 SOCKS5 代理（TCP 與 UDP）。

- 支援一般 WARP（無需帳號）、WARP+ 與 Cloudflare Zero Trust（service token）
- IPv4 與 IPv6 出口，僅有 IPv4 的主機也能取得 IPv6 出口
- 核心 WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server)，不使用官方用戶端
- 映像檔下載約 3.3 MB，閒置記憶體約 2 MiB；單 vCPU 下下載速度約為官方用戶端的兩倍
- 只註冊一次並保存身分，通道異常時自動修復

## 運作方式

```mermaid
flowchart LR
    client(["SOCKS5 用戶端"]) -- "TCP · UDP" --> hev
    subgraph ns["warpsocks 容器 · 獨立網路命名空間"]
        direction LR
        hev["hev-socks5-server<br/>uid 65532"] -- "策略路由<br/>uid 65532 → 表 51820" --> wg0["wg0<br/>核心 WireGuard"]
        ctl["warpsocks<br/>控制面 · root"] -. "netlink · nftables" .-> wg0
        ctl -. "守護" .-> hev
    end
    wg0 -- "WireGuard over UDP" --> edge["Cloudflare WARP"] --> net(("網際網路"))
    ctl -- "註冊 · 更新<br/>HTTPS，走 main 表" --> api["Cloudflare API"]
```

`warpsocks` 向 Cloudflare 註冊裝置，在容器的網路命名空間中設定 `wg0`，並將 SOCKS 伺服器送出的所有流量
（包含其 DNS 查詢）路由進通道。容器內的其他流量與主機皆不經過 WARP。資料路徑只有核心與 hev，`warpsocks`
只負責設定與看護。控制面、hev 與核心 WireGuard 皆為 C：靜態 musl 執行檔，無 Go 執行環境。nftables 規則以原子方式替換，
重建通道期間保留 fail-closed 的 UID 策略規則，SOCKS 伺服器不會退回 main 路由表。

```mermaid
flowchart LR
    start(["啟動"]) --> id{"identity.json？"}
    id -- "無" --> reg["註冊裝置<br/>一般 WARP · Zero Trust"] --> up
    id -- "有" --> up["設定 wg0、路由、<br/>nftables、resolv.conf"]
    up --> run["以 uid 65532 啟動 hev"] --> probe{{"看門狗 · 每 30 秒<br/>交握 + 經 SOCKS CONNECT"}}
    probe -- "健康" --> probe
    probe -- "失敗" --> repair
    subgraph repair["修復 · 每次檢查失敗執行下一步"]
        direction TB
        s1["檢查註冊<br/>被刪則重新註冊"] --> s2["輪換端點<br/>4 個連接埠 × IPv4/IPv6"] --> s3["重新取得設定<br/>重建通道"] --> s4(["結束<br/>由 Docker 重新啟動"])
    end
    repair -. "已恢復" .-> probe
```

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

若自行建立 `./data`，請維持其擁有者為 root（`sudo chown root:root data && sudo chmod 700 data`）：容器不具備 `CAP_DAC_OVERRIDE`，
無法寫入屬於其他使用者的目錄。

## 設定

在 `.env` 中設定。`ZT_CLIENT_ID`、`ZT_CLIENT_SECRET`、`ZT_JWT`、`SOCKS_USER` 與 `SOCKS_PASS` 也支援
`*_FILE` 形式（Docker secrets）。

| 變數 | 預設值 | 說明 |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | 連接埠發布到主機的位址（見[對外提供代理](#對外提供代理)） |
| `SOCKS_PORT` | `1080` | SOCKS5 連接埠（TCP），也是第一個 UDP 中繼連接埠 |
| `UDP_PORT_LAST` | `1111` | 最後一個 UDP 中繼連接埠：中繼連接埠為 `SOCKS_PORT`..`UDP_PORT_LAST`（最多 1024 個） |
| `UDP_PORT_COUNT` | 自動推算 | 選填；若設定，與 `UDP_PORT_LAST` 不一致時拒絕啟動 |
| `SOCKS_USER` / `SOCKS_PASS` | | 啟用使用者名稱/密碼驗證 |
| `WARP_MODE` | `consumer` | `consumer` 或 `zerotrust` |
| `WARP_LICENSE` | | WARP+ 授權金鑰（consumer）；啟動時自動綁定 |
| `ZT_TEAM` | | Zero Trust 團隊名稱 |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust service token |
| `ZT_JWT` | | 一次性 Access JWT，可取代 service token（無法自行重新註冊） |
| `WARP_EGRESS` | `auto` | `auto`（IPv4 + IPv6）、`ipv4` 或 `ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`、`v4`、`v6` 或固定的 `IP:連接埠` |
| `WARP_MTU` | `1280` | 通道 MTU；`1420` 可能略快 |
| `WARP_DNS` | Cloudflare | SOCKS 網域解析使用的 DNS，以逗號分隔（經 WARP 查詢） |
| `WARP_RESERVED` | `on` | 如官方用戶端般將 client ID 寫入 WireGuard 保留位元組 |
| `SOCKS_WORKERS` | `0` | hev 工作執行緒數；`0` = min(CPU 數, 4) |
| `LOG_LEVEL` | `info` | `debug`、`info`、`warn` 或 `error` |

UDP：每個 UDP 中繼連接埠同一時間只承載同一用戶端 IP 的一個關聯，因此中繼連接埠數即每個用戶端可同時使用的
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

```mermaid
sequenceDiagram
    participant W as warpsocks
    participant A as team.cloudflareaccess.com
    participant D as Cloudflare 裝置 API
    W->>A: GET /warp（攜帶 service token）
    A-->>W: 302 com.cloudflare.warp://…?token=JWT
    W->>D: POST /v0/reg（WireGuard 公鑰 + JWT）
    D-->>W: 裝置 ID、位址、對端公鑰、端點
    Note over W: 寫入 identity.json（0600），建立通道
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
docker exec warpsocks warpsocks status        # 註冊資訊、通道、IPv4/IPv6 出口；異常時結束碼為 1
docker exec warpsocks warpsocks status --json # 同上，JSON 格式（便於腳本與監控）
docker exec warpsocks warpsocks healthcheck   # 儲存 + 重新整理 + 交握 + 經 SOCKS5 的 TCP 與 UDP
docker exec warpsocks warpsocks diag          # 網路介面、路由規則、路由、nftables、WireGuard
docker exec warpsocks warpsocks register      # 尚無身分時立即註冊
docker exec -i warpsocks warpsocks license - < key.txt  # 綁定 WARP+ 授權金鑰（從標準輸入讀取）
docker exec warpsocks warpsocks unregister    # 在 Cloudflare 刪除裝置
docker exec warpsocks warpsocks version
```

啟動時、執行 `healthcheck` 時，以及 `status` 偵測到已有身分時，程式會在 `DATA_DIR` 建立並刪除空白暫存檔。若因權限不足而反覆重試，請修正主機目錄權限。身分連續更新失敗兩次也會導致健康檢查失敗，直到更新成功或服務重新啟動。

`license <key>` 仍可使用，但金鑰會留在 shell 歷史中；直接設定 `WARP_LICENSE` 更簡單。
`unregister` 之後，執行中的服務會在下一次健康檢查時註冊新裝置；如需徹底停用，請停止容器（`docker compose down`）。

## 效能

與 [cmj2002/warp-docker](https://github.com/cmj2002/warp-docker)（官方 `warp-svc` + GOST）在同一台 1 vCPU VPS 上比較
（warpsocks v0.1.x；Geekbench 5 單核約 400，2 GB 記憶體，Debian 13，核心 6.12，一般 WARP，LAX 節點），兩個容器輪流執行。每項數據為 5 輪
平均值，延遲為 50 次取樣平均值。記憶體為容器 cgroup 用量（不含頁快取），與 `docker stats` 口徑一致。

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#b8b8b8, #f38020"}}}}%%
xychart-beta
    title "記憶體 MiB（越低越好）· 橘色 warpsocks，灰色 warp-docker"
    x-axis ["閒置", "4 路下載", "1000 個連線"]
    y-axis "MiB" 0 --> 150
    bar [78.2, 84.0, 145.0]
    bar [5.1, 10.4, 23.3]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#f38020, #b8b8b8"}}}}%%
xychart-beta
    title "吞吐量 MB/s（越高越好）· 橘色 warpsocks，灰色 warp-docker"
    x-axis ["下載", "上傳", "4 路並行下載"]
    y-axis "MB/s" 0 --> 50
    bar [43.7, 41.1, 32.7]
    bar [22.6, 26.3, 17.3]
```

| | warpsocks v0.1.x | warp-docker |
|---|---|---|
| 映像檔下載大小（amd64，壓縮後） | **5.1 MB** | 386.4 MB |
| 記憶體：閒置 / 4 路下載 / 1000 個連線 | **5.1 / 10.4 / 23.3 MiB** | 78.2 / 84.0 / 145.0 MiB |
| 閒置 CPU | **0.24%** | 2.0% |
| 單一串流下載 / 上傳 | **43.7 / 41.1 MB/s** | 22.6 / 26.3 MB/s |
| 4 路下載（主機 CPU） | **32.7 MB/s**（84%） | 17.3 MB/s（81%） |
| 經代理的 TLS 交握（直連 25 ms） | **33.9 ms** | 40.1 ms |
| UDP DNS 往返（直連 1.7 ms） | **2.8 ms** | 無回應 |
| 重新啟動到恢復通行 | 3.8–24 秒，中位數 9.2 秒 | 13.1–13.6 秒 |

同批測試中主機直連為 48–91 MB/s。單 vCPU 下瓶頸在核心 WireGuard 加解密，因此 4 路總和反而低於單一串流。warpsocks
啟動後 0.1 秒內即設定好通道；若裝置片刻前剛連線過，Cloudflare 有時會扣住資料約 15 秒，這就是重新啟動時間波動的來源。
端點被封鎖或 Zero Trust 裝置被刪除後，約 1 分鐘恢復。

自 v0.2.0 起，C11 控制面重寫將 amd64 壓縮映像檔下載進一步降至 3.3 MB，閒置記憶體降至約 2 MiB，資料路徑仍是相同的核心
WireGuard + hev，設定與身分檔可直接沿用。

## 建置

```sh
docker build -t warpsocks .
make test
```

`make test` 以 ASan + UBSan 執行全部 C11 單元測試，需要 `gcc`、`make` 與 OpenSSL 開發標頭檔；`make static` 建置靜態執行檔。
發布檔中包含靜態的 `warpsocks` 與 `hev-socks5-server` 執行檔，可於 Docker 之外執行（需要 root 或 `CAP_NET_ADMIN`）。

## 致謝

- [hev-socks5-server](https://github.com/heiher/hev-socks5-server) — SOCKS5 伺服器
- [wgcf](https://github.com/ViRb3/wgcf) — consumer 註冊 API 與 TLS 指紋
- [wgcf-mesh](https://github.com/AnimMouse/wgcf-mesh) — Zero Trust service token 註冊流程

## 免責聲明

本專案與 Cloudflare 無關。使用 WARP 須遵守 Cloudflare 的服務條款，本專案僅供個人使用。

## 授權

[MIT](LICENSE)
