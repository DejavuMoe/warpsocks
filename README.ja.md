# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **日本語**

[Cloudflare WARP](https://one.one.one.one/) を SOCKS5 プロキシ（TCP / UDP）として使えるようにする軽量コンテナです。

- 通常の WARP（アカウント不要）、WARP+、Cloudflare Zero Trust（サービストークン）に対応
- IPv4 / IPv6 の出口。IPv4 のみのホストでも IPv6 で接続可能
- カーネル WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server)。公式クライアントは不要
- イメージのダウンロードは約 3.3 MB、アイドル時のメモリは約 2 MiB。1 vCPU で公式クライアントの約 2 倍のダウンロード速度
- 登録は一度だけで ID を保持し、トンネルの障害は自動で修復

## 仕組み

```mermaid
flowchart LR
    client(["SOCKS5 クライアント"]) -- "TCP · UDP" --> hev
    subgraph ns["warpsocks コンテナ · 独立したネットワーク名前空間"]
        direction LR
        hev["hev-socks5-server<br/>uid 65532"] -- "ポリシールーティング<br/>uid 65532 → テーブル 51820" --> wg0["wg0<br/>カーネル WireGuard"]
        ctl["warpsocks<br/>コントロールプレーン · root"] -. "netlink · nftables" .-> wg0
        ctl -. "監視" .-> hev
    end
    wg0 -- "WireGuard over UDP" --> edge["Cloudflare WARP"] --> net(("インターネット"))
    ctl -- "登録 · 更新<br/>HTTPS、main テーブル" --> api["Cloudflare API"]
```

`warpsocks` は Cloudflare にデバイスを登録し、コンテナのネットワーク名前空間に `wg0` を設定して、SOCKS サーバーが
送信するすべてのトラフィック（DNS 問い合わせを含む）をトンネルに流します。コンテナ内のその他の通信やホストは
WARP を経由しません。データ経路はカーネルと hev だけで、`warpsocks` は設定と監視のみを担います。
コントロールプレーン、hev、カーネル WireGuard はいずれも C で、静的リンクの musl バイナリのため Go ランタイムは不要です。
nftables のルールはアトミックに置き換えられ、トンネルの再構築中も fail-closed の UID ポリシールールが残るため、
SOCKS サーバーが main ルーティングテーブルに迂回することはありません。

```mermaid
flowchart LR
    start(["起動"]) --> id{"identity.json？"}
    id -- "なし" --> reg["デバイスを登録<br/>通常の WARP · Zero Trust"] --> up
    id -- "あり" --> up["wg0、経路、<br/>nftables、resolv.conf を設定"]
    up --> run["hev を uid 65532 で起動"] --> probe{{"ウォッチドッグ · 30 秒ごと<br/>ハンドシェイク + SOCKS 経由の CONNECT"}}
    probe -- "正常" --> probe
    probe -- "失敗" --> repair
    subgraph repair["修復 · 検査が失敗するたびに次の手順"]
        direction TB
        s1["登録を確認<br/>削除されていれば再登録"] --> s2["エンドポイント切り替え<br/>4 ポート × IPv4/IPv6"] --> s3["設定を再取得<br/>トンネルを再構築"] --> s4(["終了<br/>Docker が再起動"])
    end
    repair -. "復旧" .-> probe
```

## 要件

- カーネル 5.6 以上（WireGuard 内蔵）かつ nftables が使える Linux ホスト
- Docker と Compose。コンテナには `NET_ADMIN` が必要

## クイックスタート

```sh
mkdir warpsocks && cd warpsocks
curl -fsSLO https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/compose.yaml
curl -fsSL https://raw.githubusercontent.com/DejavuMoe/warpsocks/master/.env.example -o .env
docker compose up -d

curl -x socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

出力に `warp=on` が含まれていれば成功です。ID は `./data` に保存されます。起動のたびに新しいデバイスが
登録されないよう、このディレクトリは残してください。

`./data` を自分で作成する場合は所有者を root にしてください（`sudo chown root:root data && sudo chmod 700 data`）。コンテナは
`CAP_DAC_OVERRIDE` なしで動くため、他のユーザーが所有するディレクトリには書き込めません。

## 設定

`.env` で設定します。`ZT_CLIENT_ID`、`ZT_CLIENT_SECRET`、`ZT_JWT`、`SOCKS_USER`、`SOCKS_PASS` は
`*_FILE` 形式（Docker secrets）も使えます。

| 変数 | 既定値 | 説明 |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | ポートを公開するホスト側アドレス（[プロキシの公開](#プロキシの公開)を参照） |
| `SOCKS_PORT` | `1080` | SOCKS5 ポート（TCP）。最初の UDP リレーポートも兼ねる |
| `UDP_PORT_LAST` | `1111` | 最後の UDP リレーポート。リレーポートは `SOCKS_PORT`..`UDP_PORT_LAST`（最大 1024 個） |
| `UDP_PORT_COUNT` | 自動算出 | 任意。設定した場合、`UDP_PORT_LAST` と一致しなければ起動を拒否 |
| `SOCKS_USER` / `SOCKS_PASS` | | ユーザー名 / パスワード認証を有効化 |
| `WARP_MODE` | `consumer` | `consumer` または `zerotrust` |
| `WARP_LICENSE` | | WARP+ ライセンスキー（consumer）。起動時に自動で適用 |
| `ZT_TEAM` | | Zero Trust のチーム名 |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust のサービストークン |
| `ZT_JWT` | | サービストークンの代わりに使う一回限りの Access JWT（自動の再登録は不可） |
| `WARP_EGRESS` | `auto` | `auto`（IPv4 + IPv6）、`ipv4`、`ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`、`v4`、`v6`、または固定の `IP:ポート` |
| `WARP_MTU` | `1280` | トンネルの MTU。`1420` はわずかに速くなる場合あり |
| `WARP_DNS` | Cloudflare | SOCKS のドメイン解決に使う DNS（カンマ区切り、WARP 経由で問い合わせ） |
| `WARP_RESERVED` | `on` | 公式クライアントと同様に client ID を WireGuard の予約バイトに書き込む |
| `SOCKS_WORKERS` | `0` | hev のワーカースレッド数。`0` = min(CPU 数, 4) |
| `LOG_LEVEL` | `info` | `debug`、`info`、`warn`、`error` |

UDP：各 UDP リレーポートは同じクライアント IP からの関連付けを同時に 1 つだけ扱います。そのため
リレーポート数がクライアントあたりの同時 UDP 関連付け数になります。ホストとコンテナのポート番号は同一にしてください。

## Zero Trust

1. **サービストークンを作成**：Zero Trust → Access controls → Service credentials → *Create Service Token*。
   Client ID（`….access`）と Client Secret を控えます。
2. **ポリシーを作成**：Access controls → Policies → *Add a policy*。**Action は Service Auth**、
   Include → *Service Token* → 手順 1 のトークン。
3. **登録を許可**：Team & Resources → Devices → Management → Device enrollment permissions → *Manage* で
   ポリシーを追加して *Save*。
4. `.env` に設定：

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
    participant D as Cloudflare デバイス API
    W->>A: GET /warp（サービストークン付き）
    A-->>W: 302 com.cloudflare.warp://…?token=JWT
    W->>D: POST /v0/reg（WireGuard 公開鍵 + JWT）
    D-->>W: デバイス ID、アドレス、ピア公開鍵、エンドポイント
    Note over W: identity.json（0600）に保存し、トンネルを確立
```

デバイスプロファイルの設定（Split tunnels、Local domain fallback、Service mode）は公式クライアント専用のため
無視されます。トンネルプロトコルは WireGuard のままにしてください。Gateway ポリシーは不要で、未設定時に
trace が `gateway=off` を示すのは正常です。

## プロキシの公開

既定ではポートは `127.0.0.1` にのみ公開され、ホストからしか使えません。共有する場合は `BIND_IP` を
パブリックアドレスまたは tailnet アドレスにし、認証を有効にしてください。

- **ホストのファイアウォールは公開ポートを保護しません。** Docker は `prerouting` で DNAT するため通信は
  `forward` 経路を通り、`policy drop` の `input` チェーン（nftables や ufw）には届きません。アクセスを
  制限するには forward チェーンを追加します。たとえば独自の nftables テーブルに：

  ```nft
  chain forward {
      type filter hook forward priority filter; policy accept;
      ct status dnat ct original proto-dst 1080-1111 iifname != "tailscale0" drop
  }
  ```

  `/etc/nftables.conf` で `flush ruleset` を使わないでください。再読み込み時に Docker のルールが消えます。
- **tailnet アドレス**：コンテナ起動時にアドレスが存在している必要があります。Docker を Tailscale の後に起動します：

  ```ini
  # /etc/systemd/system/docker.service.d/tailscale.conf
  [Unit]
  After=tailscaled.service
  Wants=tailscaled.service
  ```

## コマンド

```sh
docker exec warpsocks warpsocks status        # 登録情報、トンネル、IPv4/IPv6 の出口。異常時は終了コード 1
docker exec warpsocks warpsocks status --json # 同じ内容を JSON で（スクリプトや監視向け）
docker exec warpsocks warpsocks healthcheck   # 保存先 + 更新 + ハンドシェイク + SOCKS5 経由の TCP と UDP
docker exec warpsocks warpsocks diag          # インターフェース、ルール、経路、nftables、WireGuard
docker exec warpsocks warpsocks register      # ID がまだなければ今すぐ登録
docker exec -i warpsocks warpsocks license - < key.txt  # WARP+ ライセンスを適用（キーは標準入力から）
docker exec warpsocks warpsocks unregister    # Cloudflare 上のデバイスを削除
docker exec warpsocks warpsocks version
```

起動時、`healthcheck` 実行時、および登録済みの `status` 実行時に、`DATA_DIR` 内で空の一時ファイルを作成して削除します。権限エラーで再試行が続く場合はホスト側のディレクトリ権限を修正してください。登録情報の更新に連続して 2 回失敗すると、更新が成功するかサービスを再起動するまでヘルスチェックは失敗します。

`license <key>` も使えますが、キーがシェル履歴に残ります。`WARP_LICENSE` を設定するのが最も簡単です。
`unregister` の後も、稼働中のサービスは次のヘルスチェックで新しいデバイスを登録します。完全に止めるには
コンテナを停止してください（`docker compose down`）。

## パフォーマンス

[cmj2002/warp-docker](https://github.com/cmj2002/warp-docker)（公式 `warp-svc` + GOST）と同じ 1 vCPU の VPS で比較しました
（warpsocks v0.1.x、Geekbench 5 シングルコア約 400、メモリ 2 GB、Debian 13、カーネル 6.12、通常の WARP、LAX 経由）。コンテナは 1 つずつ実行し、
各値は 5 回の平均、レイテンシは 50 サンプルの平均です。メモリはページキャッシュを除いたコンテナの cgroup 使用量で、
`docker stats` と同じ基準です。

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#b8b8b8, #f38020"}}}}%%
xychart-beta
    title "メモリ MiB（低いほど良い）· オレンジ: warpsocks、グレー: warp-docker"
    x-axis ["アイドル", "4 本ダウンロード", "1,000 接続"]
    y-axis "MiB" 0 --> 150
    bar [78.2, 84.0, 145.0]
    bar [5.1, 10.4, 23.3]
```

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#f38020, #b8b8b8"}}}}%%
xychart-beta
    title "スループット MB/s（高いほど良い）· オレンジ: warpsocks、グレー: warp-docker"
    x-axis ["ダウンロード", "アップロード", "4 本並列ダウンロード"]
    y-axis "MB/s" 0 --> 50
    bar [43.7, 41.1, 32.7]
    bar [22.6, 26.3, 17.3]
```

| | warpsocks v0.1.x | warp-docker |
|---|---|---|
| イメージのダウンロードサイズ（amd64、圧縮後） | **5.1 MB** | 386.4 MB |
| メモリ：アイドル / 4 本ダウンロード / 1,000 接続 | **5.1 / 10.4 / 23.3 MiB** | 78.2 / 84.0 / 145.0 MiB |
| アイドル時の CPU | **0.24 %** | 2.0 % |
| 単一ストリームのダウンロード / アップロード | **43.7 / 41.1 MB/s** | 22.6 / 26.3 MB/s |
| 4 ストリームのダウンロード（ホスト CPU） | **32.7 MB/s**（84 %） | 17.3 MB/s（81 %） |
| プロキシ経由の TLS ハンドシェイク（直接: 25 ms） | **33.9 ms** | 40.1 ms |
| UDP DNS 往復（直接: 1.7 ms） | **2.8 ms** | 応答なし |
| 再起動から通信再開まで | 3.8–24 秒、中央値 9.2 秒 | 13.1–13.6 秒 |

同じ測定でのホストの直接接続は 48–91 MB/s でした。1 vCPU ではカーネル WireGuard の暗号処理が上限となるため、4 本の
合計は 1 本より低くなります。warpsocks は起動後 0.1 秒以内にトンネルを設定しますが、直前まで接続していたデバイスでは
Cloudflare が 15 秒ほどデータを止めることがあり、これが再起動時間のばらつきの原因です。エンドポイントの遮断や
Zero Trust デバイスの削除からは約 1 分で復旧します。

v0.2.0 以降は C11 によるコントロールプレーンの書き直しにより、amd64 の圧縮イメージのダウンロードは 3.3 MB、アイドル時の
メモリは約 2 MiB にさらに小さくなりました。データ経路は同じカーネル WireGuard + hev のままで、設定と ID はそのまま使えます。

## ビルド

```sh
docker build -t warpsocks .
make test
```

`make test` は ASan + UBSan で C11 の単体テストをすべて実行します。`gcc`、`make`、OpenSSL の開発ヘッダーが必要です。
`make static` は静的バイナリをビルドします。リリースアーカイブには静的リンクされた `warpsocks` と `hev-socks5-server` が含まれ、Docker 外でも実行できます
（root または `CAP_NET_ADMIN` が必要）。

## 謝辞

- [hev-socks5-server](https://github.com/heiher/hev-socks5-server) — SOCKS5 サーバー
- [wgcf](https://github.com/ViRb3/wgcf) — consumer 登録 API と TLS フィンガープリント
- [wgcf-mesh](https://github.com/AnimMouse/wgcf-mesh) — Zero Trust サービストークンによる登録

## 免責事項

本プロジェクトは Cloudflare とは無関係です。WARP の利用は Cloudflare の利用規約に従います。個人利用を想定しています。

## ライセンス

[MIT](LICENSE)
