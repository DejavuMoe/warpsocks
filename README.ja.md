# warpsocks

[![CI](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml/badge.svg)](https://github.com/DejavuMoe/warpsocks/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DejavuMoe/warpsocks)](https://github.com/DejavuMoe/warpsocks/releases)
[![License](https://img.shields.io/github/license/DejavuMoe/warpsocks)](LICENSE)

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **日本語**

[Cloudflare WARP](https://one.one.one.one/) を SOCKS5 プロキシ（TCP / UDP）として使えるようにする軽量コンテナです。

- 通常の WARP（アカウント不要）、WARP+、Cloudflare Zero Trust（サービストークン）に対応
- IPv4 / IPv6 の出口。IPv4 のみのホストでも IPv6 で接続可能
- カーネル WireGuard + [hev-socks5-server](https://github.com/heiher/hev-socks5-server)。公式クライアントは不要
- distroless イメージ約 5 MB、アイドル時のメモリ約 8 MiB
- 登録は一度だけで ID を保持し、トンネルの障害は自動で修復

## 仕組み

```
クライアント ──SOCKS5──▶ hev-socks5-server ──▶ wg0（カーネル WireGuard）──▶ Cloudflare WARP ──▶ インターネット
                         （uid 65532）          uid によるポリシールーティング
```

`warpsocks` は Cloudflare にデバイスを登録し、コンテナのネットワーク名前空間に `wg0` を設定して、SOCKS サーバーが
送信するすべてのトラフィック（DNS 問い合わせを含む）をトンネルに流します。コンテナ内のその他の通信やホストは
WARP を経由しません。ウォッチドッグが 30 秒ごとにトンネルを検査し、必要に応じてエンドポイントの切り替え、
削除されたデバイスの再登録、コンテナの再起動を行います。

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

## 設定

`.env` で設定します。機密情報は `*_FILE` 形式（Docker secrets）も使えます。

| 変数 | 既定値 | 説明 |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | ポートを公開するホスト側アドレス（[プロキシの公開](#プロキシの公開)を参照） |
| `SOCKS_PORT` | `1080` | SOCKS5 ポート（TCP）。最初の UDP リレーポートも兼ねる |
| `UDP_PORT_COUNT` / `UDP_PORT_LAST` | `32` / `1111` | UDP リレーポート `SOCKS_PORT`..`UDP_PORT_LAST`。両者を一致させること |
| `SOCKS_USER` / `SOCKS_PASS` | | ユーザー名 / パスワード認証を有効化 |
| `WARP_MODE` | `consumer` | `consumer` または `zerotrust` |
| `WARP_LICENSE` | | WARP+ ライセンスキー（consumer） |
| `ZT_TEAM` | | Zero Trust のチーム名 |
| `ZT_CLIENT_ID` / `ZT_CLIENT_SECRET` | | Zero Trust のサービストークン |
| `WARP_EGRESS` | `auto` | `auto`（IPv4 + IPv6）、`ipv4`、`ipv6` |
| `WARP_ENDPOINT` | `auto` | `auto`、`v4`、`v6`、または固定の `IP:ポート` |
| `WARP_MTU` | `1280` | トンネルの MTU。`1420` はわずかに速くなる場合あり |
| `WARP_DNS` | Cloudflare | SOCKS のドメイン解決に使う DNS（カンマ区切り、WARP 経由で問い合わせ） |
| `LOG_LEVEL` | `info` | `debug`、`info`、`warn`、`error` |

UDP：各 UDP リレーポートは同じクライアント IP からの関連付けを同時に 1 つだけ扱います。そのため
`UDP_PORT_COUNT` がクライアントあたりの同時 UDP 関連付け数になります。ホストとコンテナのポート番号は同一にしてください。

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
docker exec warpsocks warpsocks status        # 登録情報、トンネル、IPv4/IPv6 の出口
docker exec warpsocks warpsocks healthcheck   # ハンドシェイク + SOCKS5 経由の TCP と UDP
docker exec warpsocks warpsocks diag          # インターフェース、ルール、経路、nftables、WireGuard
docker exec warpsocks warpsocks license <key> # WARP+ ライセンスを適用
docker exec warpsocks warpsocks unregister    # Cloudflare 上のデバイスを削除
```

## パフォーマンス

1 vCPU / 2 GB の VPS（Debian 13、カーネル 6.12）での測定値：

| | 結果 |
|---|---|
| 単一ストリームのダウンロード | 約 40 MB/s。ホストの直接接続と同等 |
| 複数ストリーム | CPU が上限となり約 300–450 Mbit/s。負荷はカーネル WireGuard の暗号処理 |
| メモリ | アイドル時約 8 MiB。2,000 接続時の hev は約 9.5 MiB |
| 自動修復 | エンドポイント遮断や Zero Trust デバイス削除から約 1 分で復旧 |

## ビルド

```sh
docker build -t warpsocks .
go test -race ./...
```

リリースアーカイブには静的リンクされた `warpsocks` と `hev-socks5-server` が含まれ、Docker 外でも実行できます
（root または `CAP_NET_ADMIN` が必要）。

## 謝辞

- [hev-socks5-server](https://github.com/heiher/hev-socks5-server) — SOCKS5 サーバー
- [wgcf](https://github.com/ViRb3/wgcf) — consumer 登録 API と TLS フィンガープリント
- [wgcf-mesh](https://github.com/AnimMouse/wgcf-mesh) — Zero Trust サービストークンによる登録

## 免責事項

本プロジェクトは Cloudflare とは無関係です。WARP の利用は Cloudflare の利用規約に従います。個人利用を想定しています。

## ライセンス

[MIT](LICENSE)
