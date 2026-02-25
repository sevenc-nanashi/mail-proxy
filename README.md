# SMTP Gmail Proxy

自分の家のクソ古い（どれくらい古いかというと、SSL/TLS周りのバージョン違いでGmailにつながらない）NAS用に作ったGmailプロキシ。

## LS-WVL用にビルド

```
GOOS=linux GOARCH=arm GOARM=5 go build .
```

## 必要なもの

- Go 1.25+
- Gmail App Password

## 設定

環境変数で設定します。

- `GMAIL_USER` (必須): Gmail アドレスまたは SMTP ユーザー名
- `GMAIL_PASS` (必須): Gmail アプリ パスワード
- `LISTEN_ADDR` (任意、既定 `:2525`): 監視するアドレス
- `GMAIL_HOST` (任意、既定 `smtp.gmail.com`)
- `GMAIL_PORT` (任意、既定 `587`)
- `RELAY_FROM` (任意): MAIL FROM をこのアドレスに上書き
- `PROXY_USER` (任意): このユーザー名で受信側 AUTH を有効化
- `PROXY_PASS` (任意): 受信側 AUTH のパスワード
- `MAX_MESSAGE_BYTES` (任意、既定 `10485760`)
- `READ_TIMEOUT` (任意、既定 `30s`)
- `WRITE_TIMEOUT` (任意、既定 `30s`)

## 実行

```bash
GMAIL_USER=you@gmail.com \
GMAIL_PASS=app-password \
PROXY_USER=proxyuser \
PROXY_PASS=proxypass \
RELAY_FROM=you@gmail.com \
go run .
```

## テスト

`swaks` の例:

```bash
swaks --server localhost:2525 --from you@gmail.com --to test@example.com \
  --auth LOGIN --auth-user proxyuser --auth-password proxypass \
  --header "Subject: test" --body "hello"
```

## ライセンス

MIT Licenseで公開しています。[LICENSE](LICENSE)を参照。
