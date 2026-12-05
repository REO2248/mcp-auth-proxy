# MCP Auth Proxy

**One Worker. Any compatible remote MCP.**

静的な HTTP ヘッダー（Bearer、Basic、API キー、Cloudflare Access Service Token など）でしか保護されていないリモート MCP サーバーを、OAuth を必要とする Web MCP クライアント（ChatGPT、Gemini App、Claude Web など）に接続するための Cloudflare Worker です。

- 接続先ごとの設定・再デプロイ・事前登録は不要です。クライアントに `https://<worker>/mcp` を登録し、OAuth の認可画面で上流 URL と認証ヘッダーを入力します。
- 上流の URL と資格情報はストレージに保存しません。暗号化したうえで、クライアントが持つトークンの中にだけ入れます。通常の MCP 通信ではストレージに一切アクセスしません。
- 状態を持つのは OAuth の制御に必要な最小限（code の一回限りの消費、refresh family、DCR 登録）だけで、同じデプロイ内の SQLite Durable Object に置きます。

> [!WARNING]
> **実験的なソフトウェアです。** 実装と自動テスト（workerd 上の模擬環境）は完了していますが、**実際のクライアント・Cloudflare 本番環境での検証は一切行っていません**。第三者によるセキュリティ監査も受けていません。互換性や安全性が確認済みであるとは受け取らないでください。
>
> 未確認の主な事項（手順は [docs/verification.md](docs/verification.md)）:
> - ChatGPT / Gemini App / Claude Web で実際に接続・refresh・再認可できるか（特に Gemini と refresh rotation の相性）
> - **Free プラン**: Deploy ボタンでのデプロイ、1 リクエストあたりの CPU 時間（10 ms 以内か）、Rate Limiting binding が使えるか
> - **Cloudflare Access**: workers.dev のホスト名で `/authorize` のパスだけを保護できるか
> - **SSRF**: 公開名が private IP を指す場合に Workers の fetch が private network へ届かないこと（Cloudflare のネットワーク境界に依存）、`global_fetch_strictly_public` の実際の効果
> - gzip / br 応答、クライアント切断時のキャンセル、長い callback URL
>
> 仕様は [SPEC.md](SPEC.md) を参照してください。

## 仕組み

```
MCP クライアント ──OAuth──▶ Worker（認可サーバー：/authorize /token /register /revoke）
       │                         │  上流 URL とヘッダーを JWE（A256GCM）で暗号化してトークンに入れる
       └──Bearer──▶ Worker /mcp ─┴─ 復号 → 検証 → 上流ヘッダーだけを付けて HTTPS で転送 ──▶ 上流 MCP
```

## デプロイ

### 1. Secrets を作る

32 バイトの乱数を base64url で表した値を**2つ**作ります。一つを `TOKEN_KEY`、もう一つを `ADMIN_SECRET` にしてください（同じ値は使えません）。

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
# または
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

ターミナルがない場合は、ブラウザの開発者コンソールで次を実行します。

```js
btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')
```

`ADMIN_SECRET` は認可のたびに入力するので、パスワードマネージャーに保存してください。`TOKEN_KEY` を変更すると、すべての接続で再認可が必要になります。

### 2a. Deploy to Cloudflare ボタン

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/REO2248/mcp-auth-proxy)

ボタンを押すと、Worker と Durable Object が作成されます。設定画面で `TOKEN_KEY` と `ADMIN_SECRET` を入力してください。**このボタンでのデプロイ（特に Free プラン）は未検証です。** 動かない場合は 2b の CLI 手順を使ってください。

### 2b. CLI

```sh
git clone https://github.com/REO2248/mcp-auth-proxy.git
cd mcp-auth-proxy
npm ci
npx wrangler login
npx wrangler deploy
npx wrangler secret put TOKEN_KEY     # 対話的に貼り付ける（シェル履歴に残さない）
npx wrangler secret put ADMIN_SECRET
```

Secrets が揃うまでは `/healthz` が 503 を返し、`/healthz` 以外もすべて 503 になります（fail closed）。設定後に `https://<worker>.<account>.workers.dev/healthz` が `ok` を返せば完了です。

### Free プランについて

Workers Free は 1 日 10 万リクエストまで、1 リクエストあたり CPU 10 ms までです。SQLite Durable Object も Free で利用でき、1 日 10 万リクエストまでです（Cloudflare の公式資料、2026-12 時点）。MCP の呼び出しは Workers のリクエストとして数えられますが、Durable Object は使いません。個人・小規模の利用を想定しています。

## 使い方

1. クライアントに、MCP サーバーの URL として次のいずれかを登録します。
   - `https://<worker>.<account>.workers.dev/mcp`
   - `https://<worker>.<account>.workers.dev/mcp/<label>`（`<label>` は英数字・`_`・`-`、1〜64 文字、最大 4 段）

   ラベルは接続を区別するための名前で、**接続先の選択には使われません**。上流を複数使う場合は、ラベルを分けて別々の接続にしてください。同じ URL で再認可すると上流を差し替えられますが、以前の grant は自動では失効しません。
2. ブラウザに認可画面が開きます。リダイレクト先のホストとクライアント ID を確認してください。
   - CIMD のクライアント（例: ChatGPT）は、最初に `ADMIN_SECRET` を入力して「クライアントを検証」を押します。メタデータ文書を取得して検証した後、上流の入力欄が表示されます。
   - DCR のクライアントは、最初の画面で `ADMIN_SECRET` と上流情報をまとめて入力します。
3. 上流 MCP の URL（https、ポート 443）と、必要な認証を入力します。Bearer、Basic、CF-Access-Client-Id / Secret、カスタムヘッダー（API キーなど）は併用できます。
4. 「認可する」を押すとクライアントに戻り、接続が完了します。上流の資格情報が正しいかどうかは、最初の MCP 通信で分かります（プロキシは接続確認のために勝手に tools を呼びません）。

## クライアント別のメモ

公式資料に書かれている内容です（2026-12 時点）。**実機での動作は未確認です。**

| クライアント | 登録方式 | callback | 備考 |
|---|---|---|---|
| ChatGPT | CIMD を優先（`https://chatgpt.com/oauth/client.json`）、DCR にも対応 | `https://chatgpt.com/connector_platform_oauth_redirect`（RFC 9207 `iss` に対応した AS 向けの固定 URL） | API キーを直接設定することはできないので、本プロキシが必要。CIMD の認証方式は `none` を選ぶ |
| Gemini App | DCR（`registration_endpoint` が必須）、または手動でのクライアント情報入力 | `https://oauth-redirect.googleusercontent.com/r/...` | Google の開発者文書は refresh token を rotation しない運用に触れている。カスタム app で実際にどうなるかは未確認（SPEC §8） |
| Claude Web | CIMD / DCR / 独自クライアント | `https://claude.ai/api/mcp/auth_callback` | API キーやカスタムヘッダーを直接設定できる場合は、本プロキシなしでも接続できる |

いずれのクライアントでも、ラベル付き URL が動くかどうかは、そのクライアントが RFC 9728 の `authorization_servers` に従うか、`resource` を送るかによります（SPEC §3）。

## Cloudflare Access（任意）

標準の保護は `ADMIN_SECRET` です。代わりに Cloudflare Access の identity で認可画面を保護することもできます。

1. Zero Trust → Access → Applications で self-hosted アプリケーションを作成し、対象を `<worker>.<account>.workers.dev/authorize` の**パスだけ**にします。`/token`、`/register`、`/revoke`、`/.well-known`、`/mcp` は保護しないでください（クライアントの通信が Access のログイン画面で止まってしまいます）。
2. `wrangler.jsonc` の `vars` で `"AUTH_MODE": "access"` にしてデプロイします。この場合 `ADMIN_SECRET` は不要です。
3. Worker は `ctx.access.getIdentity()` で identity を取得し、取得できなければ 403 を返します（fail closed）。

workers.dev のホスト名でパス単位の Access 保護ができるかどうかは未確認です。できない場合は、独自ドメインを Worker に割り当て、`PUBLIC_ORIGIN` でそのドメインに固定してください。

上流が Cloudflare Access で保護されている場合は、認可画面の CF-Access-Client-Id / Secret 欄に Service Token を入力します。Gateway 側で Zero Trust の設定は不要です。

## 設定

| 名前 | 種類 | 既定 | 説明 |
|---|---|---|---|
| `TOKEN_KEY` | Secret | （必須） | 32 バイト、base64url |
| `ADMIN_SECRET` | Secret | （secret モードで必須） | 32 文字以上の乱数。`TOKEN_KEY` とは別の値 |
| `AUTH_MODE` | Var | `secret` | `secret` または `access` |
| `PUBLIC_ORIGIN` | Var | なし | 例 `https://mcp.example.com`。これ以外の hostname は 421 |
| `UPSTREAM_HOST_ALLOWLIST` | Var | なし | 例 `api.example.com,.internal-tools.example.net`（`.` で始めるとサブドメインに一致） |

有効期限（アクセス 15 分、refresh idle 30 日、grant 90 日、code 120 秒、認可画面 10 分、未使用の DCR 登録 7 日）は `src/config.ts` の定数です。

### レート制限（任意）

Workers Rate Limiting binding が使える場合は、`wrangler.jsonc` に次を追加します。`period` は 10 秒か 60 秒です。

```jsonc
"ratelimits": [{ "name": "RATE_LIMITER", "namespace_id": "1001", "simple": { "limit": 30, "period": 60 } }]
```

`/authorize` の POST、`/token`、`/register`、`/revoke` に、IP（HMAC 化したもの）単位で適用されます。制限は Cloudflare のロケーションごとの近似値です。Free プランで使えるかどうかは未確認なので、標準の設定には含めていません。追加しなくても、サイズ上限・DCR の登録数上限・TTL は常に有効です。

## セキュリティモデルと制約

- **トークンの中身**: アクセストークンと refresh token には、上流 URL と上流ヘッダーが暗号化されて入っています。トークンを盗まれると、期限内はプロキシ経由で上流を使われます。`TOKEN_KEY` を持っている人は、どのトークンでも復号できます。前方秘匿性はありません。
- **AI が上流の権限を使える**: 認可したクライアントの AI は、入力した資格情報の権限で上流を操作できます。上流の資格情報には必要最小限の権限を付けてください。
- **失効までの遅延**: アクセストークン（15 分）はステートレスなので、個別に即時失効できません。revoke で止まるのは refresh だけです。進行中のストリームも、アクセストークンの期限で終了します。緊急時は、上流側で資格情報を失効させる（最も確実）か、`TOKEN_KEY` を交換して全員に再認可させてください。
- **Refresh**: public client は毎回 rotation し、古い token が再提示されたら family 全体を失効させます。クライアントが refresh を同時に実行したり再試行したりすると、再認可を求められることがあります（安全側の仕様です）。
- **CIMD**: 認可時に検証した内容を grant に固定します。クライアントがメタデータ文書を変更・撤回しても、既存の grant は失効しません。
- **残留**: 認可コードの一時データ（暗号化済み、120 秒）が、削除後も Durable Object の PITR やバックアップに一定期間残る可能性があります。復号には `TOKEN_KEY` と code の両方が必要です。
- **SSRF**: 上流と CIMD の宛先は、公開 DNS 名を持つ https:443 の URL に限ります。IP literal、localhost、内部用ドメインは拒否し、redirect には従いません。それでも DNS rebinding は名前の検査だけでは防げません。private network に届かないことは Cloudflare のネットワーク境界に依存しており、実機検証の対象です。信頼できない人を管理者にしないでください。
- **上流の応答**: 上流がレスポンス本文に資格情報を含めて返すなど、上流の振る舞いは保護の対象外です。
- **サイズ**: 上流 URL は 2048 文字まで、ヘッダーは 8 件・各 2048 文字・合計 3 KiB まで、上流情報の合計は 4 KiB まで、MCP のリクエスト本文は 16 MiB までです。
- **非対応**: loopback callback（CLI / ネイティブアプリ）、旧 HTTP+SSE transport、MCP のバージョン変換、上流の OAuth、mTLS。

## 障害の切り分け

| 症状 | 確認すること |
|---|---|
| `/healthz` が 503 | `TOKEN_KEY` が 43 文字の base64url か、`ADMIN_SECRET` が 32 文字以上で別の値か |
| 認可画面に「登録されていない」と出る | 未使用の DCR 登録が 7 日で失効した、または別のラベル（issuer）で登録した。クライアントから接続をやり直す |
| クライアントがラベル付き URL で失敗する | そのクライアントが `resource` も PRM の `authorization_servers` も使わず、root の discovery だけを見ている可能性。`/mcp` を使う |
| `502 upstream_auth_error` | 上流が 401 / 403 を返した。資格情報を入れ直して再認可する |
| `502 upstream_redirect` / `upstream_bad_response` | 上流 URL が間違っている（HTML のログイン画面や 404 ページを返している）。`upstream_status` を確認する |
| 15 分ごとに切れる | アクセストークンの期限。クライアントが refresh するはず。refresh が `invalid_grant` なら、同時 refresh による family の失効を疑う |

## 開発

```sh
npm ci
npm run typecheck   # tsc（strict）
npm run lint        # tsc に未使用・暗黙 return などの追加検査
npm test            # Vitest + @cloudflare/vitest-plugin（workerd 上、91 件）
npm run build       # wrangler deploy --dry-run
```

ローカルで動かすには、`.dev.vars.example` を `.dev.vars` にコピーして値を入れ、`npx wrangler dev --local-protocol https` を実行します（http では 421 になります）。

## ライセンス

MIT。OAuth の設計では [cloudflare/workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider)（MIT）を参考にしましたが、コードは流用していません。
