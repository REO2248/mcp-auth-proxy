# MCP Auth Proxy

**One Worker. Any compatible remote MCP.** · [English](README.md)

静的な HTTP ヘッダー（Bearer トークン、Basic、API キー、Cloudflare Access Service Token）でしか保護されていないリモート MCP サーバーを、OAuth を必要とする Web MCP クライアント（ChatGPT、Gemini App、Claude Web など）で使えるようにする Cloudflare Worker です。

- 接続先ごとの設定・再デプロイ・事前登録は不要です。クライアントに `https://<worker>/mcp` を追加し、OAuth の認可画面で上流 URL とヘッダーを入力します。
- 上流の URL と資格情報は保存しません。暗号化して、クライアントが持つトークンの中にだけ入れます。通常の MCP 通信ではストレージに一切アクセスしません。
- 状態を持つのは OAuth の制御に必要な最小限（code の一回限りの消費、refresh family、動的登録）だけで、同じデプロイ内の SQLite Durable Object に置きます。

> [!WARNING]
> **実験的なソフトウェアです。** 実装は完了しており、ローカルの Workers runtime（workerd）と模擬上流での自動テストで確認しています。**実際の MCP クライアントや Cloudflare 本番環境での検証はしておらず、第三者のセキュリティ監査も受けていません。** 安全性や互換性が確認済みだとは受け取らないでください。
>
> 未確認の事項（チェックリスト: [docs/verification.md](docs/verification.md)、Issue #9・#14 で管理）:
> - ChatGPT / Gemini App / Claude Web からの接続・refresh・再認可（特に Gemini と refresh rotation の相性）
> - **Free プラン**: Deploy ボタン、1 リクエストあたりの CPU 時間（上限 10 ms）、Rate Limiting binding が使えるか
> - **Cloudflare Access**: `workers.dev` のホスト名で `/authorize` のパスだけを保護できるか
> - **egress / SSRF**: private IP を指す公開名に Workers から届かないこと。確認できるまでは `UPSTREAM_HOST_ALLOWLIST` を設定してください
> - 本番での圧縮された上流応答とクライアント切断の扱い、実際のブラウザ・支援技術での認可画面

仕様: [SPEC.md](SPEC.md)

## 仕組み

```
MCP クライアント ──OAuth──▶ Worker（認可サーバー：/authorize /token /register /revoke）
       │                         │  上流 URL とヘッダーを JWE（A256GCM）で暗号化してトークンに入れる
       └──Bearer──▶ Worker /mcp ─┴─ 復号 → 検証 → 上流ヘッダーだけを付けて HTTPS で転送 ──▶ 上流 MCP
```

## デプロイ

### 1. Secret を 2 つ作る

`TOKEN_KEY` と `ADMIN_SECRET` は、どちらも 32 バイトの乱数を base64url（43 文字）にした値で、**互いに別の値**にします。

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
# または
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

ターミナルがない場合は、設定前の Worker のトップページを開くと初期設定ページが表示され、**生成** ボタンでブラウザ内で値を作れます（どこにも送信・保存しません）。

`ADMIN_SECRET` は認可のたびに入力するので、パスワードマネージャーに保存してください。`TOKEN_KEY` を変えると、すべての接続で再認可が必要になります。

### 2a. Deploy to Cloudflare ボタン

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/REO2248/mcp-auth-proxy)

ボタンを押すと Worker と Durable Object が作成され、`TOKEN_KEY` と `ADMIN_SECRET` の入力を求められます（[`.dev.vars.example`](.dev.vars.example) から読み取り、説明は `package.json` にあります）。**ボタンでのデプロイ（特に Free プラン）は未検証です。** うまくいかない場合は次の CLI 手順を使ってください。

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

### 3. 設定の確認

設定が正しければ `https://<worker>.<account>.workers.dev/healthz` が `ok` を返します。そうでなければ `503 misconfigured: …` で直すべき設定の名前を返し（値は表示しません）、`/healthz` と初期設定ページ以外はすべて停止したままです（fail closed）。

### Free プランについて

Workers Free は 1 日 10 万リクエスト、1 リクエストあたり CPU 10 ms までです。SQLite Durable Object も Free で使え、1 日 10 万リクエストまでです（Cloudflare の公式資料、2026 年 12 月時点）。MCP の呼び出しは Workers のリクエストとして数えられますが、Durable Object は使いません。個人・小規模での利用を想定しています。

## クライアントの接続

1. `https://<worker>/` を開いて MCP URL（`https://<worker>/mcp`）をコピーします。
2. クライアントにカスタムコネクタ／リモート MCP サーバーとして追加します。
3. クライアントが認可画面を開きます。戻り先を確認し、管理用シークレットでサインインし、上流 MCP の URL と認証方式（なし・Bearer・Basic）、必要なら追加ヘッダー（Access Service Token、API キーのヘッダー）を入力して承認します。

**ラベル**: 複数の接続を区別するには `https://<worker>/mcp/<label>`（英数字・`-`・`_`、最大 4 階層）を使います。ラベルは名前にすぎず、上流を選ぶものではありません。root の discovery しか使わないクライアントもあるので、ラベル付き URL で失敗したら `/mcp` を使ってください。

**再接続**: 上流の資格情報が変わった・期限が切れた、サーバーの鍵を交換した、クライアントが再サインインを求めている、といった場合は、クライアントでコネクタを削除して追加し直します。

### クライアント別のメモ

公式資料に基づく内容です（2026 年 12 月時点）。**実機では確認していません。**

| クライアント | 登録方式 | callback | 備考 |
|---|---|---|---|
| ChatGPT | CIMD を優先（`https://chatgpt.com/oauth/client.json`）、DCR にも対応 | `https://chatgpt.com/connector_platform_oauth_redirect` | API キーを直接設定できないので本プロキシが必要。文書が示す `none` 方式で token endpoint を使う |
| Gemini App | DCR（`registration_endpoint` が必須）、または手動でのクライアント情報入力 | `https://oauth-redirect.googleusercontent.com/r/...` | Google の開発者資料は refresh token を rotation しない運用に触れている。本プロキシの rotation との相性は未確認（SPEC §8） |
| Claude Web | CIMD / DCR / 独自クライアント | `https://claude.ai/api/mcp/auth_callback` | API キーやカスタムヘッダーを直接設定できる場合は、本プロキシなしでも接続できる |

### 認可画面が示すこと・示さないこと

- 戻り先のホスト、正確な redirect URI、client ID、自己申告の名前、MCP URL（resource）を表示します。
- **動的登録**: 誰でもクライアントを登録でき、名前は自己申告です。
- **Client ID Metadata Document（「メタデータ確認済み」）**: client ID の URL にある文書に、この redirect URI が載っていることを確認しただけです。その URL の運営者がこの戻り先を認めていることは分かりますが、**運営者が誰かは保証しません。**
- 承認すると、そのクライアントの AI は、入力した資格情報で上流を呼び出せるようになります（トークンの期限切れか接続の削除まで）。上流の資格情報には必要最小限の権限を付けてください。
- 入力を間違えた場合、安全な値（クエリやトークン状の部分を含まない URL、選択した項目、ヘッダー名）は残し、秘密の値だけ再入力を求めます。秘密の値をブラウザに送り返したり保存したりすることはありません。

## Cloudflare Access（任意）

標準の保護は `ADMIN_SECRET` です。代わりに Cloudflare Access の identity で認可画面を保護できます。

1. Zero Trust → Access → Applications で self-hosted アプリケーションを作成し、対象を `<worker>.<account>.workers.dev/authorize` の**パスだけ**にします。`/token`・`/register`・`/revoke`・`/.well-known`・`/mcp` は保護しないでください（クライアントの通信が Access のログイン画面で止まります）。
2. `wrangler.jsonc` の `vars` で `"AUTH_MODE": "access"` にしてデプロイします。この場合 `ADMIN_SECRET` は不要です。
3. Worker は `ctx.access.getIdentity()` で identity を取得します。これは Access がそのリクエストを認証したときだけ存在します。取得できない場合や、認可の途中で identity が変わった場合は 403 を返します（fail closed）。`Cf-Access-*` のリクエストヘッダーは信用しません。

workers.dev のホスト名でパス単位の Access 保護ができるかは未確認です。できない場合は独自ドメインを割り当て、`PUBLIC_ORIGIN` で固定してください。

**上流**が Cloudflare Access で保護されている場合は、認可画面で「Cloudflare Access Service Token」にチェックを入れて Service Token を入力します。プロキシ側に Zero Trust の設定は不要です。

## 設定

| 名前 | 種類 | 既定 | 説明 |
|---|---|---|---|
| `TOKEN_KEY` | Secret | （必須） | 32 バイトの乱数、base64url（43 文字） |
| `ADMIN_SECRET` | Secret | （secret モードで必須） | 43〜256 文字の可視 ASCII、16 種類以上の文字、`TOKEN_KEY` とは別の値。`TOKEN_KEY` と同じ方法で生成してください。この検査は間違いを防ぐためのもので、エントロピーを測るものではありません |
| `AUTH_MODE` | Var | `secret` | `secret` または `access` |
| `PUBLIC_ORIGIN` | Var | なし | 例 `https://mcp.example.com`。これ以外のホスト名は 421 |
| `UPSTREAM_HOST_ALLOWLIST` | Var | なし | 例 `api.example.com,.tools.example.net`（`.` で始めるとサブドメインに一致）。不正な要素があると fail closed。egress の境界が確認できるまでは**設定を推奨** |

有効期限（アクセストークン 15 分、refresh idle 30 日、grant 90 日、code 120 秒、認可画面 10 分、未使用の登録 7 日）とサイズの上限は `src/config.ts` の定数です。

### レート制限（任意）

Workers Rate Limiting binding が使える場合は、`wrangler.jsonc` に次を追加します（`period` は 10 秒か 60 秒）。

```jsonc
"ratelimits": [{ "name": "RATE_LIMITER", "namespace_id": "1001", "simple": { "limit": 30, "period": 60 } }]
```

`POST /authorize`・`/token`・`/register`・`/revoke` に、クライアント IP（HMAC 化したもの。生の値は保存しない）単位で適用されます。制限は Cloudflare のロケーションごとの近似値で、全体の上限ではありません。Free プランで使えるかは公式資料に記載がなく未確認なので、標準では有効にしていません。なくても、サイズ上限・TTL・匿名登録の公平な受け入れ制御（未承認の登録は全体 200 件、IPv4 アドレスまたは IPv6 /64 ごとに 5 件まで。承認済みの登録は押し出されない）は常に有効です。

## セキュリティモデルと制約

- **確認済みの範囲**: ローカル workerd と模擬上流での自動テストだけです（117 件: OAuth フロー、リプレイの扱い、トークンの形式、egress の名前検査、redirect、キャッシュのオプション、ストリーミング、圧縮、画面のエスケープ）。本番 Cloudflare や実際のクライアントでは何も確認していません。
- **トークンの中身**: アクセストークンと refresh token には、上流 URL とヘッダーが暗号化されて入っています。盗まれると期限まではプロキシ経由で上流を使われます。`TOKEN_KEY` を持つ人はどのトークンも復号できます。前方秘匿性はありません。
- **AI が上流の権限を使う**: クライアントの AI は、入力した資格情報の権限で上流を操作できます。最小権限の資格情報を使ってください。
- **失効までの遅延**: アクセストークン（15 分）はステートレスで個別に失効できず、revoke で止まるのは refresh だけです。ストリームもアクセストークンの期限で終わります。緊急時は上流側で資格情報を失効させる（最も確実）か、`TOKEN_KEY` を交換してください。
- **Refresh**: public client は refresh のたびに rotation し、古い refresh token が提示されると family 全体を失効させます。同時実行や再試行で再認可が必要になることがあります（安全側の動作）。
- **code の再利用**: 再利用された認可コードで grant を失効させるのは、元の issuer・クライアント・redirect URI・PKCE verifier がそろった提示だけです。それ以外は副作用なしで拒否します。
- **クライアントのメタデータ**: CIMD の内容は認可時に一度だけ確認して grant に固定します。文書を変更・撤回しても既存の grant は失効しません。
- **保存データの残留**: 期限切れの行はすぐに無視され、code と transaction は期限の直後、登録と grant は 1 時間以内に alarm で削除されます（正確な時刻ではありません）。削除した行も Durable Object の point-in-time recovery に最大 30 日残り得ます。そこにある code の暗号文の復号には `TOKEN_KEY` と code の両方が必要です。
- **egress / SSRF**: 上流とメタデータの URL は、公開 DNS 名の `https`・ポート 443 に限ります。IP literal、localhost、特殊用途・内部用の名前、userinfo、プロキシ自身のホストは拒否し、redirect には従いません。名前の検査では DNS rebinding や、private アドレスに解決される公開名は防げません。Cloudflare がそうした fetch を遮断するかは**未確認**で、`global_fetch_strictly_public` は private network 用のファイアウォールではありません。`UPSTREAM_HOST_ALLOWLIST` を使い、信頼できない人に管理用シークレットを渡さないでください。
- **キャッシュ**: 上流とメタデータの fetch は `cache: "no-store"` で、Cloudflare 外の origin については Cloudflare のキャッシュを使いません。上流自身のキャッシュ（Cloudflare 上の上流 zone のキャッシュルールを含む）はプロキシの制御外です。
- **圧縮**: 上流には identity（無圧縮）を求め、必要なら gzip をプロキシ内で解凍します。それ以外の圧縮（brotli など）は `502 upstream_bad_response` で拒否します。
- **上流の振る舞い**（応答に資格情報を含めて返すなど）は保護の対象外です。
- **非対応**: loopback callback（CLI / ネイティブアプリ）、旧 HTTP+SSE transport、MCP のバージョン変換、上流の OAuth、mTLS。

## 障害の切り分け

| 症状 | 確認すること |
|---|---|
| `/healthz` が `misconfigured: …` | 表示された設定を直す。`TOKEN_KEY` は 43 文字の base64url、`ADMIN_SECRET` は 43 文字以上で別の値。v1 からの更新では、32〜42 文字の管理用シークレットは使えなくなった |
| 「登録されていないか、登録の期限が切れています」 | 未使用の登録は 7 日で削除される（新しい匿名登録に押し出されることもある）。または別のラベルで登録した。コネクタを削除して追加し直す |
| `/token` で `invalid_client`「unknown or expired client; register again」 | 同上。クライアントが登録し直す必要がある |
| ラベル付き URL で失敗する | クライアントが `resource` や PRM を使っていない可能性。`/mcp` を使う |
| `502 upstream_auth_error` | **上流**が保存された資格情報を拒否した（このプロキシではない）。正しい資格情報で再認可する |
| `502 upstream_redirect` / `upstream_bad_response` | 上流 URL の誤り（ログイン画面・redirect・HTML・未対応の圧縮を返している）。`upstream_status` を確認する |
| `401` と `WWW-Authenticate: Bearer … error="invalid_token"` | **このプロキシ**のトークンが期限切れか不正。クライアントが refresh するはず。しなければ再接続する |
| refresh が `invalid_grant`「reuse detected」で失敗する | 古い refresh token が提示された（同時実行や再試行）。安全のため grant を失効させた。再接続する |
| `TOKEN_KEY` を変えたらすべて失敗する | 想定どおり。全トークンが無効になるので、すべてのクライアントを再接続する |

## 開発

```sh
npm ci
npm run typecheck   # tsc（strict）
npm run lint        # tsc に追加の検査（未使用コード、暗黙の return など）。独立した linter は使っていない
npm test            # Vitest + @cloudflare/vitest-plugin（workerd 上、117 件、オフライン）
npm run build       # wrangler deploy --dry-run
```

ローカルで動かすには、`.dev.vars.example` を `.dev.vars` にコピーして値を入れ、`npx wrangler dev --local-protocol https` を実行します（http では 421）。ローカルの workerd では `global_fetch_strictly_public` は効果がありません。

## ライセンス

MIT。OAuth の設計では [cloudflare/workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider)（MIT）を参考にしましたが、コードは流用していません。
