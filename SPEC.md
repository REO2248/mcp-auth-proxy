# MCP Auth Proxy — 最終仕様 (v1)

- 状態: 実装済み・自動テスト済み。**実機（ChatGPT / Gemini App / Claude Web、Cloudflare 本番環境）は未検証**（§17）。
- 位置付け: 本書が正。初期の実装指示書（v0、非公開）からの変更点と根拠は §16。
- 基準: MCP 2026-07-28（Authorization / Client Registration / Streamable HTTP）と、2025 系の Streamable HTTP クライアント。OAuth 2.1 draft、RFC 6749 / 6750 / 7009 / 7591 / 7636 / 8414 / 8707 / 9207 / 9700 / 9728。

## 1. 製品定義

一つの Cloudflare Worker をデプロイするだけで、静的な HTTP ヘッダー（Bearer、Basic、API キー、Cloudflare Access Service Token など）で保護されたリモート MCP サーバーに OAuth を後付けする。利用者は OAuth の認可画面で上流 URL と認証ヘッダーを入力する。プロキシはそれらを暗号化して自分のトークンに入れ、MCP リクエストごとに復号して上流へ転送する。

- **対象**: ChatGPT、Gemini App、Claude Web など、コンシューマ向けの Web MCP クライアント（HTTPS の callback を使うもの）。
- **対象外**: CLI・ネイティブアプリ・loopback callback（RFC 8252）、MCP Inspector の loopback フロー、旧 HTTP+SSE transport（2024-11-05）、stdio / WebSocket、MCP のバージョン変換・集約・ツールフィルタリング、管理画面、ユーザー登録、RBAC、上流 OAuth の取得、private network への接続。
- **前提**: 信頼できる運用者が自分で運用する（self-host）。信頼できない管理者に公開するマルチテナントサービスではない。

## 2. 構成

- 単一 Worker（TypeScript、Workers 標準 API、Web Crypto、`jose`）と、同じデプロイ内の SQLite-backed Durable Object（`OAuthState`、インスタンスは `global` の一つ）。Secrets は `TOKEN_KEY` と `ADMIN_SECRET` の二つ。
- KV / D1 / R2 / Queues / Cron / 外部 IdP / 独自ドメインは不要。
- **データプレーン（`/mcp*`）はストレージを一切読み書きしない**。上流 URL と上流ヘッダーはアクセストークン（JWE）にだけ入っている。
- DO が持つのは制御プレーンの最小限の状態だけ: DCR 登録、使用済み transaction ID、認可コードの索引と一時データ、grant（refresh family）の状態。
- OAuth サーバーは独自実装。`cloudflare/workers-oauth-provider`（MIT）は参考にしたのみで、コードは流用していない。不採用の理由: MCP リクエストのたびに KV を読む、resource が構築時に固定される、旧世代の refresh token を再受理する、KV 上の rotation に競合がある（issue #214）。

## 3. リソースと issuer（1対1）

| MCP URL（resource） | issuer | AS metadata | エンドポイント |
|---|---|---|---|
| `<origin>/mcp` | `<origin>` | `/.well-known/oauth-authorization-server` | `/authorize/mcp` `/token/mcp` `/register/mcp` `/revoke/mcp` |
| `<origin>/mcp/<label>` | `<origin>/oauth/mcp/<label>` | `/.well-known/oauth-authorization-server/oauth/mcp/<label>` | `/authorize/mcp/<label>` など |

- PRM（RFC 9728）は `/.well-known/oauth-protected-resource/mcp[/<label>]`。互換のため root の `/.well-known/oauth-protected-resource` は `/mcp` の PRM を返す。
- 動的 issuer は事前登録なしで、同じ Worker・同じコードから生成する。ラベルは接続を区別するための不透明な名前で、**上流の選択にもパスの付加にも使わない**。上流 URL はトークンからのみ決まる。
- エンドポイントを `/<endpoint><resource path>` に置く理由: Cloudflare Access で `/authorize` 配下を一つのパスルールで保護できる。RFC 8414 は endpoint を issuer のパス配下に置くことを要求していない。
- **canonical 形**: resource path は `^/mcp(/[A-Za-z0-9_-]{1,64}){0,4}$`。この文字集合には dot segment、percent-encoding（encoded slash・二重エンコードを含む）、backslash、空セグメント（`//`、末尾 `/`）が入り得ない。そのため受理したパスは常に canonical で、バイト列のまま比較する。大文字・小文字は区別する。ルーティングは `request.url` の生の文字列に対して行い、WHATWG URL の正規化を経由しない。この規則に合わないパスは 404。
- `/mcp` へのクエリは 400。アクセストークンを URL で受け取ることはない。
- origin は実際に到達した `request.url` から決める。`Host` / `X-Forwarded-*` / `Forwarded` は使わない。`https` 以外は 421。`PUBLIC_ORIGIN` を設定すると、それ以外の hostname（独自ドメインと workers.dev の混用など）も 421 にする。`preview_urls` は無効。
- **resource indicator（RFC 8707）**: 送られてきた場合は完全一致を必須とする（scheme と host の大文字・小文字のみ同一視。origin と異なる port（明示的な `:443` を含む）、userinfo・query・fragment・末尾 `/` は不一致）。不一致は `invalid_target`。省略された場合は、その issuer の唯一の resource とする。MCP はクライアントに送信を MUST で要求しているので、省略はクライアント側の逸脱であり、サーバーの互換処理として扱う。root issuer の audience は `/mcp` だけなので、root の discovery しか使わないクライアントがラベル付き URL を使うと audience 不一致で失敗する。広い audience は発行しない。
- code・アクセストークン・refresh token・DCR 登録は issuer に束縛する。

## 4. Discovery とチャレンジ

- PRM: `resource`、`authorization_servers: [issuer]`、`bearer_methods_supported: ["header"]`、`scopes_supported: ["mcp:access"]`。
- AS metadata: issuer、4 つの endpoint、`response_types_supported: ["code"]`、`response_modes_supported: ["query"]`、`grant_types_supported: ["authorization_code","refresh_token"]`、`code_challenge_methods_supported: ["S256"]`、token / revocation の認証方式 `none` `client_secret_basic` `client_secret_post`、`scopes_supported: ["mcp:access","offline_access"]`、`client_id_metadata_document_supported: true`、`authorization_response_iss_parameter_supported: true`。OIDC discovery と JWKS は提供しない。
- 未認証の MCP リクエスト: `401` + `WWW-Authenticate: Bearer resource_metadata="<正確な PRM URL>", scope="mcp:access"`。不正・期限切れのトークンには `error="invalid_token"` を付け、scope 不足は `403 insufficient_scope`。
- scope は `mcp:access` 一種類。`offline_access` は受理して無視する（refresh を発行するかどうかはクライアントの grant_types で決まる）。それ以外の scope は `invalid_scope`。refresh で scope を拡大することはできない。

## 5. クライアント登録

### 5.1 共通

- redirect URI は Web 用の `https` のみ。userinfo と fragment は禁止し、OAuth の応答パラメーター（`code` `state` `iss` `error*`）を最初から含むものは拒否する。認可要求の `redirect_uri` は必須で、登録値と文字列で完全一致させる。callback にパラメーターを付けるときは、登録された文字列に追記するだけで、URL を再シリアライズしない。
- クライアント名などの表示値は自己申告として扱い、そう表示する。logo などの外部リソースは読み込まない。

### 5.2 CIMD

- URL 形式の `client_id`（https、パスあり、userinfo・fragment・dot segment なし）を Client ID Metadata Document として扱う。
- **未認証の段階では取得しない**。管理者認証と CSRF の検証を終えた後（§6 の POST 1）にだけ取得する。取得条件: 公開 HTTPS 宛先の検査（§10）、GET、`redirect: manual` で 3xx は拒否、Cookie や認証ヘッダーを付けない、5 秒でタイムアウト、32 KiB まで（ストリームで計測）、`application/json` / `+json` のみ。
- 検証: `client_id` が URL と完全一致すること、`redirect_uris` に要求中の redirect URI が含まれること、`response_types` に `code` が含まれること、`grant_types` に `authorization_code` が含まれること（未対応の grant は無視して対応分だけ採用）。認証方式は `none` に限る。`token_endpoint_auth_method` または `token_endpoint_auth_methods_supported` に `none` があれば `none` を選ぶ（ChatGPT の文書は `none` と `private_key_jwt` の両方を載せている）。`none` がなければ拒否する。公開文書に書かれた共有 secret は信用しない。
- **キャッシュしない**。MCP の "SHOULD cache metadata respecting HTTP cache headers" からの意図的な逸脱で、理由は文書を取得するのが認可時の一度だけだから。
- 検証済みの登録内容（client_id、redirect URI、認証方式、refresh の可否）は grant に固定する。refresh では再取得しない。文書の変更や撤回（410 など）が既存の grant を自動的に失効させることはない（revoke するか鍵を交換する）。
- 許可する CIMD URL を制限する設定は設けていない（v1 の範囲外）。

### 5.3 DCR（RFC 7591）

- `POST /register<rp>`、JSON、16 KiB まで。`redirect_uris` は 1〜8 件。`token_endpoint_auth_method` は `none` / `client_secret_basic` / `client_secret_post` で、省略時は RFC どおり `client_secret_basic`。
- 未対応の grant は RFC 7591 §2（サーバーは要求値を「拒否または置換してよい」）に従い対応分だけで登録し、実際に登録した値を応答で返す。`authorization_code` を含まない場合や、`response_types` に `code` がない場合はエラー。
- `client_id` は 128 ビットの乱数。confidential client には 256 ビットの乱数 secret を一度だけ返し、DO には SHA-256 の digest だけを保存する。比較は定数時間で行う。
- 認証方式は登録時に固定し、downgrade（`none` での提示など）を拒否する。Basic と body の secret の併用は `invalid_request`。public client が secret を送った場合は `invalid_client`。空の `client_secret` は省略として扱う（RFC 6749 §3.2）。
- 期限: 未使用の登録は **7 日**。code 交換で grant を作ると、その登録の期限を grant の絶対期限以上に延長する（refresh が壊れないように）。`client_secret_expires_at` には発行時点の期限を返す（延長されることはあっても、短くなることはない）。
- 登録数の上限は 1000 件。上限に達したら、期限切れを掃除した後でも空きがなければ `503 temporarily_unavailable`。期限切れの `client_id` での認可要求はローカルエラーになる（redirect しない）。

## 6. 認可画面とトランザクション

1. **GET `/authorize<rp>`**（クエリのみ。パラメーターの重複は拒否）
   - `client_id` と `redirect_uri` を検証する。DCR のクライアントは登録内容（issuer 一致）と redirect URI を照合する。CIMD のクライアントは構文だけを見る。
   - クライアントと redirect URI が確定する前のエラーはローカルに表示し、確定した後のエラーは `error`・`state`・`iss` を付けて callback に返す。
   - 検証項目: `response_type=code`、`response_mode` は query のみ、PKCE `S256`（43 文字の base64url）、resource、scope、`state` は 1024 文字まで。
   - 短命（10 分）の transaction を JWE（目的 `tx`）で作る。中身は issuer、client_id、redirect URI、code_challenge、state、transaction ID、CSRF 値、期限、検証済みのクライアント情報（DCR の場合）、管理者の subject。transaction ごとの Cookie `mcpap_tx_<id>`（`HttpOnly; Secure; SameSite=Lax; Path=/authorize<rp>; Max-Age=600`）に CSRF 値を入れる。
2. **POST 1（action=verify、CIMD のみ）**
   - 同一 origin の検証（Origin ヘッダーがあれば一致必須）、form 形式のみ、本文 32 KiB まで、transaction の復号と期限・issuer、Cookie の定数時間照合、管理者認証。ここまで通ってから CIMD を取得・検証する。
   - 検証済みのクライアントと実際の redirect host を表示する画面を、更新した transaction とともに返す。
3. **POST 2（action=authorize）**
   - 同じ検査に加え、上流 URL と上流ヘッダーを受け取る。DCR の場合は管理者認証も同じ POST で行う。
   - 成功したら code を発行し、`303` で callback に `code`・`state`・`iss` を返す。
4. **action=cancel**: 検証済みの callback にだけ `access_denied` を返す。未検証の CIMD の場合はローカルに表示する。
5. 同じ transaction の二重送信は DO の transaction 予約で `409` にする。

- **管理者認証**: 標準は `ADMIN_SECRET`（32 文字以上の乱数、`TOKEN_KEY` とは別の値、プレースホルダーは拒否）を毎回入力する。`AUTH_MODE=access` では `ctx.access.getIdentity()` から得た identity を使い、得られなければ 403（fail closed）。ログインセッションは作らない。
- **秘密を置かない場所**: hidden フィールドに入るのは暗号化された transaction だけで、上流の秘密と管理用 secret は URL にも hidden フィールドにも入れない。エラー時にも入力値を HTML に戻さない。
- **画面のヘッダー**: `Cache-Control: no-store`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`、`X-Robots-Tag: noindex, nofollow`、`nosniff`、CSP（`default-src 'none'`、nonce 付き style、`frame-ancestors 'none'`、`base-uri 'none'`、`form-action 'self' <検証済み callback の origin>`）。最後の項目は、Chrome が POST 後の redirect にも form-action を適用するため。スクリプトは使わない。
- **上流認証の入力欄**: URL、Bearer、Basic（ユーザー名とパスワード。UTF-8 で base64 化し、ユーザー名に `:` は使えない）、CF-Access-Client-Id / Secret（両方必須）、カスタムヘッダー 4 行。これらは併用できる。値はすべて `type=password` でマスクする（表示切り替えはスクリプトが必要になるため設けていない）。

## 7. 認可コード

- code は 256 ビットの CSPRNG による opaque な値（43 文字）で、有効期間は 120 秒。callback URL には上流情報の暗号文を一切載せない。
- DO の索引には `HMAC-SHA256(HKDF(TOKEN_KEY,"code-index"), code)` を使う。
- 一時データ（issuer、audience、client、認証方式、refresh の可否、redirect URI、code_challenge、subject、grant ID、upstream）は `HKDF(IKM=TOKEN_KEY, salt=code, "code-payload")` で導出した鍵による JWE で暗号化して DO に置く。DO のスナップショットと code の両方が揃っても、`TOKEN_KEY` がなければ復号できない。code そのもの、平文、復号鍵は保存しない。
- **交換の手順**: クライアント認証 → 索引で一時データを取得 → 復号 → issuer / audience / client / 認証方式 / redirect URI / 期限 / PKCE（RFC 7636 の S256 を定数時間で比較）を検証 → DO で原子的に消費する（一時データを削除して墓標にし、grant を作成し、DCR 登録を延長する）。
- 検証に失敗しても code は消費しない。消費済みの code を同じクライアントが再提示した場合は、その grant を revoke する（RFC 6749 §4.1.2）。別のクライアントの提示では何も変更しない。同時に交換されても成功は一つだけ。
- 墓標は code の期限まで保持し、alarm で削除する。

## 8. トークン

- JWE compact、`alg=dir`、`enc=A256GCM`。鍵は `HKDF-SHA256(TOKEN_KEY, salt="mcp-auth-proxy", info="mcp-auth-proxy/v1/<purpose>")` で、目的（`tx` `access` `refresh` `code-index` `rate`）ごとに分ける。`typ=mcpap-<purpose>+jwe` とし、header は `alg` `enc` `typ` の三つ以外を拒否する（`zip`・`kid`・`jku` などは入り得ない）。claims の `v=1` と `p=<purpose>` も照合する。IV は jose が毎回乱数で生成する。最大 12 KiB。
- **アクセストークン**: `iss aud sub cid gid jti scp iat exp up`。15 分で、grant の絶対期限を超えない。`iat` は 30 秒まで未来を許容する。
- **refresh token**: `iss aud sub cid am gid jti gen iat exp(=grant の絶対期限) up`。idle は 30 日、絶対期限は 90 日。DO 側で現在の世代番号と SHA-256 digest を compare-and-swap する。
  - **public client（`none`）**: 毎回 rotation し、猶予は設けない。世代の古い本物の token が提示されたら family 全体を revoke する（RFC 9700 §4.14.2、MCP の "MUST rotate"）。同時に refresh されても成功は一つだけ。
  - **confidential client**: 現行は同じく rotation する（`ROTATE_CONFIDENTIAL_REFRESH = true`）。対象クライアントが rotation しない refresh を必要とすることが実機で確認できた場合に限り、クライアント認証と grant への束縛を前提として rotation なしに切り替えられる（DO の処理は実装・テスト済み）。public client を例外扱いにすることはない。
  - 偽造された token、別のクライアント、別の issuer / audience、未来の世代番号による要求は拒否するだけで、正当な grant を壊さない。
- **revocation（RFC 7009）**: クライアント認証が必須。そのクライアントの refresh token なら grant を revoke する。そのクライアントのアクセストークンなら `unsupported_token_type`（ステートレスなので個別には失効できない）。不明・期限切れ・他者の token には同じ `200` を返す。
- **即時失効はできない**: 発行済みのアクセストークンは最大 15 分有効なままで、進行中のストリームもその期限で打ち切られる。緊急時は上流側で資格情報を失効させるか、`TOKEN_KEY` を交換する（全接続の再認可が必要）。

## 9. Durable Object の状態と残留

| テーブル | 内容 | 寿命 |
|---|---|---|
| `clients` | DCR の ClientInfo（JSON）、secret の SHA-256、期限 | 未使用なら 7 日。使用済みなら grant の期限まで延長 |
| `txs` | 使用済みの transaction ID | 最大 10 分 |
| `codes` | HMAC 索引、grant ID、client ID、暗号化された一時データ（消費時に削除） | 120 秒 |
| `grants` | grant ID、client ID、状態、世代番号、refresh の digest、idle 期限、絶対期限 | 期限切れまたは revoke されたら GC |

- どの値にも上流 URL、上流の資格情報、token、code は含まれない（テストで確認済み）。
- 操作はすべて `transactionSync` の中で行い、途中に await を挟まない。GC は DO の alarm で 1 時間ごとに実行する。
- grant は token から再作成されることがないため、revoke・期限切れの行は削除してよい（無い grant は常に `invalid_grant`）。
- SQLite の PITR やバックアップには、削除済みの行（code の一時暗号文を含む）が一定期間残り得る。そのため上流の資格情報を平文で書かず、一時暗号文には code と `TOKEN_KEY` の両方を要求する。DO を過去の状態に戻した場合は、`TOKEN_KEY` を交換して全員に再認可させる。

## 10. SSRF / egress

- 上流 URL と CIMD URL は、`https`、ポート 443 のみ、userinfo・fragment・backslash・制御文字・空白を含まないこと。
- ホスト名の条件:
  - IP literal（WHATWG 正規化後の IPv4 と IPv6）は禁止。
  - ドットを含まない単一ラベルと、末尾ドットは禁止。
  - TLD が `localhost` `local` `internal` `lan` `home` `corp` `arpa` `test` `invalid` `onion` `alt` のものは禁止。
  - Gateway 自身のホスト名は禁止。
  - `UPSTREAM_HOST_ALLOWLIST`（任意）は完全一致、または `.example.com` 形式のラベル境界で一致させる。
- 上流の設定は、アクセストークンを使うたびに再検証する。
- `global_fetch_strictly_public` を有効にしている。これは同一 zone の origin への近道を防ぐ設定であり、private IP を遮断する保証ではない。
- **独自の DoH 事前検査は行わない**。実際の fetch との間の TOCTOU（検査時点と接続時点のずれ）を解消できず、DNS rebinding の対策にならないため。private network への到達不能は Cloudflare のネットワーク境界に依存しており、実機で確認する（§17）。
- redirect は `redirect: "manual"` とし、3xx をすべて拒否する（`fetch_redirect_error` フラグには依存しない）。そのため秘密を含むヘッダーが redirect 先に漏れることはない。VPC / service binding / TCP sockets は使わない。
- 未認証のリクエストからは、どの外部宛先にも通信しない（CIMD の取得は管理者認証の後、上流への通信は有効なトークンの確認後）。
- 上流のレスポンス本文がわざと資格情報を返すなど、上流の振る舞いは信頼境界の外にある。

## 11. MCP プロキシ

- メソッドは POST / GET / DELETE（2025 系の GET SSE と DELETE、2026 系の POST のみ、のいずれも同じ処理で扱う）。それ以外は 405 で、CORS には対応しない。
- `Origin` ヘッダーは、なければ許可し、あって自 origin と異なれば 403（MCP Streamable HTTP の MUST）。
- Bearer は一つだけ受け付ける（12 KiB まで）。
- **上流へ送るリクエストヘッダー**は新しく組み立てる。転送するのは `accept`、`content-type`、`last-event-id`、`mcp-*`（`MCP-Protocol-Version`、`Mcp-Method`、`Mcp-Name`、`Mcp-Param-*`、`Mcp-Session-Id`）と、token 内の上流ヘッダー、`user-agent`（上流ヘッダーで上書きされていなければ）だけ。Gateway の Authorization、Cookie、Host、Origin、Referer、Forwarded、X-Forwarded-*、CF-*、hop-by-hop ヘッダーは転送しない。
- 上流ヘッダーとして利用者が指定できない名前: Host、Content-*、Accept*、Origin、Referer、Connection 系、Forwarded、Via、Cookie、Set-Cookie、Last-Event-ID、X-Forwarded-*、Proxy-*、Sec-*、Mcp-*、CF-*（`cf-access-client-id` と `cf-access-client-secret` は例外）など。名前は RFC 9110 の token、値は可視 ASCII で 2048 文字まで、最大 8 件、合計 3 KiB まで。名前の重複（大文字・小文字を区別しない）は拒否する。
- リクエスト本文はストリームのまま転送し、16 MiB で打ち切る（Content-Length が超えていれば 413）。上流の URL は token に入っている文字列そのものを使い（固定のクエリは保持）、ラベルや受信したクエリを付け足さない。自動で再送はしない。
- **タイムアウトと期限**: レスポンスヘッダーが 30 秒以内に返らなければ 504。その後はアクセストークンの `exp` の時点で上流への接続を abort してストリームを終える。SSE はバッファせずに転送し、クライアントが切断すれば上流もキャンセルされる（runtime の挙動）。
- **レスポンスヘッダーの扱い**:
  - 転送する: `content-type`、`retry-after`、`mcp-*`。
  - 付加する: `Cache-Control: no-store`、`nosniff`、`CSP: default-src 'none'; frame-ancestors 'none'; sandbox`。
  - 転送しない: `Set-Cookie`、`Location`、`WWW-Authenticate`、CORS、`Content-Encoding` / `Content-Length`（runtime が解凍した後の値に合わせる）。
- **エラーの変換**（JSON-RPC の id は捏造しない。固定の `error` コードで返す）:
  - 上流 401 / 403 → `502 upstream_auth_error`
  - 3xx → `502 upstream_redirect`
  - JSON / SSE 以外の content type → `502 upstream_bad_response`（`upstream_status` 付き）
  - ネットワークエラー → `502 upstream_unreachable`
  - タイムアウト → `504`
  - 202 / 204 / 304 と、その他の正当な status（429 と Retry-After を含む）はそのまま返す。

## 12. DoS / レート制限

- **任意設定**: Workers Rate Limiting binding `RATE_LIMITER`（`period` は 10 秒か 60 秒）。キーは `HMAC(rate 鍵, 用途|CF-Connecting-IP)` で、IP をそのまま保存しない。`/authorize` の POST、`/token`、`/register`、`/revoke` に適用する。制限は Cloudflare のロケーションごとの近似値で、全体での厳密な上限ではない。Free プランでの可否が未確認なので、標準の `wrangler.jsonc` には含めていない（README の手順で追加する）。
- **常に有効**:
  - 本文サイズの上限: 制御系 16 KiB、同意フォーム 32 KiB、MCP 16 MiB。
  - 入力長の上限。
  - DCR の登録数上限と未使用登録の 7 日 TTL。
  - transaction の 10 分期限。
  - CIMD 取得の 5 秒 / 32 KiB 制限と、管理者認証後に限った取得。
- ストレージ側の上限では、Workers の Free 枠（1 日 10 万リクエスト）の枯渇は防げない。

## 13. 秘密情報・ログ

- アプリはログを出力しない。例外は内容を伏せて `500 server_error` にする。`observability` は無効。
- token、code、上流の値、URL を外部に送る telemetry はない。
- `.dev.vars` と `.env` は gitignore している。テストの資格情報はすべて架空の値。
- Cloudflare 側のプラットフォームログ（有効にした場合）の範囲はアプリから制御できない。

## 14. デプロイと設定

| 名前 | 種類 | 必須 | 意味 |
|---|---|---|---|
| `TOKEN_KEY` | Secret | 必須 | 32 バイトの乱数を base64url（43 文字、パディングなし）で表したもの。不正な値やプレースホルダーなら fail closed |
| `ADMIN_SECRET` | Secret | `AUTH_MODE=secret` のとき必須 | 32 文字以上の乱数で、`TOKEN_KEY` とは別の値 |
| `AUTH_MODE` | Var | 任意 | `secret`（既定）または `access` |
| `PUBLIC_ORIGIN` | Var | 任意 | 正規の公開 origin。これ以外の hostname は 421 |
| `UPSTREAM_HOST_ALLOWLIST` | Var | 任意 | カンマ区切り。`host` で完全一致、`.example.com` でサブドメイン |
| `RATE_LIMITER` | Binding | 任意 | §12 |

- 有効期限・サイズ・上限はコード内の定数（`src/config.ts`）。
- 設定が不正な間は、`/healthz` 以外は 503 を返す。
- 再デプロイで鍵が暗黙に再生成されることはない（Secrets は利用者が設定する）。

## 15. 実装していないもの

§1 の対象外に加えて: `private_key_jwt` / DPoP / mTLS、静的クライアント登録、旧鍵の並行受理（`TOKEN_PREVIOUS_KEY`）、CORS の設定機構、CIMD のキャッシュと許可リスト、redirect host の許可リスト、有効期限の環境変数、独自 DoH、アクセストークンの即時失効、refresh の猶予期間。

## 16. v0 からの変更と訂正

| 項目 | v0 | v1 | 根拠 |
|---|---|---|---|
| issuer | 単一の issuer。ラベルは `resource` を省略するクライアントでは使えない | resource ごとの issuer（1対1） | 設計レビューで合意。分岐をなくし、広い audience を出さない |
| endpoint の位置 | `/authorize` など | `/authorize<rp>` など | issuer ごとの endpoint を持たせ、Access のパスルールを一つにするため。RFC 8414 は配置を制約しない |
| 認可コード | 上流情報を含む JWE を callback URL に載せる | opaque な code と、DO の一時暗号文（120 秒） | callback URL の長さと履歴へのリスク |
| grant の絶対期限 | 180 日 | 90 日 | 設計レビューで合意 |
| CIMD | 未知のホストは二段階で、キャッシュあり、host の許可リスト | すべて管理者認証の後に取得、キャッシュなし、許可リストなし | 汎用性を保ち、未認証の fetch をゼロにする。MCP の CIMD キャッシュは SHOULD |
| CIMD の認証方式 | `private_key_jwt` が必須なら拒否 | `none` があれば `none` を選ぶ | ChatGPT の `client.json`（`token_endpoint_auth_methods_supported: ["none","private_key_jwt"]`） |
| DCR の未対応 grant | 厳格に検証 | 対応分だけで登録 | RFC 7591 §2 / §3.2.1 |
| DCR の期限 | 365 日 | 未使用は 7 日、使用済みは grant の期限まで延長 | 匿名登録による資源枯渇の抑止と、refresh を壊さないこと |
| refresh | rotation のみ | public client は厳格、confidential client は条件付きで rotation なしを選べる | RFC 9700 §4.14.2、MCP の "public clients MUST rotate" |
| redirect の拒否 | `redirect: error`（新しいフラグ）を想定 | `redirect: manual` で 3xx を拒否 | 安定した API で十分。`fetch_redirect_error` が既定で有効になるのは compatibility_date 2026-12-22 以降 |
| DoH | 任意の防御層 | 実装しない | fetch との TOCTOU を解消できないため |
| レート制限 | DO に保存 | 任意の Rate Limiting binding | DO への書き込みでは Free 枠を守れない。binding は DO への書き込み不要 |
| CORS | 許可リストの設定 | なし（Origin を検証するだけ） | 対象クライアントはサーバー間通信 |
| 削除した設定 | `TOKEN_PREVIOUS_KEY` `STATIC_CLIENTS` `CIMD_HOST_ALLOWLIST` `REDIRECT_HOST_ALLOWLIST` `CORS_ALLOWED_ORIGINS` TTL の環境変数 | — | 設計レビューで合意 |
| DO の構成 | grant ごとのオブジェクト | `global` インスタンス一つ | 個人・小規模の負荷で十分。原子性が単純になる |
| revoke された grant | 墓標として保持 | GC で削除 | token から grant を再作成しないため、削除しても無効のまま |
| loopback / Inspector | 対象 | 対象外 | 対象を Web クライアントに限定。自動テストは HTTPS callback の模擬クライアントで行う |
| UI | プリセットの切り替えと表示切り替え（JS） | 固定の入力欄で併用可、JS なし | CSP を `script-src` なしにできる |
| 実装中に見つけた不具合 | — | `.dev.vars.example` のプレースホルダーが 43 文字の base64url として有効だった。ポート付き origin（`wrangler dev`）で resource が一致しなかった | `TOKEN_KEY` にもプレースホルダー検査を追加。resource の照合で origin の port を扱う。どちらもテストで固定 |

## 17. 検証状況

- **自動（`npm test`、workerd 上の 91 件、加えて `wrangler dev`（実 workerd）で登録→認可→交換→refresh→リプレイ検出を手動確認）**:
  - canonical パス、resource の一致判定、SSRF 用ホスト判定、ヘッダー判定、JWE の改ざん・目的違い・鍵違い・余分な header、RFC 7636 のテストベクター、設定の fail closed
  - DCR・CIMD（ChatGPT 形式を含む）の正常系と拒否系、CSRF、Origin、管理者認証、transaction の再利用と期限、cancel
  - code の検証順序・リプレイ時の revoke・同時交換・期限、issuer 間での流用、refresh の rotation・リプレイ・同時実行・idle 期限、confidential client の認証方式と downgrade、revocation
  - DO 内に秘密が残らないこと、登録の延長と GC、データプレーンが DO にアクセスしないこと
  - 上流ヘッダーの漏洩防止、レスポンスヘッダーの除去、上流 401/403/3xx/HTML/ネットワークエラー、202/204/429、SSE の逐次転送、期限によるストリーム終了、二つの上流を混線させないこと、最大サイズの要求
- **未検証（実機が必要）**: [docs/verification.md](docs/verification.md) のチェックリストを参照。ChatGPT / Gemini App / Claude Web での接続・refresh・再認可、Free プランでの Deploy ボタン、Rate Limiting binding の Free での可否、workers.dev でのパス単位の Access 保護、Workers の private network への到達性、実際の gzip / br 応答と切断時のキャンセル、callback URL の長さ。

## 18. 参照

- MCP 2026-07-28: Authorization、Client Registration、Authorization Server Discovery、Security Considerations、Streamable HTTP（modelcontextprotocol.io/specification/2026-07-28/…）
- RFC 6749、6750、7009、7516、7591、7636、8414、8707、9207、9700、9728、9110、5869。OAuth 2.1 draft。CIMD draft（draft-ietf-oauth-client-id-metadata-document）
- Cloudflare: Workers limits、Durable Objects SQLite storage / pricing、compatibility flags（`global_fetch_strictly_public`）、changelog 2026-11-28（`redirect: "error"`）、Deploy buttons、Cloudflare Access for Workers（`ctx.access`）、Rate Limiting binding
- ChatGPT: developers.openai.com/plugins/build/auth、chatgpt.com/oauth/client.json。Gemini: support.google.com/gemini/answer/17209137、developers.google.com/connected-apps/mcp/oauth。Claude: support.claude.com（custom connectors）
- cloudflare/workers-oauth-provider（MIT、参考のみ）
