# MCP Auth Proxy — 仕様 (v1.3.0)

- 状態: 実装済み・自動テスト済み。**実機（ChatGPT / Gemini App / Claude Web、Cloudflare 本番環境）は未検証**（§17）。
- 位置付け: 本書が正。初期の実装指示書（v0、非公開）からの変更点と根拠は §16.1、公開後のレビュー（GitHub Issue #1〜#14）による v1.1 の変更は §16.2、`TOKEN_KEY` の自動生成と任意の `ADMIN_SECRET`（Issue #16）による v1.2 の変更は §16.3、実ブラウザでの不具合と全体レビュー（Issue #18〜#24）による v1.2.1 の変更は §16.4、Gemini の `state` 拒否と一次資料による再レビュー（Issue #26）による v1.3.0 の変更は §16.5。
- 基準: MCP 2026-07-28（Authorization / Client Registration / Streamable HTTP）と、2025 系の Streamable HTTP クライアント。OAuth 2.1 draft、RFC 6749 / 6750 / 7009 / 7591 / 7636 / 8414 / 8707 / 9207 / 9700 / 9728。

## 1. 製品定義

一つの Cloudflare Worker をデプロイするだけで、静的な HTTP ヘッダー（Bearer、Basic、API キー、Cloudflare Access Service Token など）で保護されたリモート MCP サーバーに OAuth を後付けする。利用者は OAuth の認可画面で上流 URL と認証ヘッダーを入力する。プロキシはそれらを暗号化して自分のトークンに入れ、MCP リクエストごとに復号して上流へ転送する。

- **対象**: ChatGPT、Gemini App、Claude Web など、コンシューマ向けの Web MCP クライアント（HTTPS の callback を使うもの）。
- **対象外**: CLI・ネイティブアプリ・loopback callback（RFC 8252）、MCP Inspector の loopback フロー、旧 HTTP+SSE transport（2024-11-05）、stdio / WebSocket、MCP のバージョン変換・集約・ツールフィルタリング、管理画面、ユーザー登録、RBAC、上流 OAuth の取得、private network への接続。
- **前提**: 信頼できる運用者が自分で運用する（self-host）。信頼できない管理者に公開するマルチテナントサービスではない。

## 2. 構成

- 単一 Worker（TypeScript、Workers 標準 API、Web Crypto、`jose`）と、同じデプロイ内の SQLite-backed Durable Object（`OAuthState`、インスタンスは `global` の一つ）。Secrets は `TOKEN_KEY`（初回デプロイ時に自動生成、§14.1）、目印の `TOKEN_KEY_PROVISIONED`、任意の `ADMIN_SECRET`。
- KV / D1 / R2 / Queues / Cron / 外部 IdP / 独自ドメインは不要。
- **データプレーン（`/mcp*`）はストレージを一切読み書きしない**。上流 URL と上流ヘッダーはアクセストークン（JWE）にだけ入っている。
- DO が持つのは制御プレーンの最小限の状態だけ: DCR 登録、使用済み transaction ID、認可コードの索引と一時データ、grant（refresh family）の状態。
- OAuth サーバーは独自実装。`cloudflare/workers-oauth-provider`（MIT）は参考にしたのみで、コードは流用していない。不採用の理由: MCP リクエストのたびに KV を読む、resource が構築時に固定される、旧世代の refresh token を再受理する、KV 上の rotation に競合がある（issue #214）。

## 3. リソースと issuer（1対1）

| MCP URL（resource） | issuer | AS metadata | エンドポイント |
|---|---|---|---|
| `<origin>/mcp` | `<origin>` | `/.well-known/oauth-authorization-server` | `/authorize/mcp` `/token/mcp` `/register/mcp` `/revoke/mcp` |
| `<origin>/mcp/<label>` | `<origin>/oauth/mcp/<label>` | `/.well-known/oauth-authorization-server/oauth/mcp/<label>`（RFC 8414）。同じ文書・同じ issuer を `/oauth/mcp/<label>/.well-known/oauth-authorization-server` でも返す（issuer の末尾に付ける方式。Google の資料はこの形だけを挙げ、404 なら他を試さない）。OpenID Connect の discovery は返さない | `/authorize/mcp/<label>` など |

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
- `client_id` の URL（CIMD draft-03 §3）: `https`、`/` 以外のパスが必須、userinfo・fragment・dot segment（`%2e` を含む）は禁止、ポートとクエリは許す。文字列そのものが識別子で、正規化しない（`https://host:443/c` と `https://host/c` は別）。取得時の宛先検査（§10）は別に適用する（443 以外のポートは取得しない）。
- 検証: `client_id` が URL と完全一致すること、`redirect_uris` に要求中の redirect URI が含まれること、`response_types` に `code` が含まれること、`grant_types` に `authorization_code` が含まれること（未対応の grant は無視して対応分だけ採用）。認証方式は `none` に限る（CIMD draft-03 §5）。`token_endpoint_auth_method` と `token_endpoint_auth_methods_supported` がどちらもなければ `none`。複数形があればそれが正で、単数形は複数形に含まれていなければならない。形式の誤り（配列でない、空、文字列以外）、共有 secret の方式（`client_secret_basic` / `_post` / `_jwt`）の宣言、`client_secret` の記載は拒否。宣言に `none` がなければ（例: `private_key_jwt` のみ）拒否し、public client に格下げしない。ChatGPT の文書（単数 `private_key_jwt`、複数 `["none","private_key_jwt"]`）は `none` で受け付ける。
- **キャッシュしない**。MCP の "SHOULD cache metadata respecting HTTP cache headers" からの意図的な逸脱で、理由は文書を取得するのが認可時の一度だけだから。
- 検証済みの登録内容（client_id、redirect URI、認証方式、refresh の可否）は grant に固定する。refresh では再取得しない。文書の変更や撤回（410 など）が既存の grant を自動的に失効させることはない（revoke するか鍵を交換する）。
- 許可する CIMD URL を制限する設定は設けていない（v1 の範囲外）。

### 5.3 DCR（RFC 7591）

- `POST /register<rp>`、JSON、16 KiB まで。`redirect_uris` は 1〜8 件。`token_endpoint_auth_method` は `none` / `client_secret_basic` / `client_secret_post` で、省略時は RFC どおり `client_secret_basic`。
- 未対応の grant は RFC 7591 §2（サーバーは要求値を「拒否または置換してよい」）に従い対応分だけで登録し、実際に登録した値を応答で返す。`authorization_code` を含まない場合や、`response_types` に `code` がない場合はエラー。
- `client_id` は 128 ビットの乱数。confidential client には 256 ビットの乱数 secret を一度だけ返し、DO には SHA-256 の digest だけを保存する。比較は定数時間で行う。
- 認証方式は登録時に固定し、downgrade（`none` での提示など）を拒否する。Basic と body の secret の併用は `invalid_request`。public client が secret を送った場合は `invalid_client`。空の `client_secret` は省略として扱う（RFC 6749 §3.2）。
- **登録の状態**: 新規登録は `pending`（匿名）。管理者が認可画面で承認して code を発行した時点で `approved` になり、匿名の枠から外れる。期限は、未承認（未使用）なら **7 日**。承認時に code の期限以上へ、code 交換時に grant の絶対期限以上へ延長する（期限切れが交換や refresh と競合しないように）。`client_secret_expires_at` は常に `0`（secret 自体に期限はない。RFC 7591 §3.2.1）。登録が削除された後は、クライアントが再登録する（README「Troubleshooting」）。
- **匿名登録の受け入れ（公平性）**: `pending` の登録は全体で 200 件、送信元バケットごとに 5 件まで。送信元バケットは `HMAC(source 鍵, IPv4 アドレス または IPv6 の /64)` の先頭 128 ビットで、生の IP は保存しない。バケットが上限を超えたらそのバケットの最も古い `pending` を、全体が上限に達したら `pending` の最も多いバケットの最も古いものを削除する。登録自体は常に成功し、`approved` の登録は削除も上限計算の対象にもならない。期限切れの `client_id` での認可要求はローカルエラーになる（redirect しない）。

## 6. 認可画面とトランザクション

1. **GET `/authorize<rp>`**（クエリのみ。パラメーターの重複は拒否）
   - `client_id` と `redirect_uri` を検証する。DCR のクライアントは登録内容（issuer 一致）と redirect URI を照合する。CIMD のクライアントは構文だけを見る。
   - クライアントと redirect URI が確定する前のエラーはローカルに表示し、確定した後のエラーは `error`・`state`・`iss` を付けて callback に返す。
   - 検証項目: `response_type=code`、`response_mode` は query のみ、PKCE `S256`（43 文字の base64url）、resource、scope。値が空のパラメーターは送られなかったものとして扱う（RFC 6749 §3.1）。未知のパラメーターは繰り返されても無視する（OAuth 2.1 draft-17 §3.1）。`client_id` / `redirect_uri` の繰り返しはローカルのエラー、それ以外の読むパラメーターの繰り返しは `invalid_request`、`resource` の繰り返しは `invalid_target`（RFC 8707 は繰り返しを許すが、issuer ごとに resource は一つ）。
   - `state`: 不透明な値（RFC 6749 §4.1.1）として、form デコードした値をそのまま返す（§4.1.2、§4.1.2.1）。長さ・文字種の独自上限は設けない（RFC 6749 の文法は `1*VSCHAR` だが、範囲外の値でも URLSearchParams で再エンコードすれば安全に返せるため、互換性を優先する実装上の選択）。空の `state` も値として扱いそのまま返す（RFC 6749 §3.1 は空の値を省略扱いとするが、返しても害はなく、文字列で比べるクライアントと整合する）。`+`・`%2B`・`%25`・空白・`&`・`=` は WHATWG の form デコードの意味のまま往復し、trim・二重デコード・正規化・切り詰めはしない。そのまま返せない値（2 回送られた、UTF-8 として不正）はローカルのエラーとし、`state` を欠いた callback は送らない。表示するのは送信時の長さと理由だけ。
   - サイズ: 値はすべて認可 URL から来る。Cloudflare Workers の URL 上限 16 KB（`LIMITS.url`）に収まる要求は、最悪の JSON エスケープ（URL の 1 バイトが最大 2 バイト）と検証済みクライアント情報の複製、JWE の 4/3 を見込んだ `LIMITS.tx`（80 KiB）に収まる。さらに発行前に封をした transaction の長さを実測し、超えればローカルのエラー（`state` の長さを表示）にする。
   - 短命（10 分）の transaction を JWE（目的 `tx`）で作る。中身は issuer、開始時の認証設定（`access`、`none`、または `secret:` と `HMAC(HKDF(TOKEN_KEY,"auth-config"), ADMIN_SECRET)`）、client_id、redirect URI、code_challenge、state、transaction ID、CSRF 値、発行時刻と期限、検証済みのクライアント情報（DCR の場合）、管理者の subject（Access モードでは GET の時点の identity）。transaction ごとの Cookie `mcpap_tx_<id>`（`HttpOnly; Secure; SameSite=Lax; Path=/authorize<rp>; Max-Age=600`）に CSRF 値を入れる。
2. **POST 1（action=verify、CIMD のみ）**
   - 同一 origin の検証（`Origin` ヘッダーがあれば自 origin と一致必須で `null` も拒否。`Sec-Fetch-Site` があれば `same-origin` 必須。どちらもない要求はブラウザ以外からで、被害者の Cookie を伴わない）、form 形式のみ、本文 128 KiB まで、transaction の復号と期限・issuer、Cookie の定数時間照合、管理者認証。ここまで通ってから CIMD を取得・検証する。
   - 検証済みのクライアントと実際の redirect host を表示する画面を、更新した transaction とともに返す。
3. **POST 2（action=authorize）**
   - 同じ検査に加え、上流 URL と上流ヘッダーを受け取る。DCR の場合は管理者認証も同じ POST で行う。
   - 成功したら code を発行し、`303` で callback に `code`・`state`・`iss` を返す。
4. **action=cancel**: 検証済みの callback にだけ `access_denied` を返す。未検証の CIMD の場合はローカルに表示する。
5. 同じ transaction の二重送信は DO の transaction 予約で `409` にする。

- **管理者認証**: 実効モードは 3 つ。
  - `secret`: `AUTH_MODE=secret`（既定）で `ADMIN_SECRET` が空でないとき。`ADMIN_SECRET` を毎回入力する。値は任意の文字列で、両側とも UTF-8 のバイト列として SHA-256 を取り、定数時間で比較する。trim や Unicode 正規化はしない。空白だけの値も「空」ではなくパスワードとして扱う。
  - `none`: `AUTH_MODE=secret` で `ADMIN_SECRET` が空文字または未設定のとき。管理者の確認を省き、subject は `anonymous` になる。
    - ブラウザでの明示的な承認（ボタン操作）、CSRF Cookie、Origin、PKCE、issuer、redirect URI、DCR 登録の照合、CIMD の検証（明示的な「確認」操作の後に限る）、上流の検査はすべて `secret` と同じ。勝手に認可することはない。
    - ホームと認可画面に、公開プロキシになることの警告を出す。
  - `access`: 下記。`ADMIN_SECRET` は使わず、空であっても `none` には切り替わらない。
  - 未知の `AUTH_MODE` は設定エラーで、Worker 全体を停止する（fail closed）。
  - transaction は開始時の認証設定に束縛する。開始後に `none` から `secret`／`access` への変更、その逆、`ADMIN_SECRET` の変更があれば 409 にする。管理者の確認を通過済みの transaction（CIMD の verify 後）も同様。
- `AUTH_MODE=access` では `ctx.access.getIdentity()` から得た identity を GET の時点で transaction に固定し、各 POST（cancel を含む）の最初に同じ identity であることを確認する（無ければ 403、異なれば 403）。`ctx.access` は Access がそのリクエストを認証したときだけ存在し、`Cf-Access-*` ヘッダーは信用しない。transaction 開始後に `AUTH_MODE` が変わった場合は 409。ログインセッションは作らない。
- **秘密を置かない場所**: hidden フィールドに入るのは暗号化された transaction だけで、上流の秘密と管理用 secret は URL にも hidden フィールドにも入れない。入力エラーで画面を再表示するときに戻すのは認証方式の選択と Access Service Token の有無だけで、上流 URL・ヘッダー名・秘密の値はどれも秘密を含み得るので戻さず、再入力が必要なことを表示する。エラーの文言にも入力値（ヘッダー名を含む）を含めない。どの値もサーバー側に保存しない。
- **画面のヘッダー**: `Cache-Control: no-store`、`Referrer-Policy: same-origin`（`<meta name="referrer">` も同じ。`no-referrer` だとブラウザが自分のフォーム送信に `Origin: null` を付け、同一 origin の検証と両立しない（Issue #18）。`same-origin` なら他の origin には Referer を送らない。callback への `303` は `Referrer-Policy: no-referrer`）、`X-Frame-Options: DENY`、`X-Robots-Tag: noindex, nofollow`、`nosniff`、`Content-Language`、CSP（`default-src 'none'`、nonce 付き style と script、`frame-ancestors 'none'`、`base-uri 'none'`、`form-action 'self' <検証済み callback の origin>`）。最後の項目は、Chrome が POST 後の redirect にも form-action を適用するため。インラインのスクリプトは段階的な機能追加だけ（秘密の表示切り替え、コピー、乱数生成、二重送信の防止）で、無効でも全機能が使える。外部の script・style・font・telemetry はない。
- **上流認証の入力欄**: URL、認証方式（なし / Bearer / Basic のいずれか一つで必須。未知の値はエラーで、`none` として扱わない。選んだ方式の欄だけを表示し、選ばなかった欄の値は使わない。Basic は UTF-8 で base64 化し、ユーザー名に `:` は使えず、合計 1500 バイトまで）、資格情報は入力どおりに使い trim しない（Bearer・ヘッダーの値・Service Token の先頭や末尾の空白・改行はエラー。Basic は空白も含めてそのまま）、追加ヘッダー（Access Service Token の ID / Secret は両方必須、カスタムヘッダー 5 行。いずれも認証方式と併用可）。ヘッダーの上限は §11 と同じ。秘密の欄は `type=password` で、表示切り替えボタンはスクリプトがあるときだけ表示する。欄ごとのエラーは `aria-invalid` と `aria-describedby` で結び付け、冒頭に要約（`role=alert`）を出す。フォーカス表示、44px 以上の操作領域、狭い画面での 1 列表示、`forced-colors` に対応する。
- **手順の表示**: CIMD では「手順 1/2: クライアントの確認。次の画面で上流 URL と認証（なし・Bearer・Basic・Service Token・カスタムヘッダー）」「手順 2/2」を表示する。確認ボタンの文言はモードに合わせる（パスワードありは「サインインしてクライアントを確認」、なし・Access は「クライアントを確認して次へ」）。ホームには、入力は認可画面で行うことを書く。
- **言語**: 画面の文言は英語だけ。`Accept-Language` と `?lang=` では切り替えない。HTML は `lang="en"`。OAuth / JSON のエラー識別子は英語のまま。文言は `src/i18n.ts` に集約する。
- **クライアントの表示**: 戻り先のホスト、redirect URI、client_id、自己申告の名前、resource を表示する。DCR は「誰でも登録できる」、CIMD は「文書にこの redirect URI が載っていることの確認で、運営者の本人性は保証しない」と明記する。

## 7. 認可コード

- code は 256 ビットの CSPRNG による opaque な値（43 文字）で、有効期間は 120 秒。callback URL には上流情報の暗号文を一切載せない。
- DO の索引には `HMAC-SHA256(HKDF(TOKEN_KEY,"code-index"), code)` を使う。
- 一時データ（issuer、audience、client、認証方式、refresh の可否、redirect URI、code_challenge、subject、grant ID、upstream）は `HKDF(IKM=TOKEN_KEY, salt=code, "code-payload")` で導出した鍵による JWE で暗号化して DO に置く。DO のスナップショットと code の両方が揃っても、`TOKEN_KEY` がなければ復号できない。code そのもの、平文、復号鍵は保存しない。
- **文脈の束縛**: code の発行時に `HMAC(code-bind 鍵, [issuer, client_id, redirect URI, code_challenge])` を DO に保存する。
- **交換の手順**: クライアント認証 → 要求側の issuer・client_id・redirect_uri・`S256(code_verifier)` から同じ digest を計算し、保存値と定数時間で照合（一致しなければ何もせず `invalid_grant`。これが PKCE の検証を兼ねる）→ 索引で一時データを取得 → 復号 → claims の検証（§8）→ DO で原子的に消費する（一時データを削除して墓標にし、grant を作成し、DCR 登録を延長する。登録が既に無ければ失敗）。
- 検証に失敗しても code は消費しない。消費済みの code が**元の文脈と一致する形で**再提示された場合（同じ issuer・クライアント・redirect URI・正しい PKCE verifier）だけ、その grant を revoke する（RFC 6749 §4.1.2）。一致しない提示は拒否するだけで、何も変更しない。同時に交換されても成功は一つだけ。
- 墓標（digest、grant ID、client ID だけ）は code の本来の期限（発行から 120 秒）まで保持する。期限後の再提示は revoke を伴わない `invalid_grant`。revoke で止まるのは refresh だけで、発行済みのアクセストークンは期限まで有効（§8）。

## 8. トークン

- JWE compact、`alg=dir`、`enc=A256GCM`。鍵は `HKDF-SHA256(TOKEN_KEY, salt="mcp-auth-proxy", info="mcp-auth-proxy/v1/<purpose>")` で、目的（`tx` `access` `refresh` `code-index` `code-bind` `rate` `source` `auth-config`）ごとに分ける。`typ=mcpap-<purpose>+jwe` とし、header は `alg` `enc` `typ` の三つ以外を拒否する（`zip`・`kid`・`jku` などは入り得ない）。claims の `v=1` と `p=<purpose>` も照合する。IV は jose が毎回乱数で生成する。上限は token 16 KiB、transaction 32 KiB、code の payload 24 KiB。各上限は、前の段階で受け付ける最大の値（CIMD の client_id 2048 文字、JSON で 2 倍になる `"` を含む redirect URI、制御文字で 6 倍になる Access の subject、上流 4096 文字、最長の issuer）から作った token が収まる大きさにし、テスト（`test/review.test.ts`）で固定する。発行した token を自分で拒否しないため。
- **claims の検証は一か所（`src/claims.ts`）**: すべての種類で issuer・audience（tx を除く）・ID の形式（grant ID と jti は 128 ビット、CSRF は 256 ビット）・subject と client_id の長さ・上流の形・`iat` と `exp` が安全な整数であること・`iat` が 30 秒を超えて未来でないこと・`exp - iat` が種類ごとの最大寿命（access 15 分、refresh 90 日、code 120 秒、tx 10 分）以下であることを確認する。
- **アクセストークン**: `iss aud sub cid gid jti scp iat exp up`。15 分で、grant の絶対期限を超えない。`scp` に `mcp:access` が無ければ `403 insufficient_scope`。
- **refresh token**: `iss aud sub cid am gid jti gen iat exp(=grant の絶対期限) up`。idle は 30 日、絶対期限は 90 日。DO 側で現在の世代番号と SHA-256 digest を compare-and-swap する。
  - **public client（`none`）**: 毎回 rotation し、猶予は設けない。世代の古い本物の token が提示されたら family 全体を revoke する（RFC 9700 §4.14.2、MCP の "MUST rotate"）。同時に refresh されても成功は一つだけ。
  - **confidential client**: rotation しない（`ROTATE_CONFIDENTIAL_REFRESH = false`、v1.3.0 から）。同じ refresh token を返し、idle 期限（30 日）を延長する。根拠: Google の MCP OAuth 資料が「refresh token を rotation せず、同じ token を返して期限を延ばす」ことを求めており、rotation すると応答の喪失や並行 refresh でリプレイ検出が働き接続が切れる。RFC 9700 §4.14.2 と OAuth 2.1 draft-17 §4.3.1 が rotation（または sender-constraining）を求めるのは public client だけ。token はクライアント認証と grant に束縛され、client secret なしでは使えず、grant の 90 日の上限も変わらない。public client を例外扱いにすることはない。
  - 偽造された token、別のクライアント、別の issuer / audience、未来の世代番号による要求は拒否するだけで、正当な grant を壊さない。
- **revocation（RFC 7009）**: クライアント認証が必須。そのクライアントの refresh token なら grant を revoke する。そのクライアントのアクセストークンなら `unsupported_token_type`（ステートレスなので個別には失効できない）。不明・期限切れ・他者の token には同じ `200` を返す。
- **即時失効はできない**: 発行済みのアクセストークンは最大 15 分有効なままで、進行中のストリームもその期限で打ち切られる。緊急時は上流側で資格情報を失効させるか、`TOKEN_KEY` を交換する（全接続の再認可が必要）。

## 9. Durable Object の状態と残留

| テーブル | 内容 | 寿命 |
|---|---|---|
| `clients` | DCR の ClientInfo（JSON）、secret の SHA-256、期限、状態（pending / approved）、送信元バケットの digest、登録時刻 | 未使用なら 7 日。承認・使用で延長（§5.3） |
| `txs` | 使用済みの transaction ID | 最大 10 分 |
| `codes` | HMAC 索引、文脈 digest、grant ID、client ID、暗号化された一時データ（消費時に削除） | 120 秒 |
| `grants` | grant ID、client ID、状態、世代番号、refresh の digest、idle 期限、絶対期限 | 期限切れまたは revoke されたら GC |

- どの値にも上流 URL、上流の資格情報、token、code は含まれない（テストで確認済み）。
- 操作はすべて `transactionSync` の中で行い、途中に await を挟まない。
- **削除の三段階**: (1) 論理的な失効: 期限を過ぎた行は直ちに無視される。(2) 行の削除: DO の alarm が、次の code / transaction の期限（+1 秒）か、長期の行だけなら 1 時間後に起動して削除する。正確な時刻での物理削除は保証しない（alarm には遅延があり得る）。(3) PITR: 削除済みの行も最大 30 日間は point-in-time recovery に残り得る。
- 既存の v1 の DO は起動時に列を追加して移行する（既存の登録は approved 扱い、文脈 digest の無い code は交換できない）。
- grant は token から再作成されることがないため、revoke・期限切れの行は削除してよい（無い grant は常に `invalid_grant`）。
- SQLite の PITR やバックアップには、削除済みの行（code の一時暗号文を含む）が一定期間残り得る。そのため上流の資格情報を平文で書かず、一時暗号文には code と `TOKEN_KEY` の両方を要求する。DO を過去の状態に戻した場合は、`TOKEN_KEY` を交換して全員に再認可させる。

## 10. SSRF / egress

- 上流 URL と CIMD URL は、`https`、ポート 443 のみ、userinfo・fragment・backslash・制御文字・空白を含まないこと。
- ホスト名の条件:
  - IP literal（WHATWG 正規化後の IPv4 と IPv6）は禁止。
  - ドットを含まない単一ラベルと、末尾ドットは禁止。
  - TLD が `localhost` `local` `localdomain` `internal` `intranet` `private` `lan` `home` `corp` `arpa` `test` `example` `invalid` `onion` `alt` のものは禁止。
  - Gateway 自身のホスト名は禁止。
  - `UPSTREAM_HOST_ALLOWLIST`（任意）は完全一致、または `.example.com` 形式のラベル境界で一致させる。ホスト名として不正な要素（スキーム付き、ワイルドカード、`.com` のような一階層だけのもの）が一つでもあれば設定エラーとして fail closed にする。許可リストは上流 URL だけに適用し、CIMD の取得には適用しない。
- 上流の設定は、アクセストークンを使うたびに再検証する。
- `global_fetch_strictly_public` を有効にしている。これは fetch を公開インターネットからの通信と同じ経路にする（同一 zone の origin への近道を防ぐ）設定であり、private IP を遮断する保証ではない。ローカルの workerd では効果がない。
- 上流と CIMD の fetch は `cache: "no-store"` で、Cloudflare 外の origin に対して Cloudflare のキャッシュを使わない。Cloudflare 上の zone の origin のキャッシュ設定や、上流自身が運用するキャッシュは上書きできない（信頼境界の外）。
- **自己参照**: Gateway 自身のホスト名は禁止。`PUBLIC_ORIGIN` を設定すると別名のホスト名は 421。別名経由で自分を呼んでも、token の issuer が一致しないため 401 で止まる。
- **確認済み（自動テスト）**: URL とヘッダーの検査、IP literal・特殊名・ポート・userinfo の拒否、3xx の拒否（上流・CIMD）、fetch オプション。**未確認（実機）**: private IP を指す公開名への fetch が Cloudflare で届かないこと。確認できるまで、運用では `UPSTREAM_HOST_ALLOWLIST` で上流を既知のホストに限定することを推奨する。
- **独自の DoH 事前検査は行わない**。実際の fetch との間の TOCTOU（検査時点と接続時点のずれ）を解消できず、DNS rebinding の対策にならないため。private network への到達不能は Cloudflare のネットワーク境界に依存しており、実機で確認する（§17）。
- redirect は `redirect: "manual"` とし、3xx をすべて拒否する（`fetch_redirect_error` フラグには依存しない）。そのため秘密を含むヘッダーが redirect 先に漏れることはない。VPC / service binding / TCP sockets は使わない。
- 未認証のリクエストからは、どの外部宛先にも通信しない（CIMD の取得は管理者認証の後、上流への通信は有効なトークンの確認後）。
- 上流のレスポンス本文がわざと資格情報を返すなど、上流の振る舞いは信頼境界の外にある。

## 11. MCP プロキシ

- メソッドは POST / GET / DELETE（2025 系の GET SSE と DELETE、2026 系の POST のみ、のいずれも同じ処理で扱う）。それ以外は 405 で、CORS には対応しない。
- `Origin` ヘッダーは、なければ許可し、あって自 origin と異なれば 403（MCP Streamable HTTP の MUST）。
- Bearer は一つだけ受け付ける（16 KiB まで）。
- **上流へ送るリクエストヘッダー**は新しく組み立てる。転送するのは `accept`、`content-type`、`last-event-id`、`mcp-*`（`MCP-Protocol-Version`、`Mcp-Method`、`Mcp-Name`、`Mcp-Param-*`、`Mcp-Session-Id`）と、token 内の上流ヘッダー、`user-agent`（上流ヘッダーで上書きされていなければ）だけ。Gateway の Authorization、Cookie、Host、Origin、Referer、Forwarded、X-Forwarded-*、CF-*、hop-by-hop ヘッダーは転送しない。
- 上流ヘッダーとして利用者が指定できない名前: Host、Content-*、Accept*、Origin、Referer、Connection 系、Forwarded、Via、Cookie、Set-Cookie、Last-Event-ID、X-Forwarded-*、Proxy-*、Sec-*、Mcp-*、CF-*（`cf-access-client-id` と `cf-access-client-secret` は例外）など。名前は RFC 9110 の token、値は可視 ASCII で 2048 文字まで、最大 8 件、合計 3 KiB まで。名前の重複（大文字・小文字を区別しない）は拒否する。
- リクエスト本文（JSON-RPC）は 16 MiB まで読み切ってから転送する。`Content-Length` がない・過少でも、超えた時点で読むのをやめて 413 を返し、上流には送らない。上流の URL は token に入っている文字列そのものを使い（固定のクエリは保持）、ラベルや受信したクエリを付け足さない。自動で再送はしない。
- **タイムアウトと期限**: レスポンスヘッダーは 30 秒とアクセストークンの `exp` の早い方まで待つ（30 秒で 504、`exp` なら 401 `invalid_token`）。その後は `exp` の時点で上流への接続を abort してストリームを終える。SSE と JSON は pull 型のストリーム（`highWaterMark: 0`）で、バッファせずに転送する。完了・上流エラー・クライアントの切断のどの経路でもタイマーを解除し、クライアントが切断したときは上流への要求も abort する。
- **圧縮**: 上流には `Accept-Encoding: identity` を送る。identity の本文（SSE を含む）は待たずにそのまま流す。それでも `Content-Encoding` 付きで返された場合: `gzip` `x-gzip` `deflate` `br` `zstd` 以外（複数の指定を含む）は拒否。先頭 2 バイト（chunk の区切りによらず集める）が gzip / zlib の magic bytes なら Worker 内で解凍する。そのうえで、解凍結果または runtime が解凍済みの本文は、最初から最後まで UTF-8 のテキスト（TAB・LF・CR 以外の制御文字なし）でなければならない。先頭 16 バイトまでで不正なら `502 upstream_bad_response`、それ以降ならストリームをエラーで終える。拒否したときは上流の本文を必ず cancel する。ローカル workerd では、実際の fetch で gzip の本文が解凍されないまま届くことを確認した（テストで固定）。本番 Cloudflare での挙動は実機で確認する。
- **runtime の制限**: Free プランの CPU 10 ms / リクエスト（待ち時間は含まない）、サブリクエスト 50 / リクエスト。長い SSE は時間の上限より先にアクセストークンの期限（最長 15 分）で終わる。
- **レスポンスヘッダーの扱い**:
  - 転送する: `content-type`、`retry-after`、`mcp-*`。
  - 付加する: `Cache-Control: no-store`、`nosniff`、`CSP: default-src 'none'; frame-ancestors 'none'; sandbox`。
  - 転送しない: `Set-Cookie`、`Location`、`WWW-Authenticate`、CORS、`Content-Encoding` / `Content-Length`（本文は常に identity で渡し、長さは runtime が決める）。
- **エラーの変換**（JSON-RPC の id は捏造しない。固定の `error` コードで返す）:
  - 上流 401 / 403 → `502 upstream_auth_error`
  - 3xx → `502 upstream_redirect`
  - 2xx で JSON / SSE 以外の content type → `502 upstream_bad_response`（`upstream_status` 付き）。4xx / 5xx で JSON / SSE 以外の本文なら、状態コードはそのまま返し本文と content type を落とす（v1.3.0。例: GET の stream を持たない上流の `405 text/plain`）
  - ネットワークエラー → `502 upstream_unreachable`
  - タイムアウト → `504`
  - 202 / 204 / 205 / 304 と、その他の正当な status（429 と Retry-After を含む）はそのまま返す。204 / 205 / 304 は本文を捨てる。

## 12. DoS / レート制限

- **任意設定**: Workers Rate Limiting binding `RATE_LIMITER`（`period` は 10 秒か 60 秒）。キーは `HMAC(rate 鍵, 用途|CF-Connecting-IP)` で、IP をそのまま保存しない。`/authorize` の POST、`/token`、`/register`、`/revoke` に適用する。制限は Cloudflare のロケーションごとの近似値で、全体での厳密な上限ではない。Free プランでの可否が未確認なので、標準の `wrangler.jsonc` には含めていない（README の手順で追加する）。
- **常に有効**:
  - 本文サイズの上限: 制御系 32 KiB（refresh token と percent-encoding した CIMD の client_id が収まる大きさ）、同意フォーム 128 KiB（transaction（80 KiB）と、Secret の上限 5 KiB の `ADMIN_SECRET` と上流の入力を percent-encoding しても収まる大きさ）、MCP 16 MiB。
  - 入力長の上限。
  - DCR の匿名登録の受け入れ制御（§5.3）と未使用登録の 7 日 TTL。1 件の登録は DO への 1 回の呼び出しで、処理量は入力サイズの上限で抑える。
  - transaction の 10 分期限。
  - CIMD 取得の 5 秒 / 32 KiB 制限と、管理者認証後に限った取得（`none` では明示的な「確認」操作 1 回につき 1 回）。
- **残るリスク**: 公開エンドポイントへの大量のリクエストで、Workers / DO の Free 枠（1 日 10 万リクエスト）を使い切られることは防げない。多数の送信元を使う攻撃者は、承認前の短い間だけ正当な `pending` 登録を押し出せる（承認済みには影響しない）。送信元バケットは Cloudflare のロケーションをまたいだ全体の上限ではない。self-host の個人利用を前提としたリスクとして受け入れ、必要なら Rate Limiting binding や WAF を足す。Rate Limiting binding の Free プランでの可否は公式資料に記載がなく、未確認。
- **管理用パスワードなし（`none`）**: 第三者が自分の接続を作り、Worker を任意の公開 HTTPS 上流への中継として使える。その影響は次のとおり。
  - Workers の枠を消費する。
  - 上流から見た送信元が運用者のアカウントの Cloudflare アドレスになる。
  - 規約上の問題が生じ得る。
  - 承認済みの登録と grant が DO に増える。増え方は Workers のリクエスト枠で頭打ちになり、期限で GC される。

  既存の接続の資格情報はクライアントのトークンの中にしかないので、直ちに漏れることはない。CIMD の取得は認証なしの訪問者も起こせるが、1 回の明示的な操作で 1 回、同じ URL 検査の下で行う。データプレーンで可能なこと以上の能力は与えないため、専用の制限は追加しない。運用者の判断に任せる方針で、パスワードや allowlist を強制する障壁は設けない。警告と、既存の対策（URL 検査、サイズ上限、DCR の受け入れ制御、任意の rate limiter、allowlist、Access）で対処する。
- **弱い `ADMIN_SECRET`**: 長さや種類を検査しないので、短い値は総当たりで当てられ得る。ロックはなく、rate limiter も任意で近似値。高エントロピーの値を推奨するが、強制しない。

## 13. 秘密情報・ログ

- アプリはログを出力しない。例外は内容を伏せて `500 server_error` にする。`observability` は無効。
- token、code、上流の値、URL を外部に送る telemetry はない。
- `.dev.vars` と `.env` は gitignore している。テストの資格情報はすべて架空の値。
- Cloudflare 側のプラットフォームログ（有効にした場合）の範囲はアプリから制御できない。

## 14. デプロイと設定

| 名前 | 種類 | 必須 | 意味 |
|---|---|---|---|
| `TOKEN_KEY` | Secret | 必須（`npm run deploy` が初回に生成、§14.1） | 32 バイトの乱数を base64url（43 文字、パディングなし）で表したもの。不正な値やプレースホルダーなら fail closed |
| `TOKEN_KEY_PROVISIONED` | Secret | `npm run deploy` が設定 | 鍵を一度生成・確認したことの目印（値は `1`）。Worker は読まない |
| `ADMIN_SECRET` | Secret | 任意 | 任意の文字列（長さ・文字種・ASCII・種類数・プレースホルダーの制約なし。trim・正規化なし）。上限はプラットフォームの Secret の上限（5 KiB）だけ。CR／LF を含む値は、ブラウザのパスワード欄が改行を送れず一致し得ないので設定エラーにする。空・未設定なら実効モード `none`（§6）。`TOKEN_KEY` と同じ値も拒否しないが、パスワードを見た人が全トークンを復号・偽造できるようになるため使わないことを強く推奨する |
| `AUTH_MODE` | Var | 任意 | `secret`（既定）または `access`。それ以外は fail closed |
| `PUBLIC_ORIGIN` | Var | 任意 | 正規の公開 origin。これ以外の hostname は 421。CIMD のホストには適用しない |
| `UPSTREAM_HOST_ALLOWLIST` | Var | 任意 | カンマ区切り。`host` で完全一致、`.example.com` でサブドメイン。上流だけに適用し、CIMD の取得（クライアント自身のホスト）には適用しない |
| `RATE_LIMITER` | Binding | 任意 | §12 |

- Var はダッシュボードで設定する。`wrangler.jsonc` は `keep_vars: true` で `vars` を持たない（config の vars はデプロイのたびにダッシュボードの値を上書きし、`keep_vars` がないとダッシュボードの変数が消える。v1.2.0 まではこれで `AUTH_MODE=access` が既定に戻り得た。Issue #19）。Access モードでも `ADMIN_SECRET` を設定しておくと、`AUTH_MODE` が消えた場合にパスワードなしにならない。テスト（`scripts/deploy.test.mjs`）で `wrangler.jsonc` を固定する。
- 有効期限・サイズ・上限はコード内の定数（`src/config.ts`）。
- 設定が不正な間は、`/healthz` が `503 misconfigured: <直すべき設定の名前>` を、`/` が初期設定の案内（ブラウザ内での乱数生成つき。値はどこにも送らず保存もしない）を返し、それ以外は 503。設定値そのものは表示しない。
- 互換性（v1.1 → v1.2）:
  - 既存の `TOKEN_KEY` と接続はそのまま使える。
  - `AUTH_MODE=secret` で `ADMIN_SECRET` が空・未設定の場合の意味を意図的に変えた。v1.1 では設定エラー（停止）だったが、v1.2 では「管理用パスワードなし」として動く。
  - 既存の値はそのまま有効。v1.1 で不正だった短い値なども有効になる。

### 14.1 TOKEN_KEY の自動生成（`scripts/deploy.mjs`）

- **方針**: 鍵は Workers Secrets に置く。次の方法は採らない。
  - isolate ごとに作る鍵、固定値、`ADMIN_SECRET` から導出した鍵、デプロイのたびの再生成。
  - DO に master key を置くこと。データプレーンはステートレスのままにし、鍵と DB を分離する。
- **判定**: `npm run deploy`（Deploy ボタンと Workers Builds が実行するデプロイコマンド）は、まず `wrangler secret list --format json` で Secret の名前だけを取得する。値は読まない。
  - 対象の Worker 名: `WRANGLER_CI_OVERRIDE_NAME` があれば `--name` で `secret list` と `deploy` の両方に渡す。`secret list` はこの環境変数を見ないが、`deploy` は見るためで、確認とデプロイの対象を一致させる。
  - 引数・`CLOUDFLARE_ENV` は受け付けない。対象が曖昧になるため。
  - 結果に応じた動作:
    - `TOKEN_KEY` あり: 通常の `wrangler deploy`。既存の Secret は保持され、鍵には触れない。目印がなければ `TOKEN_KEY_PROVISIONED=1` だけを `--secrets-file` で追加する（v1.1 からの移行）。
    - Worker なし: wrangler 自身の「Worker not found」（API の 10007 / 10090）だけを、構造化出力ファイル（`WRANGLER_OUTPUT_FILE_PATH`）から判定する。
    - `TOKEN_KEY` も目印もない: Deploy ボタンなどで事前に作られた Worker を想定。
    - 上の 2 つ（Worker なし、`TOKEN_KEY` も目印もない）では、`crypto.randomBytes(32)` の base64url と目印を、`wrangler deploy --secrets-file` で登録する。
    - 目印はあるが `TOKEN_KEY` がない: 鍵の消失とみなす。デプロイも生成もせず、復旧手順（元の値を戻すか、目印を消して意図的に作り直す）を表示する。
    - それ以外（未認証、権限不足、ネットワークエラー、想定外の出力、別の environment の not found）: デプロイも生成もしない。「未設定」とはみなさない。
- **秘密の扱い**:
  - secrets ファイルは `mkdtemp` で作る専用ディレクトリに、排他作成（`wx`）・`0600` で書き、`finally` とシグナル時に削除する。Windows では `0600` は効かず、ユーザーごとの `%TEMP%` の ACL に依存する。
  - 値はコマンドライン、ログ、build 出力、git に出ない。wrangler はバインディングの一覧で Secret の値を `(hidden)` と表示する。
  - Secrets は `--secrets-file` に含めないものもデプロイで保持される（wrangler の仕様と Cloudflare の資料）。
- **権限**: `secret list` に必要なのは Workers Scripts の読み取りで、デプロイに必要な Workers Scripts（edit）に含まれる。Workers Builds が作るトークンにも含まれる（Cloudflare の資料。実機は未確認）。追加の API トークンは求めない。
- **wrangler への依存**: `wrangler` はバージョンを固定している。前提とする挙動は `scripts/deploy.test.mjs` で、インストールされた wrangler のソースと照合する。
  - `secret list` のエラー文言。
  - not found を表す API コード。
  - `secret list` が CI の上書き名を見ないこと。
  - 構造化出力。
  - `--secrets-file` の扱い。
- **プレビュー**: プレビュー用のビルド（`wrangler versions upload` / `wrangler preview`）はこのスクリプトを通らず、鍵を生成しない。
- **残る制約**:
  - 同じ Worker の初回デプロイが同時に 2 つ走ると、それぞれが鍵を登録し得る。後勝ちになり、その間に発行されたトークンは無効になる。Cloudflare の API に条件付きの作成がないため、確認から登録までの間の競合は閉じられない。
  - wrangler を直接使う経路（`npx wrangler deploy`、独自のフラグや environment）では鍵を作らない。その場合は手動で設定する（README）。

## 15. 実装していないもの

§1 の対象外に加えて: `private_key_jwt` / DPoP / mTLS、静的クライアント登録、旧鍵の並行受理（`TOKEN_PREVIOUS_KEY`）、CORS の設定機構、CIMD のキャッシュと許可リスト、redirect host の許可リスト、有効期限の環境変数、独自 DoH、アクセストークンの即時失効、refresh の猶予期間。

## 16. 変更履歴

### 16.1 v0 から v1

| 項目 | v0 | v1 | 根拠 |
|---|---|---|---|
| issuer | 単一の issuer。ラベルは `resource` を省略するクライアントでは使えない | resource ごとの issuer（1対1） | 設計レビューで合意。分岐をなくし、広い audience を出さない |
| endpoint の位置 | `/authorize` など | `/authorize<rp>` など | issuer ごとの endpoint を持たせ、Access のパスルールを一つにするため。RFC 8414 は配置を制約しない |
| 認可コード | 上流情報を含む JWE を callback URL に載せる | opaque な code と、DO の一時暗号文（120 秒） | callback URL の長さと履歴へのリスク |
| grant の絶対期限 | 180 日 | 90 日 | 設計レビューで合意 |
| CIMD | 未知のホストは二段階で、キャッシュあり、host の許可リスト | すべて管理者認証の後に取得、キャッシュなし、許可リストなし | 汎用性を保ち、未認証の fetch をゼロにする。MCP の CIMD キャッシュは SHOULD |
| CIMD の認証方式 | `private_key_jwt` が必須なら拒否 | 宣言がなければ `none`、宣言に `none` があれば `none`、なければ拒否 | CIMD draft-03 §5。ChatGPT の `client.json`（`token_endpoint_auth_methods_supported: ["none","private_key_jwt"]`） |
| DCR の未対応 grant | 厳格に検証 | 対応分だけで登録 | RFC 7591 §2 / §3.2.1 |
| DCR の期限 | 365 日 | 未使用は 7 日、使用済みは grant の期限まで延長 | 匿名登録による資源枯渇の抑止と、refresh を壊さないこと |
| refresh | rotation のみ | public client は厳格に rotation、confidential client は rotation なし（v1.3.0） | RFC 9700 §4.14.2、MCP の "public clients MUST rotate"、Google の MCP OAuth 資料（rotation しないこと） |
| redirect の拒否 | `redirect: error`（新しいフラグ）を想定 | `redirect: manual` で 3xx を拒否 | 安定した API で十分。`fetch_redirect_error` が既定で有効になるのは compatibility_date 2026-12-22 以降 |
| DoH | 任意の防御層 | 実装しない | fetch との TOCTOU を解消できないため |
| レート制限 | DO に保存 | 任意の Rate Limiting binding | DO への書き込みでは Free 枠を守れない。binding は DO への書き込み不要 |
| CORS | 許可リストの設定 | なし（Origin を検証するだけ） | 対象クライアントはサーバー間通信 |
| 削除した設定 | `TOKEN_PREVIOUS_KEY` `STATIC_CLIENTS` `CIMD_HOST_ALLOWLIST` `REDIRECT_HOST_ALLOWLIST` `CORS_ALLOWED_ORIGINS` TTL の環境変数 | — | 設計レビューで合意 |
| DO の構成 | grant ごとのオブジェクト | `global` インスタンス一つ | 個人・小規模の負荷で十分。原子性が単純になる |
| revoke された grant | 墓標として保持 | GC で削除 | token から grant を再作成しないため、削除しても無効のまま |
| loopback / Inspector | 対象 | 対象外 | 対象を Web クライアントに限定。自動テストは HTTPS callback の模擬クライアントで行う |
| UI | プリセットの切り替えと表示切り替え（JS） | 固定の入力欄で併用可、JS なし（v1.1 で変更、§16.2） | CSP を `script-src` なしにできる |
| 実装中に見つけた不具合 | — | `.dev.vars.example` のプレースホルダーが 43 文字の base64url として有効だった。ポート付き origin（`wrangler dev`）で resource が一致しなかった | `TOKEN_KEY` にもプレースホルダー検査を追加。resource の照合で origin の port を扱う。どちらもテストで固定 |

### 16.2 v1 から v1.1（公開後のレビュー、GitHub Issue #1〜#14）

| Issue | 変更 | 根拠・残る制限 |
|---|---|---|
| #1 キャッシュ | 上流と CIMD の fetch に `cache: "no-store"` | Workers の Request `cache` オプション（compatibility_date 2024-11-11 以降で有効）。上流側のキャッシュは制御外 |
| #2 DCR の資源枯渇 | `pending` / `approved` を分離、全体 200・送信元ごと 5 の公平な受け入れ、承認済みは削除しない、生 IP を保存しない | 全体の上限ではなく、Free 枠の枯渇は防げない（§12） |
| #3 code のリプレイ | 文脈 digest（issuer・client・redirect URI・PKCE）が一致した再提示だけが grant を revoke | 一致しない提示は副作用なしで拒否 |
| #4 DCR の期限 | `client_secret_expires_at: 0`。承認時・交換時に登録を延長し、交換時に登録の存在を確認 | 登録の削除と secret の有効性を分離 |
| #5 削除の時期 | alarm を次の短期期限に合わせる。論理失効・行の削除・PITR（30 日）を区別して記述 | 正確な時刻での物理削除は保証しない |
| #6 ストリーム | ヘッダー待ちも `exp` で打ち切り、全経路でタイマー解除、切断時に上流を abort、205、`Accept-Encoding: identity` と gzip の解凍 | ローカル workerd で gzip が未解凍のまま届くことを発見し修正。本番の挙動は未確認 |
| #7 Access | GET で identity を固定し、POST ごとに照合。モード変更は 409 | 実際の Access 配備は未確認 |
| #8 設定と claims | `ADMIN_SECRET` を 43 文字以上・16 種類以上の文字に。`/healthz` が問題の設定名を返す。claims の検証を `src/claims.ts` に集約し寿命の上限を追加 | 32〜42 文字の `ADMIN_SECRET` は設定し直しが必要 |
| #9 egress | 特殊名の TLD を追加、許可リストの検証、確認済みと未確認を分離、許可リストの推奨 | private IP に届かないことは未確認 |
| #10 CI | actions を node24 のリリース commit に固定、`persist-credentials: false`、`npm audit`（本番依存は high で失敗） | — |
| #11 認可画面 | 手順の明示、認証方式の排他選択、追加ヘッダー、欄ごとのエラー、安全な値の保持、表示切り替え、二重送信防止、アクセシビリティ | 実際のブラウザ・支援技術での確認は未実施 |
| #12 導入 | ホームに MCP URL のコピー・ラベルの説明・接続と復旧の手順、未設定時の案内ページと乱数生成 | Deploy ボタンは未検証 |
| #13 多言語 | 英語既定、日本語、`Accept-Language` と切り替え、README の英語版と日本語版 | — |
| #14 実機検証 | チェックリストを記録形式に更新 | 実施は未了 |

### 16.3 v1.1 から v1.2（GitHub Issue #16）

| 項目 | 変更 | 根拠・残る制限 |
|---|---|---|
| `TOKEN_KEY` | Deploy ボタンの入力欄から外し、`npm run deploy` が初回だけ生成する（§14.1） | Deploy ボタンの実際の手順、ビルドのトークン権限、空欄の扱いは未確認 |
| `ADMIN_SECRET` | 長さ・文字種・ASCII・種類数・プレースホルダー・`TOKEN_KEY` との同値の制約を廃止。空・未設定なら管理者認証を省略（`none`） | 改行だけはブラウザから送れないので設定エラー。弱い値は保護にならない |
| transaction | 認証設定（モードと `ADMIN_SECRET` の digest）に束縛 | v1.1 の「モード変更で 409」に、`none` との切り替えとパスワード変更を追加 |
| 同意フォーム | 本文上限を 64 KiB に | 長い `ADMIN_SECRET` を受け付けるため |
| 警告 | ホーム、認可画面、README（英日）、Deploy の説明に公開プロキシのリスクを明記 | — |

### 16.4 v1.2 から v1.2.1（実ブラウザでの不具合と全体レビュー、GitHub Issue #18〜#24）

| Issue | 変更 | 根拠・残る制限 |
|---|---|---|
| #18 認可できない | `Referrer-Policy` を `same-origin` に。`Origin: null` と他の origin は引き続き拒否し、`Sec-Fetch-Site` の検査を追加。callback の 303 は `no-referrer` | Chromium・Firefox・WebKit の実ブラウザで修正前の `Origin: null` を再現し、修正後の成功と別サイト・sandbox からの拒否を確認（`e2e/`）。単体テストは Origin を自分で付けていたため見逃していた |
| #19 vars の上書き | `vars` を削除し `keep_vars: true` | 実アカウントでの再デプロイは未確認（Wrangler のソースで挙動を確認しテストで固定） |
| #20 画面の分かりにくさ | CIMD の手順 1/2・2/2、モードに合った文言、ホームの案内 | — |
| #21 入力の扱い | trim をやめて前後の空白はエラー、未知の `auth_type` はエラー、URL とヘッダー名も再表示しない、Basic の長さ上限、エラー文言に名前を含めない | — |
| #22 本文の扱い | chunk の区切りに依存しない gzip 判定、テキスト検査、拒否時の cancel、リクエスト本文の 413 | 本番の runtime が br を解凍するかは未確認（解凍済みならテキストとして通る） |
| #23 OAuth | 空の `state`、`state` を VSCHAR に、サイズ上限の整合（tx 32 KiB・token 16 KiB・code 24 KiB・制御系 32 KiB・同意フォーム 96 KiB）、Access の identity をすべての POST で最初に確認、CIMD 取得で identity を要求 | 既存の token はそのまま有効（上限を広げただけ） |
| #24 デプロイスクリプトとテスト | Windows では一時ファイルの `0600` が効かず、ユーザーごとの `%TEMP%` の ACL に依存することを明記。CI に実ブラウザのジョブを追加 | — |

### 16.5 v1.2.1 から v1.3.0（Gemini の `state` 拒否と一次資料による再レビュー、GitHub Issue #26）

| 項目 | 変更 | 規範・根拠 | 未確認 |
|---|---|---|---|
| `state` | 1024 文字の VSCHAR 上限を廃止。そのまま返せない値はローカルのエラー。エラーの callback でも元の `state` を返す | RFC 6749 §4.1.1・§4.1.2・§4.1.2.1（MUST: 受け取った値そのもの）、App. A.5（文法のみ、長さなし）。OAuth 2.1 draft-17 §1.7.1（受け取る値の長さを仮定しては MUST NOT、8000 octet の request-line に収まる値を SHOULD）。Cloudflare Workers の URL 上限 16 KB | 実際の Gemini の `state` の長さ・文字種 |
| サイズの予算 | `LIMITS.tx` 32→80 KiB、同意フォーム 96→128 KiB、発行前に transaction を実測 | 16 KB の URL からの最悪値をテストで固定（`test/review.test.ts`、`test/compat.test.ts`、実ブラウザで 16 KiB の URL） | 本番の 16 KB 境界 |
| discovery | issuer の末尾に付けた metadata のパスを追加（同じ issuer） | RFC 8414 §3.3（issuer の一致は MUST）。Google の資料（末尾に付ける形のみ、404 後は推測しない）。MCP 2026-07-28 の探索順（RFC 8414 の挿入が先頭） | 実際の Gemini の探索順 |
| パラメーター | 未知は無視、空は省略扱い、`resource` の繰り返しは `invalid_target` | OAuth 2.1 draft-17 §3.1・§3.2（MUST ignore unrecognized）、RFC 6749 §3.1、RFC 8707 | — |
| CIMD | 認証方式の既定と拒否、`client_id` を正規化しない | CIMD draft-03 §3・§5 | — |
| refresh | confidential client は rotation しない | Google の資料、RFC 9700 §4.14.2、OAuth 2.1 draft-17 §4.3.1 | 実際の Gemini の登録方式（DCR の既定は `client_secret_basic`） |
| MCP データプレーン | 上流の HTTP エラー（4xx/5xx）で MCP 以外の本文なら、状態コードだけを返し本文を落とす（以前は 502） | MCP 2026-07-28 Streamable HTTP（GET を提供しないサーバーは 405 を SHOULD） | — |
| 維持した選択 | `redirect_uri` は認可要求とトークン要求で必須（RFC 6749 §4.1.3。OAuth 2.1 draft-17 §10.2 は OAuth 2.0 互換として強制を許す）。resource の `:443` 付きや末尾 `/` は別物（MCP は末尾 `/` なしを推奨）。grant 90 日・idle 30 日・access 15 分は変更しない（Google は refresh の寿命を指定していない） | — | OAuth 2.1 のみのクライアント（token 要求で `redirect_uri` を省く）は未確認 |

既存の token・鍵・接続はそのまま有効（上限は広げただけ。confidential client の既存 refresh token は次回から同じ token が返る）。

### 16.6 画面は英語だけ

| 項目 | 変更 | 根拠・残る制限 |
|---|---|---|
| 表示言語 | 日本語の文言、`Accept-Language` による選択、画面上の切り替え、README の日本語版を廃止。HTML は `lang="en"` 固定 | 設計仕様（この文書）は日本語のまま |

## 17. 検証状況

- **実ブラウザ（`npm run test:e2e`、CI では Chromium・モバイル版 Chromium・Firefox・WebKit）**: ビルドした Worker を Miniflare でローカル workerd の HTTPS として動かし、プロキシへのブラウザの通信は一切差し替えない（Worker の外向き fetch だけを模擬の上流と CIMD 文書に向ける）。パスワードあり・なし・Access（Miniflare の Access 模擬）、DCR と CIMD、なし・Bearer・Basic（UTF-8）・Service Token・複数のカスタムヘッダー、入力エラーと再入力、cancel、JavaScript 無効、長い URL と state、Gemini と同じ形の流れ（`/mcp/devin` の DCR、Google 形の callback、`client_secret_basic`、1025〜8192 文字のランダムな `state`、16 KiB の URL いっぱいの `state`、cancel とエラーでの `state` の往復、UTF-8 として不正な `state` のローカル表示）、MCP 公式 TypeScript SDK（1.32.2、開発用依存のみ）のクライアントによる discovery・DCR・PKCE・トークン交換・initialize・tools/list・tools/call・refresh（`/mcp` は public、`/mcp/devin` は confidential）、別の origin・別サイト・sandbox からの送信の拒否、callback の code → PKCE 交換 → tools/list・tools/call → 上流が受け取ったヘッダー → refresh → revoke、gzip の上流。callback はブラウザが実際に遷移を始めたこと（CSP の form-action で止まらないこと）で確認する。
- **自動（`npm test`、workerd 上の 163 件と、模擬 wrangler に対する `scripts/deploy.mjs` と `wrangler.jsonc` の 14 件。デプロイスクリプトの分岐（新規・事前作成・既存・移行・消失・失敗・曖昧な出力・Worker 名の上書き・引数の拒否・一時ファイルの削除・鍵を出力しないこと）、任意の Unicode・短い・空白だけ・空の `ADMIN_SECRET`、`none` での CSRF / Origin / PKCE / redirect / CIMD の維持、認証設定の変更による transaction の無効化、Access の fail closed を含む。v1 の時点で `wrangler dev`（実 workerd）でも登録→認可→交換→refresh→リプレイ検出を手動確認）**:
  - canonical パス、resource の一致判定、SSRF 用ホスト判定、ヘッダー判定、JWE の改ざん・目的違い・鍵違い・余分な header、claims の形式・寿命・旧鍵、RFC 7636 のテストベクター、設定の fail closed と診断
  - DCR・CIMD（ChatGPT 形式を含む）の正常系と拒否系、匿名登録の受け入れ制御、CSRF、Origin、管理者認証、Access の identity 固定とモード変更、transaction の再利用と期限、cancel
  - 認可画面: 認証方式の組み合わせ、欄ごとのエラー、秘密を戻さないこと、クエリ付き URL を戻さないこと、エスケープ、ラベル、CSP、表示言語が英語に固定されていること
  - code の文脈束縛とリプレイ時の revoke（一致しない提示では revoke しない）・同時交換・期限、issuer 間での流用、refresh の rotation・リプレイ・同時実行・idle 期限、confidential client の rotation なし、`state` の往復（seed 固定の乱数で 1〜4096 文字、`+`・`%`・`&`・`=`・空白・非 ASCII・制御文字を含む）と 16 KB の URL での最悪サイズ、パラメーターの繰り返しと空の値、CIMD の認証方式の組み合わせと `client_id` の規則、confidential client の認証方式と downgrade、revocation
  - DO 内に秘密も生 IP も残らないこと、登録の延長と期限の競合、alarm の時期と GC、データプレーンが DO にアクセスしないこと
  - 上流ヘッダーの漏洩防止、`cache: no-store`、レスポンスヘッダーの除去、上流 401/403/3xx/HTML/ネットワークエラー、202/204/205/429、SSE の逐次転送、切断時の abort、完了後のタイマー解除、ヘッダー待ち中の期限、期限によるストリーム終了、実際の workerd fetch による gzip の解凍、解凍できない本文の拒否、二つの上流を混線させないこと、最大サイズの要求
- **未検証（実機が必要）**: [docs/verification.md](docs/verification.md) と GitHub Issue #9・#14 を参照。ChatGPT / Gemini App / Claude Web での接続・refresh・再認可、Free プランでの Deploy ボタン（空の `ADMIN_SECRET` 欄、初回ビルドでの `TOKEN_KEY` 生成、ビルドのトークン権限、Worker 名の上書き）と CPU 時間、実アカウントでの `npm run deploy`、Rate Limiting binding の Free での可否、workers.dev でのパス単位の Access 保護、Workers の private network への到達性、本番での gzip / br 応答と切断時のキャンセル、本物の Cloudflare Access、支援技術での認可画面、パスワードマネージャーの自動入力、実際のクライアントの callback URL の長さ、実際の Gemini の `state` と探索順と登録方式、本番の 16 KB の URL 境界。

## 18. 参照

- MCP 2026-07-28: Authorization、Client Registration、Authorization Server Discovery、Security Considerations、Streamable HTTP（modelcontextprotocol.io/specification/2026-07-28/…）
- RFC 6749、6750、7009、7516、7591、7636、8414、8707、9207、9700、9728、9110、5869。OAuth 2.1 draft。CIMD draft（draft-ietf-oauth-client-id-metadata-document）
- Cloudflare: Workers limits、Durable Objects SQLite storage / pricing、compatibility flags（`global_fetch_strictly_public`）、changelog 2026-11-28（`redirect: "error"`）、Deploy buttons、Cloudflare Access for Workers（`ctx.access`）、Rate Limiting binding
- ChatGPT: developers.openai.com/plugins/build/auth、chatgpt.com/oauth/client.json。Gemini: support.google.com/gemini/answer/17209137、developers.google.com/connected-apps/mcp/oauth。Claude: claude.com/docs/connectors/building/authentication。RFC 6749（§3.1・§4.1・§10.12・§10.14）、OAuth 2.1 draft-ietf-oauth-v2-1-17（2026-10-31）、CIMD draft-ietf-oauth-client-id-metadata-document-03（2026-11-02）、Cloudflare Workers limits（URL 16 KB）
- cloudflare/workers-oauth-provider（MIT、参考のみ）
