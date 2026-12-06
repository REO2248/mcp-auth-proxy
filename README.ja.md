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
> - ChatGPT / Gemini App / Claude Web からの接続・refresh・再認可。ChatGPT は 1.2.1 で接続できたと利用者から報告あり（こちらでは未確認）。Gemini App は 1.2.1 では `state` の 1024 文字上限のため開始できなかった（Issue #26。ローカルで再現し 1.3.0 で修正、実アプリでの再試験待ち）。Claude Web は未確認。
> - **デプロイ**:
>   - Deploy ボタン（`ADMIN_SECRET` 欄を空のまま進めるか、最初のビルドで `TOKEN_KEY` が設計どおり作られるか）
>   - 実アカウントでの `npm run deploy`
>   - Workers Builds の権限と Worker 名の上書き
> - **Free プラン**: 1 リクエストあたりの CPU 時間（上限 10 ms）、Rate Limiting binding が使えるか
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

デプロイ時に決めるのは、任意の管理用パスワード 1 つだけです。トークンの暗号鍵（`TOKEN_KEY`）は自動で作られます。

### 1. 管理用パスワードを決める（任意）

`ADMIN_SECRET` は、接続を承認するたびに認可画面で入力するパスワードです。長さや文字の種類に制限はなく、Unicode も含めて**どんな文字列でも**使えます。保存した値をそのまま比較し、前後の空白の除去や Unicode の正規化はしません。唯一の例外は改行（CR・LF）です。ブラウザのパスワード欄は改行を送れないため、改行を含む値は設定の誤りとして報告します。

- **パスワードあり**（推奨）: パスワードマネージャーで作った長いランダムな値が最も安全です。
  - 強度は検査せず、試行回数によるロックもありません。
  - そのため短い値や推測しやすい値は、とくに任意の[レート制限](#レート制限任意)がない環境では当てられてしまいます。
  - 弱い値も受け付けますが、それで安全が保証されるわけではありません。
- **パスワードなし**（空または未設定）: 認可画面で管理者の確認を省きます。ただし接続ごとに、ブラウザで明示的に承認する操作は必要です。
  - **Worker の URL を知った人なら誰でも、それを使って接続を作れます。**
  - 既存の接続やその資格情報が見られるわけではありません。
  - ただし URL の検査を通る任意の HTTPS MCP サーバーへの公開プロキシとして使われるおそれがあります。その場合、あなたの Workers の利用枠を消費し、あなたのアカウントの Cloudflare アドレスから上流に届き、Cloudflare や上流サービスの規約に反する可能性もあります。
  - 短時間の試用にとどめるか、`UPSTREAM_HOST_ALLOWLIST`、レート制限、[Cloudflare Access](#cloudflare-access任意) と組み合わせてください。
- **`TOKEN_KEY` をパスワードに使わないでください。** 拒否はしませんが、パスワードを見られた人（のぞき見、同期されたパスワードマネージャー、フィッシングページなど）が、すべてのトークンを復号・偽造できるようになります。
- **後から変更・削除する**:
  - 設定・変更は `npx wrangler secret put ADMIN_SECRET` か、ダッシュボード（Worker → Settings → Variables and Secrets）で行います。
  - 削除はダッシュボードで Secret を消すか、`npx wrangler secret delete ADMIN_SECRET` を実行します。
  - 変更した時点で開いていた認可画面は無効になります。既存の接続はそのまま使えます。

### 2a. Deploy to Cloudflare ボタン

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/REO2248/mcp-auth-proxy)

ボタンを押すと Worker と Durable Object が作られ、Workers Builds でビルドされます。

- 入力を求められるのは `ADMIN_SECRET` だけです（[`.dev.vars.example`](.dev.vars.example) から読み取り、説明は `package.json` にあります）。
- デプロイコマンドには `npm run deploy` があらかじめ入っています。これが `TOKEN_KEY` を作るので（後述）、変更しないでください。

**未検証の点**:
- 空欄のまま進めるか。進めない場合は、パスワードを入力するか、適当な値を入れて後で `ADMIN_SECRET` の Secret を削除してください。
- ビルドの API トークンで Secret の一覧を取得できるか。
- ビルドで Worker の名前がどう決まるか。

うまくいかない場合は次の CLI 手順を使ってください。

### 2b. CLI

```sh
git clone https://github.com/REO2248/mcp-auth-proxy.git
cd mcp-auth-proxy
npm ci
npx wrangler login
npm run deploy                        # 初回は TOKEN_KEY も作る
npx wrangler secret put ADMIN_SECRET  # 任意。対話的に貼り付ける（シェル履歴に残さない）
```

`npx wrangler deploy` ではなく `npm run deploy` を使ってください。新しい Worker に前者でデプロイすると `TOKEN_KEY` がないままになり、初期設定ページから先に進みません。

### TOKEN_KEY の作られ方

`TOKEN_KEY` は、すべてのトークンと認可画面の状態を暗号化する鍵です。

[`scripts/deploy.mjs`](scripts/deploy.mjs)（`npm run deploy`）は、まず `wrangler secret list` で、デプロイ先の Worker にある Secret の**名前**を確認します。値は一切読みません。確認するのはデプロイ先と同じ Worker で、Workers Builds が名前を上書きしている場合もそれに合わせます。結果に応じて次のように動きます。

| デプロイ先の Worker の状態 | 動作 |
|---|---|
| `TOKEN_KEY` がある | 通常のデプロイ。既存の Secret はすべて残り、鍵を読むことも置き換えることもない |
| Worker がない、または `TOKEN_KEY` も `TOKEN_KEY_PROVISIONED` もない | Node の CSPRNG で 32 バイトを生成し、目印の `TOKEN_KEY_PROVISIONED` と一緒に `wrangler deploy --secrets-file` で登録する。ファイルは一時ファイルで、直後に削除する。Linux と macOS ではモード `0600`（本人だけが読める）で作る。Windows ではこのモードは効かず、ユーザーごとの `%TEMP%` フォルダーの権限で守られる。値は引数・ログ・リポジトリ・ビルド出力のどこにも出ない |
| `TOKEN_KEY_PROVISIONED` はあるが `TOKEN_KEY` がない | 鍵が失われた状態。デプロイせず、復旧手順（後述）を表示する。黙って新しい鍵を作ることはない |
| 確認できない（未ログイン、権限不足、ネットワークエラー、想定外の出力、追加のフラグや `CLOUDFLARE_ENV` の指定） | デプロイも鍵の生成もしない |

補足:
- `TOKEN_KEY_PROVISIONED` は目印（値は `1`）なので、消さないでください。
- 必要な権限はデプロイと同じです。Cloudflare の資料によれば、`wrangler login` と Workers Builds のトークンには Workers Scripts（edit）が含まれ、Secret の一覧取得もこれで足ります。実アカウントでは未確認です。
- 既知の制約: 同じ Worker の*初回*デプロイを 2 つ同時に始めると、それぞれが鍵を作り得ます。最後のものが残り、その間に発行されたトークンは使えなくなります（再接続してください）。2 回目以降のデプロイで鍵を作ることはありません。

**TOKEN_KEY を手動で設定する**: 独自のフラグや environment を使う場合、または鍵を自分で管理したい場合です。

まず 32 バイトの乱数を base64url（43 文字）で作ります。

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
# または
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

次に Secret として設定します。
- 既存の Worker: `npx wrangler secret put TOKEN_KEY` かダッシュボードで設定します。
- 新しい Worker: secrets ファイルに書き、`npx wrangler deploy --secrets-file <file>` でデプロイします。

Worker の初期設定ページにある**生成**ボタンでも、ブラウザ内で値を作れます。`npm run deploy` は、手動で設定した `TOKEN_KEY` を尊重し、置き換えません。

**TOKEN_KEY の復旧**: 動いていた Worker で `TOKEN_KEY` が消えた場合は、次のどちらかを行います。
- 元の値が手元にあれば、`npx wrangler secret put TOKEN_KEY` で戻す。
- 新しい鍵でやり直す（すべてのクライアントが再接続になる）。`npx wrangler secret delete TOKEN_KEY_PROVISIONED` を実行してから `npm run deploy` します。

意図して鍵を交換するときは、`npx wrangler secret put TOKEN_KEY` で新しい値を設定します。この場合も全クライアントが再認証になります。

**1.1 からの更新**:
- 既存の `TOKEN_KEY` と接続はそのまま残ります。最初の `npm run deploy` で `TOKEN_KEY_PROVISIONED` が追加されるだけです。
- 意味が変わった点が 1 つあります。`AUTH_MODE=secret`（既定）で `ADMIN_SECRET` が空・未設定の場合、以前は Worker が停止していましたが、今は「管理用パスワードなし」として動きます（上記参照）。

### デプロイ済みの Worker を更新する

更新しても設定は残ります。Secret（`TOKEN_KEY`、`ADMIN_SECRET`、`TOKEN_KEY_PROVISIONED`）はデプロイで変更されません。1.2.1 からは `wrangler.jsonc` に `keep_vars: true` があり `vars` がないので、ダッシュボードで設定した変数（`AUTH_MODE`、`PUBLIC_ORIGIN`、`UPSTREAM_HOST_ALLOWLIST`）も残ります。

**Deploy ボタンで作った場合**: ボタンはこのリポジトリを自分の GitHub アカウントにコピーし、そのコピーを Workers Builds につないでいます。コピーに push するたびに `npm run deploy` で Worker が更新されます。新しい版を取り込むには、このリポジトリをコピーにマージして push します。

```sh
git clone https://github.com/<you>/<your-copy>.git && cd <your-copy>
git remote add upstream https://github.com/REO2248/mcp-auth-proxy.git
git fetch upstream
git merge upstream/main   # 「unrelated histories」と出たら: git merge --allow-unrelated-histories upstream/main
git push                  # Workers Builds がデプロイする
```

コピーを一度も編集しておらず、マージで競合が出た場合は、各ファイルをこのリポジトリの版にそろえます（`git checkout --theirs -- . && git add -A && git commit`）。ボタンのコピーがこのリポジトリと履歴を共有しているかは未確認ですが、上の手順はどちらでも使えます。GitHub の Web エディターで変更されたファイルを反映してもかまいません。

**CLI で作った場合**: `git pull` のあと `npm ci` と `npm run deploy`。

**1.2.0 以前から更新した場合**: これらの版は `wrangler.jsonc` で `AUTH_MODE` を固定し `keep_vars` がなかったため、デプロイのたびに `AUTH_MODE` が `secret` に戻り、ほかのダッシュボードの変数も消えていました。Worker → Settings → Variables and Secrets を開き、設定していた変数（例: `AUTH_MODE=access`）がなければ追加し直してください。Access を使っていて `ADMIN_SECRET` が空の場合は最優先で確認してください。`AUTH_MODE=access` を戻すまで、認可画面にパスワードがありません。

### 3. 設定の確認

設定が正しければ `https://<worker>.<account>.workers.dev/healthz` が `ok` を返します。そうでなければ `503 misconfigured: …` で直すべき設定の名前を返し（値は表示しません）、`/healthz` と初期設定ページ以外はすべて停止したままです（fail closed）。

### Free プランについて

Workers Free は 1 日 10 万リクエスト、1 リクエストあたり CPU 10 ms までです。SQLite Durable Object も Free で使え、1 日 10 万リクエストまでです（Cloudflare の公式資料、2026 年 12 月時点）。MCP の呼び出しは Workers のリクエストとして数えられますが、Durable Object は使いません。個人・小規模での利用を想定しています。

## クライアントの接続

1. `https://<worker>/` を開いて MCP URL（`https://<worker>/mcp`）をコピーします。
2. クライアントにカスタムコネクタ／リモート MCP サーバーとして追加します。
3. クライアントが認可画面を開きます。戻り先を確認し、管理用パスワードを設定していれば入力し、上流 MCP の URL と認証方式（なし・Bearer・Basic）、必要なら追加ヘッダー（Access Service Token、API キーのヘッダー）を入力して承認します。
   - Client ID Metadata Document で名乗るクライアント（ChatGPT、Claude）では 2 段階です。手順 1 でクライアント（とパスワードを設定していればパスワード）を確認し、手順 2 で上流の URL と資格情報を入力します。
   - トップページ（`/`）で入力するものはありません。設定欄は、クライアントが認可画面を開いたときに表示されます。

**ラベル**: 複数の接続を区別するには `https://<worker>/mcp/<label>`（英数字・`-`・`_`、最大 4 階層）を使います。ラベルは名前にすぎず、上流を選ぶものではありません。root の discovery しか使わないクライアントもあるので、ラベル付き URL で失敗したら `/mcp` を使ってください。

**再接続**: 上流の資格情報が変わった・期限が切れた、サーバーの鍵を交換した、クライアントが再サインインを求めている、といった場合は、クライアントでコネクタを削除して追加し直します。

### クライアント別のメモ

各社の公式資料に基づく内容です（2026 年 12 月時点）。各項目に対するプロキシの動作はローカルのテストで確認していますが、**実際のクライアントでの動作は未確認です**（利用者の報告がある場合はそう書いています）。

| クライアント | 登録方式 | callback | 資料の要求とプロキシの動作 |
|---|---|---|---|
| ChatGPT | CIMD を優先（`https://chatgpt.com/oauth/client.json`）、DCR にも対応 | `https://chatgpt.com/connector_platform_oauth_redirect` | PKCE S256、両方の要求での `resource`、RFC 9207 の `iss`。文書は `none` と `private_key_jwt` を挙げており、プロキシは `none` を使う。1.2.1 で接続できたと利用者から報告あり |
| Gemini App | DCR（`registration_endpoint` が必須） | `https://oauth-redirect.googleusercontent.com/r/...` | metadata を `<issuer>/.well-known/oauth-authorization-server`（issuer のパスの末尾に付ける形）で探し、404 なら他のパスを試さない。1.3.0 から提供。refresh token は rotation **しない**ことが求められる。1.3.0 から confidential client（Gemini の DCR の既定は `client_secret_basic`）には同じ refresh token を返す。`state` は長さに関係なくそのまま返す（Issue #26） |
| Claude Web | metadata が `none` を挙げていれば CIMD、それ以外は public client として DCR。独自クライアントも可 | `https://claude.ai/api/mcp/auth_callback` | PKCE S256。`WWW-Authenticate` の scope を要求し、metadata にあれば `offline_access` を加える（受け付ける）。public client の refresh token は rotation。未確認。API キーやカスタムヘッダーを直接設定できる場合は、本プロキシなしでも接続できる |

### 互換性に関わる OAuth の扱い

- **`state`** は不透明な値として扱い、長さや文字に関係なく、デコードした値をそのまま返します（空の値も含む）。成功・キャンセル・クライアントに返すすべてのエラーで同じです。上限はプラットフォームのものだけです。Cloudflare は 16 KB までの URL を受け付け、その範囲に収まる認可要求はすべて処理します。そのまま返せない `state`（2 回送られた、UTF-8 として不正）や大きすぎる要求は、プロキシの画面に長さと理由だけを表示します。`state` のない callback をクライアントに送ることはありません。
- **Discovery**: 認可サーバーの metadata は RFC 8414 の位置（`/.well-known/oauth-authorization-server/oauth/mcp/<label>`）に加え、同じ `issuer` のまま `/oauth/mcp/<label>/.well-known/oauth-authorization-server` でも返します（末尾に付ける方式のクライアント、Gemini 向け）。本プロキシは OpenID Provider ではないので、OpenID Connect の discovery は提供しません。
- **パラメーター**: 未知のパラメーターは繰り返されても無視します。値が空のパラメーターは送られなかったものとして扱います。プロキシが読むパラメーターの繰り返しは `invalid_request`、`resource` の繰り返しは `invalid_target`（issuer ごとに resource は一つ）です。
- **Client ID Metadata Document**（draft 03）: 文書が認証方式を何も宣言していないときだけ `none` とみなします。プロキシが対応していない方式だけを宣言した文書（例: `private_key_jwt` のみ）は拒否し、public client として扱うことはしません。`client_id` は文字列として完全一致で比べるので、`https://host:443/c` と `https://host/c` は別のクライアントです。

### 認可画面が示すこと・示さないこと

- 戻り先のホスト、正確な redirect URI、client ID、自己申告の名前、MCP URL（resource）を表示します。
- **動的登録**: 誰でもクライアントを登録でき、名前は自己申告です。
- **Client ID Metadata Document（「メタデータ確認済み」）**: client ID の URL にある文書に、この redirect URI が載っていることを確認しただけです。その URL の運営者がこの戻り先を認めていることは分かりますが、**運営者が誰かは保証しません。**
- 承認すると、そのクライアントの AI は、入力した資格情報で上流を呼び出せるようになります（トークンの期限切れか接続の削除まで）。上流の資格情報には必要最小限の権限を付けてください。
- 入力を間違えた場合に残すのは、認証方式の選択と Access Service Token のチェックだけです。URL・ヘッダー名・すべての秘密の値は（どれも秘密を含み得るので）消去し、再入力を求めます。入力した値をブラウザに送り返したり保存したりすることはありません。
- 資格情報は入力したとおりに使います。Bearer トークン・ヘッダーの値・Service Token の先頭や末尾に空白や改行があると、黙って削らずにエラーにします（HTTP ではその空白が落ちるため）。Basic のユーザー名とパスワードは、空白も含めて UTF-8 のバイト列のまま送ります。

## Cloudflare Access（任意）

標準の保護は `ADMIN_SECRET` です（空なら保護なし）。代わりに Cloudflare Access の identity で認可画面を保護できます。

1. Zero Trust → Access → Applications で self-hosted アプリケーションを作成し、対象を `<worker>.<account>.workers.dev/authorize` の**パスだけ**にします。`/token`・`/register`・`/revoke`・`/.well-known`・`/mcp` は保護しないでください（クライアントの通信が Access のログイン画面で止まります）。
2. ダッシュボード（Worker → Settings → Variables and Secrets）で、テキストの変数 `AUTH_MODE` を値 `access` で追加します。`wrangler.jsonc` に `vars` を**書かないでください**。そこに書いた値はデプロイのたびにダッシュボードの値を上書きします。Access モードでは `ADMIN_SECRET` は使わず、「パスワードなし」に切り替わることもありません。
   - 推奨: `ADMIN_SECRET` も設定しておきます。`AUTH_MODE=access` の間は使いませんが、変数が消えた場合にパスワードなしにならず、そのパスワードを求める画面になります。
3. Worker は `ctx.access.getIdentity()` で identity を取得します。これは Access がそのリクエストを認証したときだけ存在します。取得できない場合や、認可の途中で identity が変わった場合は、画面のすべての POST（言語切り替えとキャンセルを含む）が 403 を返します（fail closed）。`Cf-Access-*` のリクエストヘッダーは信用しません。
4. モードを切り替えたり Access から人を外したりしても、それ以前に承認した接続は使えるままです（grant はクライアントのトークンの中にあり、最長 90 日）。止めるには上流の資格情報を失効させるか、`TOKEN_KEY` を交換してください。

workers.dev のホスト名でパス単位の Access 保護ができるかは未確認です。できない場合は独自ドメインを割り当て、`PUBLIC_ORIGIN` で固定してください。

**上流**が Cloudflare Access で保護されている場合は、認可画面で「Cloudflare Access Service Token」にチェックを入れて Service Token を入力します。プロキシ側に Zero Trust の設定は不要です。

## 設定

| 名前 | 種類 | 既定 | 説明 |
|---|---|---|---|
| `TOKEN_KEY` | Secret | `npm run deploy` が作成 | 32 バイトの乱数、base64url（43 文字）。形式の検査はプレースホルダーなどの間違いを防ぐためのもので、エントロピーは測れない |
| `TOKEN_KEY_PROVISIONED` | Secret | `npm run deploy` が設定 | 鍵を一度作成したことの目印。鍵が失われたときに黙って置き換えず、報告するために使う。Worker 自体は読まない |
| `ADMIN_SECRET` | Secret | なし＝管理用パスワードなし | 任意の文字列。そのまま比較する（空白の除去・正規化なし）。上限はプラットフォームの Secret のサイズ上限。改行は不可。空・未設定なら管理用パスワードなし（[デプロイ](#1-管理用パスワードを決める任意)を参照） |
| `AUTH_MODE` | Var | `secret` | `secret` または `access`。それ以外の値では Worker が停止する |
| `PUBLIC_ORIGIN` | Var | なし | 例 `https://mcp.example.com`。これ以外のホスト名は 421。このプロキシ自身のホスト名に適用し、クライアントのメタデータのホストには適用しない |
| `UPSTREAM_HOST_ALLOWLIST` | Var | なし | 例 `api.example.com,.tools.example.net`（`.` で始めるとサブドメインに一致）。不正な要素があると fail closed。egress の境界が確認できるまでは**設定を推奨** |

変数（`Var`）はダッシュボードの Worker → Settings → Variables and Secrets で、種類 Text として設定します。デプロイしても残ります（`wrangler.jsonc` の `keep_vars: true`）。`wrangler dev` では `.dev.vars` に書きます。

`UPSTREAM_HOST_ALLOWLIST` が制限するのは上流サーバーだけです。Client ID Metadata Document はクライアント自身のホスト（例 `chatgpt.com`）から取得するため allowlist の対象外で、代わりに同じ URL の検査を受けます。

有効期限（アクセストークン 15 分、refresh idle 30 日、grant 90 日、code 120 秒、認可画面 10 分、未使用の登録 7 日）とサイズの上限は `src/config.ts` の定数です。

### レート制限（任意）

Workers Rate Limiting binding が使える場合は、`wrangler.jsonc` に次を追加します（`period` は 10 秒か 60 秒）。

```jsonc
"ratelimits": [{ "name": "RATE_LIMITER", "namespace_id": "1001", "simple": { "limit": 30, "period": 60 } }]
```

`POST /authorize`・`/token`・`/register`・`/revoke` に、クライアント IP（HMAC 化したもの。生の値は保存しない）単位で適用されます。制限は Cloudflare のロケーションごとの近似値で、全体の上限ではありません。Free プランで使えるかは公式資料に記載がなく未確認なので、標準では有効にしていません。なくても、サイズ上限・TTL・匿名登録の公平な受け入れ制御（未承認の登録は全体 200 件、IPv4 アドレスまたは IPv6 /64 ごとに 5 件まで。承認済みの登録は押し出されない）は常に有効です。

## セキュリティモデルと制約

- **確認済みの範囲**: オフラインの自動テストだけです。
  - ローカル workerd と模擬上流で 163 件: OAuth フロー、認証モード、リプレイの扱い、トークンの形式とサイズ上限、egress の名前検査、redirect、キャッシュのオプション、ストリーミング、圧縮、画面のエスケープ。
  - 模擬 wrangler に対するデプロイスクリプトと `wrangler.jsonc` のテストが 14 件。
  - 実ブラウザ（Chromium、Firefox、WebKit、モバイル版 Chromium のプロファイル）で、ビルドした Worker をローカル workerd の HTTPS で動かして認可画面を確認: パスワードあり・なし・（模擬の）Access、DCR と CIMD、すべての認証方式、入力エラー、言語切り替え、戻るボタン、キャンセル、JavaScript 無効、別サイトや sandbox からの送信、トークン交換・MCP 呼び出し・refresh・revoke までの一連の流れ。Gemini と同じ形の流れ（ラベル付き URL での動的登録、1025 文字から 16 KiB の URL いっぱいまでの `state`）と、MCP 公式 TypeScript SDK のクライアントも含む。
  - 本番 Cloudflare、実際の Cloudflare Access、実際のクライアントでは何も確認していません。
- **管理用パスワードなし**: Worker に届く人なら誰でも接続を作り、Worker 経由で通信できます（[デプロイ](#1-管理用パスワードを決める任意)を参照）。
  - 既存の接続は守られます。資格情報は、各クライアントが持つトークンの中にしかありません。
  - URL の検査、サイズ上限、登録の受け入れ制御、任意のレート制限、allowlist はこの場合も有効です。
  - 認証なしの訪問者も、クライアントのメタデータ文書を Worker に取得させられます。ただし明示的な「確認」1 回につき 1 回だけで、URL の検査も同じです。プロキシ自体で可能なこと以上にはなりません。
- **管理用パスワードの強度**: 設定した値はそのまま受け付けます。ロックはなく、レート制限も任意かつ近似値なので、弱いパスワードでは実質的に保護になりません。
- **トークンの中身**: アクセストークンと refresh token には、上流 URL とヘッダーが暗号化されて入っています。盗まれると期限まではプロキシ経由で上流を使われます。`TOKEN_KEY` を持つ人はどのトークンも復号できます。前方秘匿性はありません。
- **AI が上流の権限を使う**: クライアントの AI は、入力した資格情報の権限で上流を操作できます。最小権限の資格情報を使ってください。
- **失効までの遅延**: アクセストークン（15 分）はステートレスで個別に失効できず、revoke で止まるのは refresh だけです。ストリームもアクセストークンの期限で終わります。緊急時は上流側で資格情報を失効させる（最も確実）か、`TOKEN_KEY` を交換してください。
- **Refresh**: public client は refresh のたびに rotation し、古い refresh token が提示されると family 全体を失効させます。同時実行や再試行で再認可が必要になることがあります（安全側の動作）。confidential client（client secret あり）には、Google の要求に合わせて同じ refresh token を返し、30 日の idle 期限を延長します。client secret がなければ使えず、grant は 90 日で終わります。
- **code の再利用**: 再利用された認可コードで grant を失効させるのは、元の issuer・クライアント・redirect URI・PKCE verifier がそろった提示だけです。それ以外は副作用なしで拒否します。
- **クライアントのメタデータ**: CIMD の内容は認可時に一度だけ確認して grant に固定します。文書を変更・撤回しても既存の grant は失効しません。
- **保存データの残留**: 期限切れの行はすぐに無視され、code と transaction は期限の直後、登録と grant は 1 時間以内に alarm で削除されます（正確な時刻ではありません）。削除した行も Durable Object の point-in-time recovery に最大 30 日残り得ます。そこにある code の暗号文の復号には `TOKEN_KEY` と code の両方が必要です。
- **egress / SSRF**: 上流とメタデータの URL は、公開 DNS 名の `https`・ポート 443 に限ります。IP literal、localhost、特殊用途・内部用の名前、userinfo、プロキシ自身のホストは拒否し、redirect には従いません。名前の検査では DNS rebinding や、private アドレスに解決される公開名は防げません。Cloudflare がそうした fetch を遮断するかは**未確認**で、`global_fetch_strictly_public` は private network 用のファイアウォールではありません。`UPSTREAM_HOST_ALLOWLIST` を使い、信頼できない人に管理用パスワードを渡さないでください。パスワードなしの場合は、誰もが「信頼された人」になる点に注意してください。
- **キャッシュ**: 上流とメタデータの fetch は `cache: "no-store"` で、Cloudflare 外の origin については Cloudflare のキャッシュを使いません。上流自身のキャッシュ（Cloudflare 上の上流 zone のキャッシュルールを含む）はプロキシの制御外です。
- **圧縮**: 上流には identity（無圧縮）を求めます。それでも `Content-Encoding` 付きで届いた本文は、gzip と deflate ならここで解凍し、その結果（または runtime が解凍済みの本文）が最初から最後まで UTF-8 のテキストであることを確認します。それ以外（brotli のままのバイト列など）は `502 upstream_bad_response` で拒否します。
- **リクエストの大きさ**: 16 MiB を超える MCP のリクエスト本文は、`Content-Length` の有無にかかわらず `413` です。
- **上流の振る舞い**（応答に資格情報を含めて返すなど）は保護の対象外です。
- **非対応**: loopback callback（CLI / ネイティブアプリ）、旧 HTTP+SSE transport、MCP のバージョン変換、上流の OAuth、mTLS。

## 障害の切り分け

| 症状 | 確認すること |
|---|---|
| `/healthz` が `misconfigured: …` | 表示された設定を直す。`TOKEN_KEY is missing` なら `npm run deploy` でデプロイするか、[TOKEN_KEY の復旧](#token_key-の作られ方)を参照。`ADMIN_SECRET contains a line break` なら改行を含まない値に設定し直す |
| `npm run deploy` が「Could not tell whether TOKEN_KEY already exists」で止まる | 正しいアカウント（`npx wrangler whoami`）に、Workers の編集権限でログインする。または `TOKEN_KEY` を手動で設定し、wrangler で直接デプロイする |
| `npm run deploy` が「TOKEN_KEY is missing on this Worker」で止まる | 鍵が削除されている。[TOKEN_KEY の復旧](#token_key-の作られ方)に従う |
| 認可画面に「別のサイトからの送信は受け付けません」と出る | 1.2.0 以前はすべてのブラウザで拒否する不具合がありました（Issue #18）。更新してください。それ以外では、別のサイトや埋め込み・sandbox のページからフォームが送られています。クライアントのリンクを通常のタブで開いてください |
| Gemini が `state must be at most 1024 printable ASCII characters` 付きでアプリに戻り、「The parameter "state" must be set」と表示される | 1.2.1 の不具合です（Issue #26）。更新してください |
| 認可画面に、アプリの `state` をそのまま返せない、または要求が大きすぎると出る | 表示は長さと理由だけで、アプリには何も返していません。もう一度試し、繰り返す場合はアプリの開発元に報告してください（こちらに報告する場合も、長さと理由だけにして値は書かないでください） |
| 認可画面に「プロキシの設定が変わりました」と出る | ページを開いている間に `ADMIN_SECRET` か `AUTH_MODE` が変わった。クライアントから接続をやり直す |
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
npm test            # workerd 上の Vitest（163 件）と scripts/deploy.mjs・wrangler.jsonc の node --test（14 件）。オフライン
npm run build       # wrangler deploy --dry-run
npx playwright install chromium firefox webkit   # 初回のみ
npm run test:e2e    # ビルドしてから、ローカル workerd の Worker に実ブラウザでアクセス（e2e/）。オフライン。
                    # MCP 公式 TypeScript SDK のクライアント（開発用依存のみ）による discovery・登録・
                    # トークン交換・ツール呼び出し・refresh も含む
```

ローカルで動かすには、`.dev.vars.example` を `.dev.vars` にコピーし、`ADMIN_SECRET` を設定（空でも可）して、ファイル内の説明どおり `TOKEN_KEY` の行を追加してから、`npx wrangler dev --local-protocol https` を実行します（http では 421）。ローカルの workerd では `global_fetch_strictly_public` は効果がありません。

## ライセンス

MIT。OAuth の設計では [cloudflare/workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider)（MIT）を参考にしましたが、コードは流用していません。
