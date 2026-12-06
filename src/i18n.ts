/**
 * User-facing strings for HTML pages. Protocol errors (OAuth / JSON) stay in English with their
 * standard identifiers. `{name}` placeholders are filled by `t()`; values are escaped by the caller.
 */
export type Lang = 'en' | 'ja';

const en = {
  'lang.name': 'English',
  'lang.switch': 'Language',
  'experimental': 'Experimental software: not yet verified with real MCP clients or a production Cloudflare account.',

  'home.title': 'MCP Auth Proxy',
  'home.intro': 'This proxy adds OAuth in front of a remote MCP server that is protected by static HTTP headers (API key, Bearer token, Basic, Cloudflare Access service token).',
  'home.url': 'Your MCP server URL',
  'home.urlHint': 'Add this URL as a custom connector / remote MCP server in your client (ChatGPT, Gemini, Claude…).',
  'home.labels': 'Several connections?',
  'home.labelsBody': 'Add a label to tell them apart, for example {example}. A label is only a name: it does not choose the upstream server, which you enter on the authorization page. Labels use letters, digits, - and _ (up to 4 segments). If a client cannot connect with a labeled URL, use {root}.',
  'home.steps': 'How connecting works',
  'home.step1': 'Add the URL above to your MCP client.',
  'home.step2': 'The client opens an authorization page on this proxy. There is nothing to fill in on this page: the upstream settings are entered there.',
  'home.step3': 'Enter the admin secret (if one is set), the upstream MCP server URL and its credentials, then approve.',
  'noauth.home': 'No admin password is set (ADMIN_SECRET is empty or unset), so anyone who can open this URL can approve connections through this proxy. That does not reveal your existing connections or their credentials, but it makes this a public proxy: other people can send traffic through it, which uses your Workers quota, reaches upstream servers from Cloudflare IP addresses on your account and may break Cloudflare or upstream terms. To require a password, set the ADMIN_SECRET secret (a long random value is safest). Cloudflare Access (AUTH_MODE=access) and UPSTREAM_HOST_ALLOWLIST also restrict use.',
  'home.step4': 'The client stores encrypted tokens. Nothing about the upstream is stored by this proxy.',
  'home.recover': 'If something stops working',
  'home.recoverBody': 'Upstream credentials changed or expired, the server key was rotated, or the client says it must re-authenticate: remove the connector in the client and add it again. Errors named "upstream_…" come from the upstream server, not from this proxy.',
  'copy': 'Copy',
  'copied': 'Copied',

  'setup.title': 'Setup required',
  'setup.body': 'This proxy is not configured yet, so every endpoint is disabled. Fix the following settings (values are never shown):',
  'setup.how': 'TOKEN_KEY is created automatically by npm run deploy (which the Deploy button runs) the first time the Worker is deployed. If it is missing on a Worker that already worked, follow "Recovering TOKEN_KEY" in the README: a new value signs every client out. To set it by hand, use a 32-byte random value encoded as base64url (43 characters) as a secret in the Cloudflare dashboard (Worker → Settings → Variables and Secrets) or with wrangler secret put TOKEN_KEY. ADMIN_SECRET is optional.',
  'setup.gen': 'Generate a value in this browser',
  'setup.genHint': 'Generated locally with crypto.getRandomValues; it is not sent anywhere or saved. Only needed when you set TOKEN_KEY by hand.',
  'setup.genButton': 'Generate',

  'authorize.title': 'Authorize MCP connection',
  'cannot.title': 'Cannot authorize',
  'cancelled.title': 'Cancelled',
  'cancelled.body': 'The authorization request was cancelled. You can close this page.',
  'restart': 'Start again from your MCP client.',

  'step.client': '1. Check the client',
  'client.returnTo': 'After you approve, you return to',
  'client.redirect': 'Redirect URI',
  'client.id': 'Client ID',
  'client.name': 'Name (self-declared)',
  'client.resource': 'MCP URL (resource)',
  'client.scope': 'Permission',
  'badge.dcr': 'Dynamic registration',
  'badge.cimdChecked': 'Metadata checked',
  'badge.cimdUnchecked': 'Not checked yet',
  'note.dcr': 'This client registered itself with this proxy. Anyone can register a client and its name is self-declared: make sure the host above belongs to the app you are connecting.',
  'note.cimdUnchecked': 'The client describes itself with a metadata document at its Client ID URL. It is fetched and checked when you continue.',
  'progress.step1': 'Step 1 of 2: check the client. Next: the upstream MCP server URL and its authentication (none, Bearer, Basic, Cloudflare Access service token or custom headers).',
  'progress.step2': 'Step 2 of 2: the client was checked. Enter the upstream MCP server and its authentication.',
  'note.cimdChecked': 'The metadata document at the Client ID URL lists this redirect URI. This shows that whoever runs that URL accepts this callback; it does not prove who the operator is.',

  'step.signin': 'Sign in',
  'admin.label': 'Admin secret',
  'admin.hint': 'The ADMIN_SECRET set when this proxy was deployed.',
  'noauth.consent': 'This proxy has no admin password: anyone who has this page can approve it. Approve only a connection you started yourself.',
  'verify.button': 'Sign in and check client',
  'verify.buttonCheck': 'Check client and continue',
  'verify.busy': 'Checking…',

  'step.upstream': '2. Upstream MCP server',
  'upstream.label': 'Upstream MCP server URL',
  'upstream.hint': 'https:// on port 443 with a public host name. IP addresses, localhost and internal names are refused.',

  'step.auth': '3. Upstream authentication',
  'auth.none': 'No authentication header',
  'auth.bearer': 'Bearer token',
  'auth.basic': 'Basic (user name and password)',
  'auth.bearerHint': 'Sent as Authorization: Bearer <token>.',
  'auth.user': 'User name',
  'auth.pass': 'Password',
  'auth.extra': 'Additional headers (optional, can be combined with the above)',
  'auth.cf': 'Cloudflare Access service token',
  'auth.custom': 'Custom header (e.g. an API key)',
  'auth.more': 'More custom headers',
  'auth.headerName': 'Header name',
  'auth.headerValue': 'Header value',
  'auth.limits': 'Up to 8 headers in total; values are 1–2048 visible ASCII characters. Host, Cookie, Content-*, Accept*, Origin, Mcp-*, Sec-*, Proxy-*, X-Forwarded-* and other control headers cannot be set. To remove a header, clear its fields.',
  'show': 'Show',
  'hide': 'Hide',

  'step.review': '4. Review and approve',
  'review.body': 'The AI in this client will be able to call the upstream server with the credentials you enter, until its tokens expire or you remove the connection. Give the upstream credentials the least privilege that works. They are encrypted into tokens held by the client; this proxy does not store them.',
  'authorize.button': 'Authorize',
  'authorize.busy': 'Authorizing…',
  'cancel.button': 'Cancel',

  'err.summary': 'Please fix the following:',
  'err.secretsCleared': 'For your safety, the URL, header names and every secret value were cleared and must be entered again.',
  'err.authType': 'Choose how the proxy authenticates to the upstream server.',
  'err.edgeSpace': 'This value starts or ends with a space or line break. Remove it: it would be changed in transit.',
  'err.basicTooLong': 'The Basic user name and password are too long.',
  'err.dupParams': 'The request repeats a parameter.',
  'err.state': 'The app sent a state value ({n} characters as sent) that cannot be returned exactly ({reason}). Nothing was sent back to the app; try connecting again, and report this to the app if it repeats.',
  'err.txTooLarge': 'This authorization request is too large to process (state: {n} characters). Nothing was sent back to the app.',
  'err.noClientId': 'The request has no valid client_id.',
  'err.badRedirect': 'redirect_uri is missing or is not a valid https redirect URI.',
  'err.unknownClient': 'This client is not registered with this authorization server, or its registration expired. Remove and add the connector again in your client.',
  'err.redirectMismatch': 'redirect_uri does not match the registration.',
  'err.crossSite': 'Submissions from another site are refused.',
  'err.formOnly': 'Only form submissions are accepted.',
  'err.tooMany': 'Too many attempts. Wait a little and try again.',
  'err.badForm': 'The submission is malformed.',
  'err.txExpired': 'This authorization request expired or is invalid.',
  'err.noCookie': 'This authorization request was not started in this browser (check that cookies are enabled).',
  'err.accessRequired': 'Cloudflare Access sign-in is required.',
  'err.accessChanged': 'The signed-in Cloudflare Access identity changed during this request.',
  'err.modeChanged': 'The proxy configuration changed during this request.',
  'err.cimd': 'The client could not be verified: {reason}',
  'err.badAction': 'Invalid action.',
  'err.txUsed': 'This authorization request was already used, or the client registration expired.',
  'err.admin': 'The admin secret is wrong.',
  'err.url': 'Enter an https:// URL on port 443 with a public host name. IP addresses, localhost, internal names and this proxy itself are not allowed.',
  'err.allowlist': 'This host is not in the upstream host allowlist of this deployment.',
  'err.bearerEmpty': 'Enter the Bearer token, or choose another authentication option.',
  'err.basicEmpty': 'Enter the user name or password, or choose another authentication option.',
  'err.basicColon': 'The Basic user name cannot contain ":".',
  'err.cfBoth': 'Enter both the Client ID and the Client Secret.',
  'err.headerBoth': 'Enter both the name and the value of custom header {n}.',
  'err.header': 'Header problem: {detail}',
  'err.tooLarge': 'The URL and headers together are too large.',
} as const;

export type Msg = keyof typeof en;

const ja: Record<Msg, string> = {
  'lang.name': '日本語',
  'lang.switch': '言語',
  'experimental': '実験的なソフトウェアです。実際の MCP クライアントや Cloudflare 本番環境での検証はまだ行っていません。',

  'home.title': 'MCP Auth Proxy',
  'home.intro': '静的な HTTP ヘッダー（API キー、Bearer トークン、Basic、Cloudflare Access Service Token）で保護されたリモート MCP サーバーに、OAuth を付け加えるプロキシです。',
  'home.url': 'MCP サーバーの URL',
  'home.urlHint': 'この URL を、クライアント（ChatGPT、Gemini、Claude など）のカスタムコネクタ／リモート MCP サーバーとして追加してください。',
  'home.labels': '複数の接続を使い分けるには',
  'home.labelsBody': '{example} のようにラベルを付けて区別できます。ラベルは名前にすぎず、接続先を選ぶものではありません（接続先は認可画面で入力します）。ラベルに使えるのは英数字、-、_ で、最大 4 階層です。ラベル付き URL で接続できないクライアントでは {root} を使ってください。',
  'home.steps': '接続の流れ',
  'home.step1': '上の URL を MCP クライアントに追加します。',
  'home.step2': 'クライアントがこのプロキシの認可画面を開きます。このページで入力するものはありません。上流の設定はその認可画面で入力します。',
  'home.step3': '管理用シークレット（設定している場合）、上流 MCP サーバーの URL と認証情報を入力して承認します。',
  'noauth.home': '管理用パスワード（ADMIN_SECRET）が空または未設定のため、この URL を開ける人なら誰でもこのプロキシで接続を承認できます。既存の接続やその認証情報が見えるわけではありませんが、公開プロキシとして第三者に使われるおそれがあります。その通信はあなたの Workers の利用枠を消費し、あなたのアカウントの Cloudflare IP アドレスから上流サーバーに届き、Cloudflare や上流サービスの規約に反する可能性もあります。パスワードを必須にするには ADMIN_SECRET の Secret を設定してください（長いランダムな値が最も安全です）。Cloudflare Access（AUTH_MODE=access）や UPSTREAM_HOST_ALLOWLIST でも利用を制限できます。',
  'home.step4': 'クライアントが暗号化されたトークンを保持します。このプロキシは上流の情報を保存しません。',
  'home.recover': 'うまく動かなくなったら',
  'home.recoverBody': '上流の認証情報が変わった・期限が切れた、サーバーの鍵を交換した、クライアントが再認証を求めている、といった場合は、クライアントでコネクタを削除して追加し直してください。「upstream_…」という名前のエラーは、このプロキシではなく上流サーバーからの拒否です。',
  'copy': 'コピー',
  'copied': 'コピーしました',

  'setup.title': '初期設定が必要です',
  'setup.body': 'このプロキシはまだ設定されていないため、すべての機能を停止しています。次の設定を直してください（値は表示しません）。',
  'setup.how': 'TOKEN_KEY は、Worker を初めてデプロイするときに npm run deploy（Deploy ボタンもこれを実行します）が自動で作成します。動いていた Worker で TOKEN_KEY がなくなった場合は、README の「TOKEN_KEY の復旧」に従ってください。新しい値にするとすべてのクライアントが再認証になります。手動で設定する場合は、32 バイトの乱数を base64url（43 文字）にした値を、Cloudflare のダッシュボード（Worker → Settings → Variables and Secrets）または wrangler secret put TOKEN_KEY で Secret として設定します。ADMIN_SECRET は任意です。',
  'setup.gen': 'このブラウザで値を生成する',
  'setup.genHint': 'crypto.getRandomValues でローカルに生成します。どこにも送信・保存しません。TOKEN_KEY を手動で設定する場合にだけ使います。',
  'setup.genButton': '生成',

  'authorize.title': 'MCP 接続の認可',
  'cannot.title': '認可できません',
  'cancelled.title': 'キャンセルしました',
  'cancelled.body': '認可要求をキャンセルしました。このページは閉じてかまいません。',
  'restart': 'MCP クライアントから接続をやり直してください。',

  'step.client': '1. クライアントの確認',
  'client.returnTo': '承認後の戻り先',
  'client.redirect': 'リダイレクト URI',
  'client.id': 'クライアント ID',
  'client.name': '名前（自己申告）',
  'client.resource': 'MCP URL（resource）',
  'client.scope': '権限',
  'badge.dcr': '動的登録',
  'badge.cimdChecked': 'メタデータ確認済み',
  'badge.cimdUnchecked': '未確認',
  'note.dcr': 'このクライアントは自分でこのプロキシに登録しました。誰でも登録でき、名前も自己申告です。上の戻り先ホストが、接続しようとしているアプリのものか確認してください。',
  'note.cimdUnchecked': 'このクライアントは、クライアント ID の URL にあるメタデータ文書で自分を説明しています。文書は次へ進むときに取得して確認します。',
  'progress.step1': '手順 1/2: クライアントを確認します。次の画面で、上流 MCP サーバーの URL と認証（なし、Bearer、Basic、Cloudflare Access Service Token、カスタムヘッダー）を入力します。',
  'progress.step2': '手順 2/2: クライアントを確認しました。上流 MCP サーバーと認証を入力してください。',
  'note.cimdChecked': 'クライアント ID の URL にあるメタデータ文書に、このリダイレクト URI が載っています。これはその URL の運営者がこの戻り先を認めていることを示すだけで、運営者が誰かを保証するものではありません。',

  'step.signin': 'サインイン',
  'admin.label': '管理用シークレット',
  'admin.hint': 'このプロキシのデプロイ時に設定した ADMIN_SECRET。',
  'noauth.consent': 'このプロキシには管理用パスワードがないため、このページを開いた人なら誰でも承認できます。自分で始めた接続だけを承認してください。',
  'verify.button': 'サインインしてクライアントを確認',
  'verify.buttonCheck': 'クライアントを確認して次へ',
  'verify.busy': '確認しています…',

  'step.upstream': '2. 上流 MCP サーバー',
  'upstream.label': '上流 MCP サーバーの URL',
  'upstream.hint': '公開ホスト名の https://（ポート 443）だけ。IP アドレス、localhost、内部用の名前は使えません。',

  'step.auth': '3. 上流の認証',
  'auth.none': '認証ヘッダーなし',
  'auth.bearer': 'Bearer トークン',
  'auth.basic': 'Basic（ユーザー名とパスワード）',
  'auth.bearerHint': 'Authorization: Bearer <token> として送信します。',
  'auth.user': 'ユーザー名',
  'auth.pass': 'パスワード',
  'auth.extra': '追加ヘッダー（任意・上と併用可）',
  'auth.cf': 'Cloudflare Access Service Token',
  'auth.custom': 'カスタムヘッダー（API キーなど）',
  'auth.more': 'カスタムヘッダーを追加',
  'auth.headerName': 'ヘッダー名',
  'auth.headerValue': 'ヘッダーの値',
  'auth.limits': 'ヘッダーは合計 8 個まで、値は 1〜2048 文字の表示可能な ASCII です。Host、Cookie、Content-*、Accept*、Origin、Mcp-*、Sec-*、Proxy-*、X-Forwarded-* などの制御用ヘッダーは指定できません。ヘッダーを外すには欄を空にしてください。',
  'show': '表示',
  'hide': '隠す',

  'step.review': '4. 確認して承認',
  'review.body': '承認すると、このクライアントの AI は、入力した認証情報で上流サーバーを呼び出せるようになります（トークンの期限切れか接続の削除まで）。上流の認証情報には必要最小限の権限を付けてください。認証情報は暗号化してクライアントが持つトークンに入れ、このプロキシには保存しません。',
  'authorize.button': '承認する',
  'authorize.busy': '承認しています…',
  'cancel.button': 'キャンセル',

  'err.summary': '次の項目を直してください。',
  'err.secretsCleared': '安全のため、URL・ヘッダー名・すべての秘密の値を消去しました。もう一度入力してください。',
  'err.authType': '上流サーバーへの認証方式を選んでください。',
  'err.edgeSpace': '値の先頭か末尾に空白または改行があります。送信時に変わってしまうため、取り除いてください。',
  'err.basicTooLong': 'Basic のユーザー名とパスワードが長すぎます。',
  'err.dupParams': '同じパラメーターが複数回指定されています。',
  'err.state': 'アプリが送った state（送信時 {n} 文字）をそのまま返せません（{reason}）。アプリには何も返していません。もう一度接続し、繰り返す場合はアプリ側に報告してください。',
  'err.txTooLarge': 'この認可リクエストは大きすぎて処理できません（state: {n} 文字）。アプリには何も返していません。',
  'err.noClientId': '有効な client_id がありません。',
  'err.badRedirect': 'redirect_uri がないか、https のリダイレクト URI として不正です。',
  'err.unknownClient': 'このクライアントはこの認可サーバーに登録されていないか、登録の期限が切れています。クライアントでコネクタを削除して追加し直してください。',
  'err.redirectMismatch': 'redirect_uri が登録内容と一致しません。',
  'err.crossSite': '別のサイトからの送信は受け付けません。',
  'err.formOnly': 'フォーム以外の送信は受け付けません。',
  'err.tooMany': '試行回数が多すぎます。しばらく待ってからもう一度お試しください。',
  'err.badForm': '送信内容が不正です。',
  'err.txExpired': 'この認可要求は期限切れか不正です。',
  'err.noCookie': 'このブラウザで開始した認可要求ではありません（Cookie が有効か確認してください）。',
  'err.accessRequired': 'Cloudflare Access でのサインインが必要です。',
  'err.accessChanged': '認可の途中で Cloudflare Access の利用者が変わりました。',
  'err.modeChanged': '認可の途中でプロキシの設定が変わりました。',
  'err.cimd': 'クライアントを確認できませんでした: {reason}',
  'err.badAction': '不正な操作です。',
  'err.txUsed': 'この認可要求は既に使用されたか、クライアントの登録の期限が切れています。',
  'err.admin': '管理用シークレットが違います。',
  'err.url': '公開ホスト名の https://（ポート 443）の URL を入力してください。IP アドレス、localhost、内部用の名前、このプロキシ自身は指定できません。',
  'err.allowlist': 'このホストは、このデプロイの上流ホスト許可リストにありません。',
  'err.bearerEmpty': 'Bearer トークンを入力するか、別の認証方式を選んでください。',
  'err.basicEmpty': 'ユーザー名かパスワードを入力するか、別の認証方式を選んでください。',
  'err.basicColon': 'Basic のユーザー名に「:」は使えません。',
  'err.cfBoth': 'Client ID と Client Secret の両方を入力してください。',
  'err.headerBoth': 'カスタムヘッダー {n} の名前と値の両方を入力してください。',
  'err.header': 'ヘッダーの問題: {detail}',
  'err.tooLarge': 'URL とヘッダーの合計が大きすぎます。',
};

const DICT: Record<Lang, Record<Msg, string>> = { en, ja };

export function t(lang: Lang, key: Msg, vars: Record<string, string> = {}): string {
  return DICT[lang][key].replace(/\{(\w+)\}/g, (m, k: string) => vars[k] ?? m);
}

/** An explicit choice (`en` / `ja`) wins; otherwise the first supported Accept-Language tag; English by default. */
export function pickLang(explicit: string | null | undefined, acceptLanguage: string | null): Lang {
  if (explicit === 'en' || explicit === 'ja') return explicit;
  const ranked = (acceptLanguage ?? '')
    .split(',')
    .map((part, i) => {
      const [tag = '', ...params] = part.trim().toLowerCase().split(';');
      const q = Number(params.find((p) => p.trim().startsWith('q='))?.trim().slice(2) ?? '1');
      return { tag, q: Number.isFinite(q) ? q : 0, i };
    })
    .filter((x) => x.q > 0)
    .sort((a, b) => b.q - a.q || a.i - b.i);
  for (const { tag } of ranked) {
    if (tag === 'ja' || tag.startsWith('ja-')) return 'ja';
    if (tag === 'en' || tag.startsWith('en-')) return 'en';
  }
  return 'en';
}
