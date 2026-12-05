import { randomToken } from './crypto';

export function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

const CSS = `
:root{color-scheme:light dark;--fg:#1d1d1f;--muted:#5f6368;--bg:#fff;--card:#f6f7f9;--line:#d6d9de;--accent:#0b57d0;--warn:#8a4b00;--warnbg:#fff4e5;--err:#b3261e}
@media (prefers-color-scheme:dark){:root{--fg:#e8eaed;--muted:#a8adb4;--bg:#16181c;--card:#1f2329;--line:#3a3f47;--accent:#8ab4f8;--warn:#ffcc80;--warnbg:#3a2a12;--err:#f2b8b5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI","Hiragino Sans","Noto Sans JP",sans-serif}
main{max-width:640px;margin:0 auto;padding:24px 16px 48px}h1{font-size:1.35rem;margin:0 0 16px}h2{font-size:1rem;margin:24px 0 8px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:12px 0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 12px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.host{font-size:1.25rem;font-weight:700}.badge{display:inline-block;font-size:.75rem;padding:1px 6px;border-radius:999px;border:1px solid var(--line);color:var(--muted);margin-left:6px}
.warn{background:var(--warnbg);color:var(--warn);border-color:transparent}.err{color:var(--err);font-weight:600}
label{display:block;margin:10px 0 4px;font-weight:600}input{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit}
.row{display:grid;grid-template-columns:1fr 1.4fr;gap:8px}.hint{color:var(--muted);font-size:.85rem;margin:2px 0 0}
.actions{display:flex;gap:12px;margin-top:20px}button{font:inherit;padding:10px 18px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--bg);font-weight:600}code{font-size:.9em}
`;

/** HTML response with a strict CSP. `formTargets` are origins a form submission may redirect to. */
export function htmlPage(title: string, body: string, status = 200, formTargets: string[] = [], extraHeaders: Record<string, string> = {}): Response {
  const nonce = randomToken(16);
  const doc = `<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${esc(title)}</title><style nonce="${nonce}">${CSS}</style></head><body><main>${body}</main></body></html>`;
  // Chrome applies form-action to the redirect after a POST, so the client callback origin is listed.
  const formAction = ["'self'", ...formTargets].join(' ');
  return new Response(doc, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'x-robots-tag': 'noindex, nofollow',
      'content-security-policy': `default-src 'none'; style-src 'nonce-${nonce}'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
      ...extraHeaders,
    },
  });
}

export function messagePage(title: string, message: string, status: number, extraHeaders: Record<string, string> = {}): Response {
  return htmlPage(title, `<h1>${esc(title)}</h1><p>${esc(message)}</p>`, status, [], extraHeaders);
}

export function homePage(origin: string): Response {
  return htmlPage(
    'MCP Auth Proxy',
    `<h1>MCP Auth Proxy</h1>
<p>このサーバーは、静的な HTTP ヘッダーで保護されたリモート MCP サーバーに OAuth を付け加えるプロキシです。</p>
<div class="card"><p>MCP クライアント（ChatGPT / Gemini / Claude Web など）に次のいずれかの URL を登録してください。</p>
<p><code>${esc(origin)}/mcp</code><br><code>${esc(origin)}/mcp/&lt;任意のラベル&gt;</code></p>
<p class="hint">ラベルは接続を区別するための名前で、接続先の選択には使われません。接続先 URL と認証ヘッダーは、OAuth の認可画面で入力します。</p></div>`,
  );
}

export interface ConsentView {
  tx: string;
  action: string;
  resource: string;
  clientId: string;
  clientName: string | null;
  verified: boolean;
  redirectUri: string;
  /** Show the admin secret field (secret mode, not yet authenticated in this transaction). */
  askSecret: boolean;
  /** Show the upstream fields and Authorize; otherwise only the client verification step. */
  askUpstream: boolean;
  error?: string;
}

const field = (name: string, label: string, type = 'text', hint = '', extra = '') =>
  `<label for="${name}">${label}</label><input id="${name}" name="${name}" type="${type}" autocomplete="off" spellcheck="false" autocapitalize="off" ${extra}>${hint ? `<p class="hint">${hint}</p>` : ''}`;

export function consentPage(v: ConsentView): Response {
  const host = new URL(v.redirectUri).host;
  const headerRows = [1, 2, 3, 4]
    .map((i) => `<div class="row"><input name="h${i}_name" placeholder="ヘッダー名 (例 x-api-key)" autocomplete="off" spellcheck="false" aria-label="ヘッダー名 ${i}"><input name="h${i}_value" type="password" placeholder="値" autocomplete="off" aria-label="ヘッダー値 ${i}"></div>`)
    .join('');
  const body = `
<h1>MCP 接続の認可</h1>
${v.error ? `<p class="err" role="alert">${esc(v.error)}</p>` : ''}
<div class="card">
  <p>認可後のリダイレクト先</p>
  <p class="host">${esc(host)}${v.verified ? '' : '<span class="badge warn">未検証</span>'}</p>
  <dl>
    <dt>リダイレクト URI</dt><dd><code>${esc(v.redirectUri)}</code></dd>
    <dt>クライアント ID</dt><dd><code>${esc(v.clientId)}</code>${v.verified ? '<span class="badge">検証済み</span>' : '<span class="badge warn">未検証</span>'}</dd>
    ${v.clientName ? `<dt>名前</dt><dd>${esc(v.clientName)}<span class="badge">自己申告</span></dd>` : ''}
    <dt>MCP URL</dt><dd><code>${esc(v.resource)}</code></dd>
    <dt>権限</dt><dd><code>mcp:access</code></dd>
  </dl>
</div>
<form method="post" action="${esc(v.action)}">
<input type="hidden" name="tx" value="${esc(v.tx)}">
${v.askSecret ? field('admin_secret', '管理用シークレット', 'password', 'このプロキシのデプロイ時に設定した ADMIN_SECRET。', 'required') : ''}
${
  v.askUpstream
    ? `<div class="card warn"><p>入力した接続先 URL と認証情報は、暗号化したうえでこのクライアントが保持するトークンに入ります。このクライアントの AI は上流 MCP サーバーの権限を使えるようになります。上流には必要最小限の権限の認証情報を設定してください。</p></div>
<h2>接続先</h2>
${field('upstream_url', '上流 MCP サーバー URL', 'url', 'https:// のみ。ポート 443 のみ。', 'required placeholder="https://mcp.example.com/mcp"')}
<h2>上流の認証（必要なものだけ・併用可）</h2>
${field('bearer_token', 'Bearer トークン', 'password', 'Authorization: Bearer &lt;token&gt; として送信します。')}
<div class="row"><div>${field('basic_user', 'Basic ユーザー名')}</div><div>${field('basic_pass', 'Basic パスワード', 'password')}</div></div>
<div class="row"><div>${field('cf_client_id', 'CF-Access-Client-Id', 'password')}</div><div>${field('cf_client_secret', 'CF-Access-Client-Secret', 'password')}</div></div>
<label>カスタムヘッダー（API キーなど）</label>${headerRows}
<p class="hint">Host・Cookie・Content-Type・Mcp-* などの制御用ヘッダーは指定できません。</p>`
    : `<p>このクライアントのメタデータ文書は、管理者の認証後に取得して検証します。検証済みのリダイレクト先を確認してから、接続先を入力してください。</p>`
}
<div class="actions">
  <button class="primary" type="submit" name="action" value="${v.askUpstream ? 'authorize' : 'verify'}">${v.askUpstream ? '認可する' : 'クライアントを検証'}</button>
  <button type="submit" name="action" value="cancel" formnovalidate>キャンセル</button>
</div>
</form>`;
  return htmlPage('MCP 接続の認可', body, 200, v.verified ? [new URL(v.redirectUri).origin] : []);
}
