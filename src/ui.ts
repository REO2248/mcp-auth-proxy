import { randomToken } from './crypto';
import { type Msg, t } from './i18n';

export function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

const CSS = `
:root{color-scheme:light dark;--fg:#1c1c1c;--muted:#555;--bg:#fafafa;--line:#c8c8c8;--fill:#fff;--btn:#1c1c1c;--onbtn:#fafafa;--err:#9f1d1d;--focus:#1c1c1c}
@media (prefers-color-scheme:dark){:root{--fg:#eee;--muted:#aaa;--bg:#1b1b1b;--line:#555;--fill:#242424;--btn:#eee;--onbtn:#1b1b1b;--err:#ff8d8d;--focus:#eee}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.45 ui-sans-serif,system-ui,sans-serif}
main{max-width:36rem;margin:0 auto;padding:1.75rem 1rem 3rem}h1{font-size:1.35rem;font-weight:650;margin:0 0 .75rem}h2,legend{font-size:1rem;font-weight:650;margin:0 0 .4rem;padding:0}
p{margin:.55rem 0}fieldset{border:1px solid var(--line);padding:.7rem .85rem .9rem;margin:1.1rem 0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.2rem .75rem;margin:.4rem 0 0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.host{font:1.05rem/1.4 ui-monospace,monospace;overflow-wrap:anywhere}.muted{color:var(--muted);font:inherit}
.warn{border-left:3px solid var(--fg);padding-left:.6rem}.ferr,.err{color:var(--err)}.ferr{margin:.25rem 0 0}
.summary{border-left:3px solid var(--err);padding:0 .2rem 0 .7rem;margin:1rem 0}.summary a{color:var(--err)}
label,.lbl{display:block;margin:.75rem 0 .2rem}label.choice{display:flex;gap:.5rem;align-items:center;margin:.35rem 0;font-weight:400}
.choice input{width:1.1rem;height:1.1rem;margin:0}
input[type=text],input[type=password],input[type=url]{width:100%;min-height:44px;padding:.45rem .55rem;border:1px solid var(--line);border-radius:2px;background:var(--fill);color:var(--fg);font:inherit}
input[aria-invalid=true]{border-color:var(--err)}
.with-btn{display:flex;gap:.4rem;align-items:center}.with-btn input,.with-btn code{flex:1}
.row{display:grid;grid-template-columns:1fr 1.4fr;gap:.5rem}@media (max-width:520px){.row{grid-template-columns:1fr}dl{grid-template-columns:1fr}}
.hint{color:var(--muted);font-size:.92rem;margin:.35rem 0}
.actions{display:flex;gap:.6rem;flex-wrap:wrap;margin-top:1.25rem}
button{font:inherit;min-height:44px;padding:.4rem .85rem;border:1px solid var(--line);border-radius:2px;background:var(--fill);color:var(--fg);cursor:pointer}
button.primary{background:var(--btn);border-color:var(--btn);color:var(--onbtn)}button.small{padding:.3rem .6rem}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}code{font-size:.95em;overflow-wrap:anywhere}
details summary{cursor:pointer;margin:.6rem 0 .2rem}
form:has(#auth_none:checked) .f-bearer,form:has(#auth_none:checked) .f-basic,form:has(#auth_bearer:checked) .f-basic,form:has(#auth_basic:checked) .f-bearer,form:has(#cf_access:not(:checked)) .f-cf{display:none}
@media (forced-colors:active){.summary,button,fieldset,.warn{border-color:CanvasText}}
`;

// Progressive enhancement only: reveal/copy/generate buttons and double-submit protection.
const SCRIPT = `
for(const b of document.querySelectorAll('[data-reveal]')){const i=document.getElementById(b.dataset.reveal);b.hidden=false;b.addEventListener('click',()=>{const s=i.type==='password';i.type=s?'text':'password';b.setAttribute('aria-pressed',String(s));b.textContent=s?b.dataset.hide:b.dataset.show;});}
const sum=document.querySelector('.summary');if(sum)sum.focus();
const say=(m)=>{const l=document.getElementById('live');if(l)l.textContent=m;};
for(const b of document.querySelectorAll('[data-copy]')){b.hidden=false;b.addEventListener('click',async()=>{const v=document.getElementById(b.dataset.copy).textContent;try{await navigator.clipboard.writeText(v);say(b.dataset.done);}catch(e){}});}
for(const b of document.querySelectorAll('[data-gen]')){b.hidden=false;b.addEventListener('click',()=>{const a=crypto.getRandomValues(new Uint8Array(32));let s='';for(const x of a)s+=String.fromCharCode(x);document.getElementById(b.dataset.gen).textContent=btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');});}
for(const f of document.querySelectorAll('form[data-once]')){f.addEventListener('submit',(e)=>{if(f.dataset.sent){e.preventDefault();return;}f.dataset.sent='1';const s=e.submitter;if(s&&s.dataset.busy){s.dataset.label=s.textContent;s.textContent=s.dataset.busy;s.setAttribute('aria-busy','true');}});
addEventListener('pageshow',()=>{delete f.dataset.sent;for(const s of f.querySelectorAll('[aria-busy]')){s.textContent=s.dataset.label;s.removeAttribute('aria-busy');}});}
`;

export interface PageOptions {
  status?: number;
  /** Origins a form submission may redirect to (Chrome applies form-action to the redirect after a POST). */
  formTargets?: string[];
  script?: boolean;
  headers?: Record<string, string>;
}

/** HTML response with a strict CSP: no external resources, nonce-bound inline style and script only. */
export function htmlPage(title: string, body: string, o: PageOptions = {}): Response {
  const nonce = randomToken(16);
  const script = o.script ? `<script nonce="${nonce}">${SCRIPT}</script>` : '';
  const doc = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>${esc(title)}</title><style nonce="${nonce}">${CSS}</style></head><body><main>${body}<p id="live" class="hint" role="status" aria-live="polite"></p></main>${script}</body></html>`;
  const formAction = ["'self'", ...(o.formTargets ?? [])].join(' ');
  const scriptSrc = o.script ? ` script-src 'nonce-${nonce}';` : '';
  return new Response(doc, {
    status: o.status ?? 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-language': 'en',
      // same-origin, not no-referrer: no-referrer makes browsers send `Origin: null` on our own form posts.
      'referrer-policy': 'same-origin',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'x-robots-tag': 'noindex, nofollow',
      'content-security-policy': `default-src 'none'; style-src 'nonce-${nonce}';${scriptSrc} form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
      ...o.headers,
    },
  });
}

export function messagePage(title: Msg, message: string, status: number, headers: Record<string, string> = {}): Response {
  return htmlPage(t(title), `<h1>${esc(t(title))}</h1><p>${esc(message)}</p>`, { status, headers });
}

const copyButton = (target: string) =>
  `<button type="button" class="small" data-copy="${target}" data-done="${esc(t('copied'))}" hidden>${esc(t('copy'))}</button>`;

export function homePage(origin: string, noAuth: boolean): Response {
  const root = `${origin}/mcp`;
  const L = (k: Msg, v: Record<string, string> = {}) => esc(t(k, v));
  const body = `<h1>${L('home.title')}</h1>
<p>${L('home.intro')}</p>
<div class="with-btn"><code id="mcp-url" class="host">${esc(root)}</code>${copyButton('mcp-url')}</div>
<p>${esc(t('home.labelsBody', { example: `${root}/work`, root }))}</p>
${noAuth ? `<p class="warn" role="note">${L('noauth.home')}</p>` : ''}
<p class="hint">${L('home.recoverBody')}</p>
<p class="hint">${L('experimental')}</p>`;
  return htmlPage(t('home.title'), body, { script: true });
}

/** Shown on `/` while secrets are missing or invalid. Names the settings, never their values. */
export function setupPage(problems: string[]): Response {
  const L = (k: Msg) => esc(t(k));
  const body = `<h1>${L('setup.title')}</h1>
<p>${L('setup.body')}</p><ul class="err">${problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul>
<p>${L('setup.how')}</p>
<h2>${L('setup.gen')}</h2>
<div class="with-btn"><code id="gen-out" class="host" aria-live="polite"></code></div>
<div class="actions"><button type="button" data-gen="gen-out" hidden>${L('setup.genButton')}</button>${copyButton('gen-out')}</div>
<p class="hint">${L('setup.genHint')}</p>`;
  return htmlPage(t('setup.title'), body, { status: 503, script: true });
}

export type AuthType = 'none' | 'bearer' | 'basic';
export const CUSTOM_ROWS = 5;

/** Values that are safe to show again after a failed submission. Secrets are never part of it. */
export interface Retained {
  authType: AuthType;
  cf: boolean;
}

export interface FieldError {
  field: string | null;
  message: string;
}

export interface ConsentView {
  tx: string;
  action: string;
  resource: string;
  clientId: string;
  clientName: string | null;
  kind: 'dcr' | 'cimd';
  /** DCR registration found, or CIMD document fetched and checked. */
  checked: boolean;
  redirectUri: string;
  askSecret: boolean;
  /** No admin password configured: show the public-proxy warning. */
  noAuth: boolean;
  askUpstream: boolean;
  errors?: FieldError[];
  retained?: Retained;
  status?: number;
}

export function consentPage(v: ConsentView): Response {
  const L = (k: Msg) => esc(t(k));
  const errs = v.errors ?? [];
  const errFor = (f: string) => errs.find((e) => e.field === f);
  const r: Retained = v.retained ?? { authType: 'none', cf: false };
  const redirect = new URL(v.redirectUri);

  const input = (name: string, label: string, type: 'text' | 'password' | 'url', opts: { hint?: string; value?: string; required?: boolean; ac?: string } = {}) => {
    const e = errFor(name);
    const row = /^(h\d)_/.exec(name)?.[1]; // custom header rows report one error for name and value
    const rowErr = row ? errFor(row) : undefined;
    const described = [opts.hint ? `${name}-hint` : '', e ? `${name}-err` : '', rowErr ? `${row}-err` : ''].filter(Boolean).join(' ');
    const reveal = type === 'password'
      ? `<button type="button" class="small" data-reveal="${name}" data-show="${L('show')}" data-hide="${L('hide')}" aria-pressed="false" aria-controls="${name}" hidden>${L('show')}</button>`
      : '';
    return `<label for="${name}">${esc(label)}</label><div class="with-btn"><input id="${name}" name="${name}" type="${type}" autocomplete="${opts.ac ?? 'off'}" spellcheck="false" autocapitalize="off"${opts.value ? ` value="${esc(opts.value)}"` : ''}${opts.required ? ' required' : ''}${e || rowErr ? ' aria-invalid="true"' : ''}${described ? ` aria-describedby="${described}"` : ''}>${reveal}</div>${opts.hint ? `<p class="hint" id="${name}-hint">${esc(opts.hint)}</p>` : ''}${e ? `<p class="ferr" id="${name}-err">${esc(e.message)}</p>` : ''}`;
  };
  const authErr = errFor('auth_none');
  const radio = (value: AuthType, label: Msg) =>
    `<label class="choice"><input type="radio" id="auth_${value}" name="auth_type" value="${value}"${r.authType === value ? ' checked' : ''}${authErr ? ' aria-invalid="true" aria-describedby="auth-err"' : ''}> ${L(label)}</label>`;
  const headerRow = (i: number) => {
    const e = errFor(`h${i}`);
    return `<div class="row"><div>${input(`h${i}_name`, `${t('auth.headerName')} ${i}`, 'text')}</div><div>${input(`h${i}_value`, `${t('auth.headerValue')} ${i}`, 'password')}</div></div>${e ? `<p class="ferr" id="h${i}-err">${esc(e.message)}</p>` : ''}`;
  };

  const badge = v.kind === 'dcr' ? 'badge.dcr' : v.checked ? 'badge.cimdChecked' : 'badge.cimdUnchecked';
  const note = v.kind === 'dcr' ? 'note.dcr' : v.checked ? 'note.cimdChecked' : 'note.cimdUnchecked';
  const progress = v.kind === 'cimd' ? `<p>${L(v.askUpstream ? 'progress.step2' : 'progress.step1')}</p>` : '';
  const summary = errs.length
    ? `<div class="summary" role="alert" tabindex="-1"><p class="err">${L('err.summary')}</p><ul>${errs
      .map((e) => (e.field ? `<li><a href="#${/^h\d$/.test(e.field) ? `${e.field}_name` : e.field}">${esc(e.message)}</a></li>` : `<li>${esc(e.message)}</li>`))
      .join('')}</ul>${v.askUpstream ? `<p>${L('err.secretsCleared')}</p>` : ''}</div>`
    : '';
  const upstream = v.askUpstream
    ? `<h2 id="s2">${L('step.upstream')}</h2>
${input('upstream_url', t('upstream.label'), 'url', { hint: t('upstream.hint'), required: true, ac: 'off' })}
<fieldset><legend>${L('step.auth')}</legend>
${radio('none', 'auth.none')}${radio('bearer', 'auth.bearer')}${radio('basic', 'auth.basic')}${authErr ? `<p class="ferr" id="auth-err">${esc(authErr.message)}</p>` : ''}
<div class="f-bearer">${input('bearer_token', t('auth.bearer'), 'password', { hint: t('auth.bearerHint') })}</div>
<div class="f-basic row"><div>${input('basic_user', t('auth.user'), 'text')}</div><div>${input('basic_pass', t('auth.pass'), 'password')}</div></div>
</fieldset>
<fieldset><legend>${L('auth.extra')}</legend>
<label class="choice"><input type="checkbox" id="cf_access" name="cf_access" value="1"${r.cf ? ' checked' : ''}> ${L('auth.cf')}</label>
<div class="f-cf row"><div>${input('cf_client_id', 'CF-Access-Client-Id', 'password')}</div><div>${input('cf_client_secret', 'CF-Access-Client-Secret', 'password')}</div></div>
<p class="lbl">${L('auth.custom')}</p>${headerRow(1)}
<details${errs.some((e) => /^h[2-9]$/.test(e.field ?? '')) ? ' open' : ''}><summary>${L('auth.more')}</summary>${Array.from({ length: CUSTOM_ROWS - 1 }, (_, i) => headerRow(i + 2)).join('')}</details>
<p class="hint">${L('auth.limits')}</p>
</fieldset>
<p class="hint">${L('review.body')}</p>`
    : '';

  const body = `<h1>${L('authorize.title')}</h1>
${summary}
${progress}
<h2 id="s1">${L('step.client')}</h2>
<p>${L('client.returnTo')} <strong class="host">${esc(redirect.host)}</strong> <span class="muted">(${L(badge)})</span></p>
<dl>
<dt>${L('client.redirect')}</dt><dd><code>${esc(v.redirectUri)}</code></dd>
<dt>${L('client.id')}</dt><dd><code>${esc(v.clientId)}</code></dd>
${v.clientName ? `<dt>${L('client.name')}</dt><dd>${esc(v.clientName)}</dd>` : ''}
<dt>${L('client.resource')}</dt><dd><code>${esc(v.resource)}</code></dd>
<dt>${L('client.scope')}</dt><dd><code>mcp:access</code></dd>
</dl><p class="hint">${L(note)}</p>
<form method="post" action="${esc(v.action)}" data-once>
<input type="hidden" name="tx" value="${esc(v.tx)}">
${v.noAuth ? `<p class="warn" role="note">${L('noauth.consent')}</p>` : ''}
${v.askSecret ? input('admin_secret', t('admin.label'), 'password', { hint: t('admin.hint'), required: true, ac: 'current-password' }) : ''}
${upstream}
<div class="actions">
<button class="primary" type="submit" name="action" value="${v.askUpstream ? 'authorize' : 'verify'}" data-busy="${L(v.askUpstream ? 'authorize.busy' : 'verify.busy')}">${L(v.askUpstream ? 'authorize.button' : v.askSecret ? 'verify.button' : 'verify.buttonCheck')}</button>
<button type="submit" name="action" value="cancel" formnovalidate>${L('cancel.button')}</button>
</div></form>`;
  // The callback origin may only become a form target once it is known to belong to the client.
  return htmlPage(t('authorize.title'), body, { status: v.status ?? (errs.length ? 400 : 200), script: true, formTargets: v.checked ? [redirect.origin] : [] });
}
