/**
 * User-facing strings for HTML pages. Protocol errors (OAuth / JSON) stay in English with their
 * standard identifiers. `{name}` placeholders are filled by `t()`; values are escaped by the caller.
 * Pages are English only: Accept-Language and ?lang= do not select another language.
 */

const en = {
  'experimental': 'Not verified with real clients yet.',

  'home.title': 'MCP Auth Proxy',
  'home.url': 'MCP server URL',
  'home.labelsBody': '{example} is another connection. The extra part is only a name. If the client refuses it, use {root}.',
  'noauth.home': 'No admin password is set. Anyone with this URL can approve a connection.',
  'home.recoverBody': 'To reconnect, remove the connector and add it again.',
  'copy': 'Copy',
  'copied': 'Copied',

  'setup.title': 'Setup required',
  'setup.body': 'Fix these. Values are not shown.',
  'setup.how': 'npm run deploy creates TOKEN_KEY on the first deploy. Replacing it signs every client out.',
  'setup.gen': 'Generate TOKEN_KEY',
  'setup.genButton': 'Generate',

  'authorize.title': 'Authorize MCP connection',
  'cannot.title': 'Cannot authorize',
  'cancelled.title': 'Cancelled',
  'cancelled.body': 'Nothing was approved.',
  'continue.title': 'Returning to the application',
  'continue.body': 'If nothing happens, continue.',
  'continue.link': 'Continue',
  'restart': 'Start again from your MCP client.',

  'step.client': '1. Check the client',
  'client.returnTo': 'Returns to',
  'client.redirect': 'Redirect URI',
  'client.id': 'Client ID',
  'client.name': 'Name (self-declared)',
  'client.resource': 'MCP URL (resource)',
  'client.scope': 'Permission',
  'badge.dcr': 'Dynamic registration',
  'badge.cimdChecked': 'Metadata checked',
  'badge.cimdUnchecked': 'Not checked yet',
  'note.dcr': 'Anyone can register. Check the host.',
  'progress.step1': 'Step 1 of 2',
  'progress.step2': 'Step 2 of 2',
  'note.cimdChecked': 'Listed at that URL. That does not prove who runs it.',

  'admin.label': 'Admin secret',
  'noauth.consent': 'This proxy has no admin password. Approve only a connection you started.',
  'verify.button': 'Sign in and check client',
  'verify.buttonCheck': 'Check client and continue',
  'verify.busy': 'Checking…',

  'step.upstream': '2. Upstream MCP server',
  'upstream.label': 'Upstream MCP server URL',
  'upstream.hint': 'https, public host, port 443.',

  'step.auth': '3. Upstream authentication',
  'auth.none': 'No authentication header',
  'auth.bearer': 'Bearer token',
  'auth.basic': 'Basic (user name and password)',
  'auth.user': 'User name',
  'auth.pass': 'Password',
  'auth.extra': 'Additional headers',
  'auth.cf': 'Cloudflare Access service token',
  'auth.custom': 'Custom header',
  'auth.more': 'More headers',
  'auth.headerName': 'Header name',
  'auth.headerValue': 'Header value',
  'auth.limits': '8 headers max. Host, Cookie, and forwarding headers are refused.',
  'show': 'Show',
  'hide': 'Hide',

  'authorize.button': 'Authorize',
  'authorize.busy': 'Authorizing…',
  'cancel.button': 'Cancel',

  'err.summary': 'Please fix the following:',
  'err.secretsCleared': 'The URL, header names and every secret value were cleared. Enter them again.',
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

export function t(key: Msg, vars: Record<string, string> = {}): string {
  return en[key].replace(/\{(\w+)\}/g, (m, k: string) => vars[k] ?? m);
}
