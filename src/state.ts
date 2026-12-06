import { DurableObject } from 'cloudflare:workers';
import type { Env } from './config';

/**
 * OAuth control-plane state. One SQLite-backed instance ("global") serialises every operation, so
 * each method below is a single synchronous transaction: no read-check-write spans an await.
 * Nothing here holds an upstream URL, an upstream credential, a token or a code in plaintext:
 * only keyed digests, ids, expiries and, until the code is consumed or expires, a code payload
 * encrypted under a key derived from TOKEN_KEY and the code itself.
 *
 * Deletion is logical first: expired rows are ignored at once and removed by an alarm scheduled for
 * the next short deadline (codes, transactions) or within an hour (registrations, grants). Deleted
 * rows can still exist in Durable Object point-in-time recovery for up to 30 days.
 */

const HOUR_MS = 3600_000;
export interface PendingLimits {
  /** Unapproved (anonymous) registrations across all issuers. */
  maxPending: number;
  /** Unapproved registrations per source bucket (keyed digest of the client IP or IPv6 /64). */
  perSource: number;
}

export class OAuthState extends DurableObject<Env> {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, record TEXT NOT NULL, secret_hash TEXT, expires_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS txs (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS codes (idx TEXT PRIMARY KEY, grant_id TEXT NOT NULL, client_id TEXT NOT NULL, payload TEXT, expires_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, client_id TEXT NOT NULL, status TEXT NOT NULL, gen INTEGER NOT NULL,
        refresh_hash TEXT, refresh_exp INTEGER NOT NULL, grant_exp INTEGER NOT NULL);
    `);
    // v1 → v2 columns. Existing registrations count as approved; existing codes lack a binding and simply expire.
    this.addColumn('clients', 'status', "TEXT NOT NULL DEFAULT 'approved'");
    this.addColumn('clients', 'source', 'TEXT');
    this.addColumn('clients', 'created_at', 'INTEGER NOT NULL DEFAULT 0');
    this.addColumn('codes', 'bind', 'TEXT');
  }

  private addColumn(table: string, column: string, type: string): void {
    const cols = this.sql.exec<{ name: string }>(`PRAGMA table_info(${table})`).toArray().map((r) => r.name);
    if (!cols.includes(column)) this.sql.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`);
  }

  /** Moves the alarm earlier if `atMs` is sooner than the one already set. */
  private async wakeBy(atMs: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (current === null || current > atMs) await this.ctx.storage.setAlarm(atMs);
  }

  private one<T extends Record<string, SqlStorageValue>>(query: string, ...args: SqlStorageValue[]): T | null {
    return (this.sql.exec<T>(query, ...args).toArray()[0] as T | undefined) ?? null;
  }

  /**
   * Anonymous registration with bounded, fair admission. Approved registrations are never touched.
   * A source over its quota loses its own oldest pending registration; when the global pending pool
   * is full, the oldest pending registration of the busiest source goes. Registration never fails,
   * and one source cannot push out everyone else's pending registrations.
   */
  async registerClient(id: string, record: string, secretHash: string | null, expiresAt: number, now: number, source: string, limits: PendingLimits): Promise<number> {
    const evicted = this.ctx.storage.transactionSync(() => {
      this.sql.exec('DELETE FROM clients WHERE expires_at <= ?', now);
      let n = 0;
      const mine = this.one<{ n: number }>("SELECT COUNT(*) AS n FROM clients WHERE status = 'pending' AND source = ?", source)!.n;
      if (mine >= limits.perSource) {
        n += this.evictOldestPending('source = ?', source, mine - limits.perSource + 1);
      }
      const all = this.one<{ n: number }>("SELECT COUNT(*) AS n FROM clients WHERE status = 'pending'")!.n;
      if (all >= limits.maxPending) {
        const busiest = this.one<{ source: string }>(
          "SELECT source FROM clients WHERE status = 'pending' GROUP BY source ORDER BY COUNT(*) DESC, MIN(created_at) ASC LIMIT 1");
        if (busiest) n += this.evictOldestPending('source = ?', busiest.source, all - limits.maxPending + 1);
      }
      this.sql.exec(
        "INSERT INTO clients (id, record, secret_hash, expires_at, status, source, created_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)",
        id, record, secretHash, expiresAt, source, now);
      return n;
    });
    await this.wakeBy(Date.now() + HOUR_MS);
    return evicted;
  }

  private evictOldestPending(where: string, arg: SqlStorageValue, count: number): number {
    const ids = this.sql.exec<{ id: string }>(
      `SELECT id FROM clients WHERE status = 'pending' AND ${where} ORDER BY created_at ASC, id ASC LIMIT ?`, arg, count).toArray();
    for (const r of ids) this.sql.exec("DELETE FROM clients WHERE id = ? AND status = 'pending'", r.id);
    return ids.length;
  }

  getClient(id: string, now: number): { record: string; secretHash: string | null } | null {
    const row = this.one<{ record: string; secret_hash: string | null }>('SELECT record, secret_hash FROM clients WHERE id = ? AND expires_at > ?', id, now);
    return row && { record: row.record, secretHash: row.secret_hash };
  }

  /**
   * Reserves the consent transaction (one code per transaction) and stores the encrypted code payload
   * with its context binding. An admin-approved DCR registration leaves the anonymous pool and is kept
   * at least until the code expires, so expiry cannot race the exchange.
   */
  async issueCode(
    txId: string, txExp: number, idx: string, bind: string, grantId: string, clientId: string, payload: string, codeExp: number, now: number, dcr: boolean,
  ): Promise<boolean> {
    const ok = this.ctx.storage.transactionSync(() => {
      if (this.one('SELECT 1 AS x FROM txs WHERE id = ?', txId)) return false;
      if (dcr && !this.one('SELECT 1 AS x FROM clients WHERE id = ? AND expires_at > ?', clientId, now)) return false;
      this.sql.exec('INSERT INTO txs (id, expires_at) VALUES (?, ?)', txId, Math.max(txExp, now + 1));
      this.sql.exec('INSERT INTO codes (idx, grant_id, client_id, payload, expires_at, bind) VALUES (?, ?, ?, ?, ?, ?)', idx, grantId, clientId, payload, codeExp, bind);
      if (dcr) this.sql.exec("UPDATE clients SET status = 'approved', expires_at = MAX(expires_at, ?) WHERE id = ?", codeExp, clientId);
      return true;
    });
    if (ok) await this.wakeBy((codeExp + 1) * 1000);
    return ok;
  }

  getCode(idx: string, now: number): { payload: string | null; clientId: string; bind: string | null } | null {
    const row = this.one<{ payload: string | null; client_id: string; bind: string | null }>(
      'SELECT payload, client_id, bind FROM codes WHERE idx = ? AND expires_at > ?', idx, now);
    return row && { payload: row.payload, clientId: row.client_id, bind: row.bind };
  }

  /**
   * Single-use code consumption. Nothing happens unless the presenter matches the original context
   * (issuer, client, redirect URI and PKCE, as one keyed digest). The first matching caller turns the
   * code into a tombstone and creates the grant; a later matching presentation revokes that grant
   * (RFC 6749 §4.1.2). The tombstone lives until the code's original expiry.
   */
  consumeCode(
    idx: string,
    clientId: string,
    bind: string,
    now: number,
    grant: { id: string; refreshHash: string | null; refreshExp: number; grantExp: number } | null,
    extendClientUntil: number | null,
  ): 'ok' | 'replay' | 'invalid' {
    return this.ctx.storage.transactionSync(() => {
      const row = this.one<{ payload: string | null; client_id: string; grant_id: string; bind: string | null }>(
        'SELECT payload, client_id, grant_id, bind FROM codes WHERE idx = ? AND expires_at > ?', idx, now);
      if (!row || row.client_id !== clientId || row.bind === null || row.bind !== bind) return 'invalid';
      if (row.payload === null) {
        this.sql.exec("UPDATE grants SET status = 'revoked', refresh_hash = NULL WHERE id = ?", row.grant_id);
        return 'replay';
      }
      if (!grant || grant.id !== row.grant_id) return 'invalid';
      // A registration in use must outlive its grant so refresh keeps working.
      if (extendClientUntil !== null) {
        if (!this.one('SELECT 1 AS x FROM clients WHERE id = ?', clientId)) return 'invalid';
        this.sql.exec("UPDATE clients SET status = 'approved', expires_at = MAX(expires_at, ?) WHERE id = ?", extendClientUntil, clientId);
      }
      this.sql.exec('UPDATE codes SET payload = NULL WHERE idx = ?', idx);
      this.sql.exec(
        "INSERT INTO grants (id, client_id, status, gen, refresh_hash, refresh_exp, grant_exp) VALUES (?, ?, 'active', 1, ?, ?, ?)",
        grant.id, clientId, grant.refreshHash, grant.refreshExp, grant.grantExp);
      return 'ok';
    });
  }

  /**
   * Refresh-token compare-and-swap. `next` is the rotated token's digest; null keeps the token
   * (non-rotating confidential client). An authentic but superseded generation is a replay and
   * revokes the whole family.
   */
  refresh(grantId: string, clientId: string, presentedHash: string, gen: number, next: string | null, refreshExp: number, now: number): 'ok' | 'replay' | 'invalid' {
    return this.ctx.storage.transactionSync(() => {
      const g = this.one<{ client_id: string; status: string; gen: number; refresh_hash: string | null; refresh_exp: number; grant_exp: number }>(
        'SELECT client_id, status, gen, refresh_hash, refresh_exp, grant_exp FROM grants WHERE id = ?', grantId);
      if (!g || g.client_id !== clientId || g.status !== 'active' || g.grant_exp <= now || g.refresh_exp <= now) return 'invalid';
      if (gen === g.gen && presentedHash === g.refresh_hash) {
        const exp = Math.min(refreshExp, g.grant_exp);
        if (next === null) this.sql.exec('UPDATE grants SET refresh_exp = ? WHERE id = ?', exp, grantId);
        else this.sql.exec('UPDATE grants SET gen = gen + 1, refresh_hash = ?, refresh_exp = ? WHERE id = ?', next, exp, grantId);
        return 'ok';
      }
      if (gen < g.gen) {
        this.sql.exec("UPDATE grants SET status = 'revoked', refresh_hash = NULL WHERE id = ?", grantId);
        return 'replay';
      }
      return 'invalid';
    });
  }

  revokeGrant(grantId: string, clientId: string): void {
    this.sql.exec("UPDATE grants SET status = 'revoked', refresh_hash = NULL WHERE id = ? AND client_id = ?", grantId, clientId);
  }

  /** Garbage collection, then the next wake-up: the earliest code/transaction deadline, at most an hour away. */
  override async alarm(): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.transactionSync(() => {
      this.sql.exec('DELETE FROM clients WHERE expires_at <= ?', now);
      this.sql.exec('DELETE FROM txs WHERE expires_at <= ?', now);
      this.sql.exec('DELETE FROM codes WHERE expires_at <= ?', now);
      this.sql.exec("DELETE FROM grants WHERE grant_exp <= ? OR refresh_exp <= ? OR status = 'revoked'", now, now);
    });
    const next = this.one<{ t: number | null }>('SELECT MIN(t) AS t FROM (SELECT MIN(expires_at) AS t FROM codes UNION ALL SELECT MIN(expires_at) FROM txs)')!.t;
    const left = this.one<{ n: number }>('SELECT (SELECT COUNT(*) FROM clients) + (SELECT COUNT(*) FROM grants) AS n')!.n;
    const at = Math.min(next !== null ? (next + 1) * 1000 : Infinity, left > 0 ? Date.now() + HOUR_MS : Infinity);
    if (at !== Infinity) await this.ctx.storage.setAlarm(Math.max(at, Date.now() + 1000));
  }
}

export function stateStub(env: Env): DurableObjectStub<OAuthState> {
  return env.OAUTH_STATE.get(env.OAUTH_STATE.idFromName('global'));
}
