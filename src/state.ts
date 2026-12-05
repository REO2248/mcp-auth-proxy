import { DurableObject } from 'cloudflare:workers';
import type { Env } from './config';

/**
 * OAuth control-plane state. One SQLite-backed instance ("global") serialises every operation, so
 * each method below is a single synchronous transaction: no read-check-write spans an await.
 * Nothing here holds an upstream URL, an upstream credential, a token or a code in plaintext:
 * only HMAC/SHA-256 digests, ids, expiries and, for at most TTL.code seconds, a code payload
 * encrypted under a key derived from TOKEN_KEY and the code itself.
 */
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
  }

  private async scheduleGc(): Promise<void> {
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + 3600_000);
  }

  private one<T extends Record<string, SqlStorageValue>>(query: string, ...args: SqlStorageValue[]): T | null {
    return (this.sql.exec<T>(query, ...args).toArray()[0] as T | undefined) ?? null;
  }

  async registerClient(id: string, record: string, secretHash: string | null, expiresAt: number, now: number, max: number): Promise<boolean> {
    const ok = this.ctx.storage.transactionSync(() => {
      this.sql.exec('DELETE FROM clients WHERE expires_at <= ?', now);
      const n = this.one<{ n: number }>('SELECT COUNT(*) AS n FROM clients')!.n;
      if (n >= max) return false;
      this.sql.exec('INSERT INTO clients (id, record, secret_hash, expires_at) VALUES (?, ?, ?, ?)', id, record, secretHash, expiresAt);
      return true;
    });
    if (ok) await this.scheduleGc();
    return ok;
  }

  getClient(id: string, now: number): { record: string; secretHash: string | null } | null {
    const row = this.one<{ record: string; secret_hash: string | null }>('SELECT record, secret_hash FROM clients WHERE id = ? AND expires_at > ?', id, now);
    return row && { record: row.record, secretHash: row.secret_hash };
  }

  /** Reserves the consent transaction (one code per transaction) and stores the encrypted code payload. */
  async issueCode(txId: string, txExp: number, idx: string, grantId: string, clientId: string, payload: string, codeExp: number, now: number): Promise<boolean> {
    const ok = this.ctx.storage.transactionSync(() => {
      if (this.one('SELECT 1 AS x FROM txs WHERE id = ?', txId)) return false;
      this.sql.exec('INSERT INTO txs (id, expires_at) VALUES (?, ?)', txId, Math.max(txExp, now + 1));
      this.sql.exec('INSERT INTO codes (idx, grant_id, client_id, payload, expires_at) VALUES (?, ?, ?, ?, ?)', idx, grantId, clientId, payload, codeExp);
      return true;
    });
    if (ok) await this.scheduleGc();
    return ok;
  }

  getCode(idx: string, now: number): { payload: string | null; clientId: string } | null {
    const row = this.one<{ payload: string | null; client_id: string }>('SELECT payload, client_id FROM codes WHERE idx = ? AND expires_at > ?', idx, now);
    return row && { payload: row.payload, clientId: row.client_id };
  }

  /**
   * Single-use code consumption. The first caller turns the code into a tombstone and creates the
   * grant; any later presentation of the same code by the same client revokes that grant
   * (RFC 6749 §4.1.2). A different client cannot touch it.
   */
  consumeCode(
    idx: string,
    clientId: string,
    now: number,
    grant: { id: string; refreshHash: string | null; refreshExp: number; grantExp: number } | null,
    extendClientUntil: number | null,
  ): 'ok' | 'replay' | 'invalid' {
    return this.ctx.storage.transactionSync(() => {
      const row = this.one<{ payload: string | null; client_id: string; grant_id: string }>(
        'SELECT payload, client_id, grant_id FROM codes WHERE idx = ? AND expires_at > ?', idx, now);
      if (!row || row.client_id !== clientId) return 'invalid';
      if (row.payload === null) {
        this.sql.exec("UPDATE grants SET status = 'revoked', refresh_hash = NULL WHERE id = ?", row.grant_id);
        return 'replay';
      }
      if (!grant || grant.id !== row.grant_id) return 'invalid';
      this.sql.exec('UPDATE codes SET payload = NULL WHERE idx = ?', idx);
      this.sql.exec(
        "INSERT INTO grants (id, client_id, status, gen, refresh_hash, refresh_exp, grant_exp) VALUES (?, ?, 'active', 1, ?, ?, ?)",
        grant.id, clientId, grant.refreshHash, grant.refreshExp, grant.grantExp);
      // A registration in use must outlive its grant so refresh keeps working.
      if (extendClientUntil !== null) {
        this.sql.exec('UPDATE clients SET expires_at = MAX(expires_at, ?) WHERE id = ?', extendClientUntil, clientId);
      }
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

  /** Garbage collection. Revoked and expired grants are deleted: a missing grant is never recreated. */
  override async alarm(): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.transactionSync(() => {
      this.sql.exec('DELETE FROM clients WHERE expires_at <= ?', now);
      this.sql.exec('DELETE FROM txs WHERE expires_at <= ?', now);
      this.sql.exec('DELETE FROM codes WHERE expires_at <= ?', now);
      this.sql.exec("DELETE FROM grants WHERE grant_exp <= ? OR refresh_exp <= ? OR status = 'revoked'", now, now);
    });
    const left = this.one<{ n: number }>(
      'SELECT (SELECT COUNT(*) FROM clients) + (SELECT COUNT(*) FROM txs) + (SELECT COUNT(*) FROM codes) + (SELECT COUNT(*) FROM grants) AS n')!.n;
    if (left > 0) await this.ctx.storage.setAlarm(Date.now() + 3600_000);
  }
}

export function stateStub(env: Env): DurableObjectStub<OAuthState> {
  return env.OAUTH_STATE.get(env.OAUTH_STATE.idFromName('global'));
}
