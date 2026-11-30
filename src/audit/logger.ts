import type Database from 'better-sqlite3';
import { containsSecret } from '../policy/secrets';

export type Decision = 'allow' | 'deny' | 'flag';

export interface AuditEvent {
  serverId: string;
  method: string;
  tool?: string;
  args?: unknown;
  decision: Decision;
  reason?: string;
}

export interface AuditRow {
  timestamp: number;
  serverId: string;
  method: string;
  tool: string | null;
  args: string | null;
  decision: Decision;
  reason: string | null;
}

const MAX_LOGGED_ARGUMENTS = 16384;

/**
 * Replaces values under sensitive keys, and any key or string that contains something
 * shaped like a credential. The whole string goes: a pattern may only match its start,
 * as with the header of a private key.
 */
export function redact(value: unknown, keys: string[]): unknown {
  const sensitive = new Set(keys.map(k => k.toLowerCase()));
  return JSON.parse(
    JSON.stringify(value, (key, item) => {
      if (sensitive.has(key.toLowerCase())) return '[REDACTED]';
      if (typeof item === 'string') return containsSecret(item) ? '[REDACTED]' : item;
      if (typeof item !== 'object' || item === null || Array.isArray(item)) return item;
      return Object.fromEntries(
        Object.entries(item).map(([name, v], i) => [containsSecret(name) ? `[REDACTED KEY ${i}]` : name, v]),
      );
    }) ?? 'null',
  );
}

export class AuditLogger {
  constructor(
    private db: Database.Database,
    private redactKeys: string[] = [],
  ) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp INTEGER NOT NULL,
        server_id TEXT NOT NULL,
        method TEXT NOT NULL,
        tool TEXT,
        args TEXT,
        decision TEXT NOT NULL,
        reason TEXT
      )
    `);
  }

  redact(value: unknown) {
    return redact(value, this.redactKeys);
  }

  log(event: AuditEvent) {
    let args: string | null = null;
    if (event.args !== undefined) {
      args = JSON.stringify(this.redact(event.args));
      if (args.length > MAX_LOGGED_ARGUMENTS) args = `${args.slice(0, MAX_LOGGED_ARGUMENTS)}...[truncated]`;
    }
    this.db
      .prepare(
        `INSERT INTO audit (timestamp, server_id, method, tool, args, decision, reason)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        Date.now(),
        event.serverId,
        event.method,
        // Names and reasons can quote text chosen by either side.
        event.tool === undefined ? null : (this.redact(event.tool) as string),
        args,
        event.decision,
        event.reason === undefined ? null : (this.redact(event.reason) as string),
      );
  }

  /** Newest first. */
  query(limit = 100, decision?: Decision): AuditRow[] {
    return this.db
      .prepare(
        `SELECT timestamp, server_id AS serverId, method, tool, args, decision, reason FROM audit
         WHERE ? IS NULL OR decision = ? ORDER BY id DESC LIMIT ?`,
      )
      .all(decision ?? null, decision ?? null, limit) as AuditRow[];
  }
}
