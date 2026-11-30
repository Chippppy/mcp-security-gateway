import type Database from 'better-sqlite3';
import { SECRET_PATTERNS } from '../policy/secrets';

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

/** Replaces values under sensitive keys, and anything shaped like a credential. */
export function redact(value: unknown, keys: string[]): unknown {
  const sensitive = new Set(keys.map(k => k.toLowerCase()));
  const text = (s: string) =>
    SECRET_PATTERNS.reduce((out, p) => out.replace(new RegExp(p.source, 'g'), '[REDACTED]'), s);
  return JSON.parse(
    JSON.stringify(value, (key, item) => {
      if (sensitive.has(key.toLowerCase())) return '[REDACTED]';
      return typeof item === 'string' ? text(item) : item;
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
      .run(Date.now(), event.serverId, event.method, event.tool ?? null, args, event.decision, event.reason ?? null);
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
