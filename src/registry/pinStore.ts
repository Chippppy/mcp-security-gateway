import type Database from 'better-sqlite3';
import crypto from 'crypto';

/** JSON with sorted keys, so reordering a definition does not look like a change. */
export function canonical(value: unknown): string {
  return JSON.stringify(value, (_key, item) =>
    item && typeof item === 'object' && !Array.isArray(item)
      ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => (a < b ? -1 : 1)))
      : item,
  );
}

/** Covers the whole definition: title, annotations and output schema are model-visible too. */
export const hashDefinition = (definition: unknown) =>
  crypto.createHash('sha256').update(canonical(definition)).digest('hex');

export interface Pin {
  serverId: string;
  tool: string;
  hash: string | null;
  definition: string | null;
  approvedByUser: number;
  pendingHash: string | null;
  pendingDefinition: string | null;
}

export class PinStore {
  constructor(private db: Database.Database) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS pins (
        server_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        hash TEXT,
        definition TEXT,
        approved_by_user INTEGER NOT NULL DEFAULT 0,
        pending_hash TEXT,
        pending_definition TEXT,
        PRIMARY KEY (server_id, tool)
      )
    `);
  }

  private select = `SELECT server_id AS serverId, tool, hash, definition, approved_by_user AS approvedByUser,
    pending_hash AS pendingHash, pending_definition AS pendingDefinition FROM pins`;

  get(serverId: string, tool: string): Pin | undefined {
    return this.db.prepare(`${this.select} WHERE server_id = ? AND tool = ?`).get(serverId, tool) as Pin | undefined;
  }

  list(): Pin[] {
    return this.db.prepare(`${this.select} ORDER BY server_id, tool`).all() as Pin[];
  }

  /** Another server that already holds an approved tool with this name. */
  ownerElsewhere(serverId: string, tool: string): string | undefined {
    const row = this.db
      .prepare('SELECT server_id AS owner FROM pins WHERE tool = ? AND server_id != ? AND hash IS NOT NULL')
      .get(tool, serverId) as { owner: string } | undefined;
    return row?.owner;
  }

  /** Pins a definition on first use. Does nothing if the tool is already known. */
  pinFirstUse(serverId: string, tool: string, definition: unknown) {
    this.db
      .prepare(
        `INSERT INTO pins (server_id, tool, hash, definition) VALUES (?, ?, ?, ?)
         ON CONFLICT (server_id, tool) DO UPDATE SET
           hash = excluded.hash, definition = excluded.definition, pending_hash = NULL, pending_definition = NULL
         WHERE pins.hash IS NULL`,
      )
      .run(serverId, tool, hashDefinition(definition), canonical(definition));
  }

  /** Records a definition awaiting a decision from the user. */
  propose(serverId: string, tool: string, definition: unknown) {
    this.db
      .prepare(
        `INSERT INTO pins (server_id, tool, pending_hash, pending_definition) VALUES (?, ?, ?, ?)
         ON CONFLICT (server_id, tool) DO UPDATE SET
           pending_hash = excluded.pending_hash, pending_definition = excluded.pending_definition`,
      )
      .run(serverId, tool, hashDefinition(definition), canonical(definition));
  }

  /** Approves the pending definition, identified by the full hash of what was reviewed. */
  approve(serverId: string, tool: string, hash: string): boolean {
    // The condition is part of the update, so a definition proposed meanwhile is not approved instead.
    const result = this.db
      .prepare(
        `UPDATE pins SET hash = pending_hash, definition = pending_definition, approved_by_user = 1,
           pending_hash = NULL, pending_definition = NULL
         WHERE server_id = ? AND tool = ? AND pending_hash = ?`,
      )
      .run(serverId, tool, hash);
    return result.changes === 1;
  }
}
