import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';

/** Opens the state database shared by the audit log and the pin store. */
export function openState(stateDir: string): Database.Database {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const file = path.join(stateDir, 'gateway.db');
  const db = new Database(file);
  fs.chmodSync(file, 0o600);
  db.pragma('journal_mode = WAL');
  db.pragma('busy_timeout = 5000');
  return db;
}
