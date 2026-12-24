-- REIGN_OS v4.0 Cloudflare D1 Schema
-- CloudflareのD1コンソール（Consoleタブ）にコピペして1回だけ実行してください

CREATE TABLE IF NOT EXISTS reign_store (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reign_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
);

INSERT OR IGNORE INTO reign_meta (id, version, updated_at, updated_by)
VALUES (1, 1, datetime('now'), 'system');
