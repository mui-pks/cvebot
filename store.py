"""SQLite state: per-CVE record, mentions (for buzz), and alert history."""
import json
import sqlite3
import time

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
  id TEXT PRIMARY KEY, data TEXT NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS mention (
  cve TEXT NOT NULL, source TEXT NOT NULL, url TEXT, ts REAL NOT NULL,
  PRIMARY KEY (cve, source, url));
CREATE TABLE IF NOT EXISTS alert (
  key TEXT PRIMARY KEY, level INTEGER NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
"""


class Store:
    def __init__(self, path=None):
        self.db = sqlite3.connect(path or config.DB_PATH)
        self.db.executescript(SCHEMA)

    def get_cve(self, cve_id):
        row = self.db.execute("SELECT data FROM cve WHERE id=?", (cve_id,)).fetchone()
        return json.loads(row[0]) if row else {}

    def merge_cve(self, cve_id, **fields):
        """Merge non-None fields into the stored record and return it."""
        rec = self.get_cve(cve_id)
        for k, v in fields.items():
            if v in (None, "", [], {}):
                continue
            if isinstance(v, list):
                rec[k] = sorted(set(rec.get(k, [])) | set(v))
            else:
                rec[k] = v
        self.db.execute("REPLACE INTO cve VALUES (?,?,?)", (cve_id, json.dumps(rec), time.time()))
        self.db.commit()
        return rec

    def add_mention(self, cve_id, source, url=""):
        self.db.execute("INSERT OR IGNORE INTO mention VALUES (?,?,?,?)",
                        (cve_id, source, url, time.time()))
        self.db.commit()

    def mention_sources(self, cve_id, window_h=24):
        cutoff = time.time() - window_h * 3600
        rows = self.db.execute(
            "SELECT DISTINCT source FROM mention WHERE cve=? AND ts>?", (cve_id, cutoff)).fetchall()
        return sorted(r[0] for r in rows)

    def alert_level(self, key):
        row = self.db.execute("SELECT level FROM alert WHERE key=?", (key,)).fetchone()
        return row[0] if row else 0

    def set_alert_level(self, key, level):
        self.db.execute("REPLACE INTO alert VALUES (?,?,?)", (key, level, time.time()))
        self.db.commit()

    def kv_get(self, k, default=None):
        row = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return row[0] if row else default

    def kv_set(self, k, v):
        self.db.execute("REPLACE INTO kv VALUES (?,?)", (k, v))
        self.db.commit()
