"""Append-only audit log in SQLite. Every call, allowed or denied."""
import hashlib
import json
import sqlite3
import time

SCHEMA = """CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, run_id TEXT, agent TEXT, user TEXT, tool TEXT,
  args_json TEXT, args_hash TEXT, scopes TEXT, decision TEXT, stage TEXT, reason TEXT,
  policies TEXT, latency_ms REAL, policy_hash TEXT, result_preview TEXT)"""

COLS = ["id", "ts", "run_id", "agent", "user", "tool", "args_json", "args_hash", "scopes", "decision", "stage",
        "reason", "policies", "latency_ms", "policy_hash", "result_preview"]


class Audit:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute(SCHEMA)
        self.db.commit()

    def record(self, **e) -> int:
        args_json = json.dumps(e.get("args") or {}, sort_keys=True)
        cur = self.db.execute(
            "INSERT INTO audit (ts, run_id, agent, user, tool, args_json, args_hash, scopes, decision, stage, reason, policies, latency_ms, policy_hash, result_preview) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), e.get("run_id"), e.get("agent"), e.get("user"), e.get("tool"), args_json,
             hashlib.sha256(args_json.encode()).hexdigest()[:16], " ".join(sorted(e.get("scopes") or [])),
             e["decision"], e["stage"], e["reason"], ",".join(e.get("policies") or []), round(e.get("latency_ms", 0), 2),
             e.get("policy_hash"), (e.get("result_preview") or "")[:200]))
        self.db.commit()
        return cur.lastrowid

    def query(self, limit: int = 200, **filters) -> list[dict]:
        where, vals = [], []
        for k in ("agent", "user", "tool", "decision", "stage", "run_id"):
            if filters.get(k):
                where.append(f"{k} = ?")
                vals.append(filters[k])
        sql = "SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"
        return [dict(zip(COLS, row)) for row in self.db.execute(sql, (*vals, limit))]

    def get(self, entry_id: int) -> dict | None:
        row = self.db.execute("SELECT * FROM audit WHERE id = ?", (entry_id,)).fetchone()
        return dict(zip(COLS, row)) if row else None
