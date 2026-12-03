"""SQLite store: organisations, their uploaded inventories and every assessment run.

Everything stays on the server that runs PQC-Compass. Report files for each run are
written under ``<data>/runs/<org-slug>/<run-id>/``.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
  id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL, assessment_date TEXT NOT NULL, source_name TEXT, input_format TEXT,
  inventory_text TEXT NOT NULL, summary_json TEXT NOT NULL, agility_json TEXT NOT NULL, uploaded_by TEXT);
CREATE INDEX IF NOT EXISTS runs_org ON runs(org_id, assessment_date);
"""


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "org"


class Store:
    def __init__(self, data_dir: str | Path):
        self.data = Path(data_dir)
        self.data.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data / "pqc-compass.db"
        with closing(self._conn()) as c:
            c.executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def run_dir(self, slug: str, run_id: int) -> Path:
        return self.data / "runs" / slugify(slug) / str(int(run_id))

    # -- orgs -------------------------------------------------------------------
    def get_or_create_org(self, name: str) -> dict:
        slug = slugify(name)
        with closing(self._conn()) as c, c:
            row = c.execute("SELECT * FROM orgs WHERE slug=?", (slug,)).fetchone()
            if row is None:
                c.execute("INSERT INTO orgs(slug,name,created_at) VALUES(?,?,?)", (slug, name, _now()))
                row = c.execute("SELECT * FROM orgs WHERE slug=?", (slug,)).fetchone()
            return dict(row)

    def org(self, slug: str) -> dict | None:
        with closing(self._conn()) as c:
            row = c.execute("SELECT * FROM orgs WHERE slug=?", (slug,)).fetchone()
            return dict(row) if row else None

    def orgs(self) -> list[dict]:
        with closing(self._conn()) as c:
            rows = c.execute("""SELECT o.*, COUNT(r.id) AS runs, MAX(r.id) AS latest_run FROM orgs o
                                LEFT JOIN runs r ON r.org_id=o.id GROUP BY o.id ORDER BY o.name""").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            latest = self.run(d["slug"], d["latest_run"]) if d["latest_run"] else None
            d["latest"] = latest
            out.append(d)
        return out

    # -- runs -------------------------------------------------------------------
    def add_run(self, org: dict, assessment_date: str, source_name: str, input_format: str, inventory_text: str,
                summary: dict, agility: dict, uploaded_by: str | None = None) -> int:
        with closing(self._conn()) as c, c:
            cur = c.execute("""INSERT INTO runs(org_id,created_at,assessment_date,source_name,input_format,inventory_text,
                               summary_json,agility_json,uploaded_by) VALUES(?,?,?,?,?,?,?,?,?)""",
                            (org["id"], _now(), assessment_date, source_name, input_format, inventory_text,
                             json.dumps(summary), json.dumps(agility, default=str), uploaded_by))
            return int(cur.lastrowid)

    def update_run_agility(self, run_id: int, agility: dict) -> None:
        with closing(self._conn()) as c, c:
            c.execute("UPDATE runs SET agility_json=? WHERE id=?", (json.dumps(agility, default=str), run_id))

    def run(self, slug: str, run_id: int) -> dict | None:
        with closing(self._conn()) as c:
            row = c.execute("""SELECT r.*, o.slug, o.name AS org_name FROM runs r JOIN orgs o ON o.id=r.org_id
                               WHERE o.slug=? AND r.id=?""", (slug, int(run_id))).fetchone()
        return _run(row) if row else None

    def runs(self, slug: str) -> list[dict]:
        with closing(self._conn()) as c:
            rows = c.execute("""SELECT r.*, o.slug, o.name AS org_name FROM runs r JOIN orgs o ON o.id=r.org_id
                                WHERE o.slug=? ORDER BY r.assessment_date, r.id""", (slug,)).fetchall()
        return [_run(r) for r in rows]

    def history(self, slug: str, upto_run: int | None = None) -> list[dict]:
        """One entry per assessment date (latest upload for that date wins), oldest first."""
        by_date: dict[str, dict] = {}
        for r in self.runs(slug):
            if upto_run is not None and r["id"] > upto_run:
                continue
            s, a = r["summary"], r["agility"]
            by_date[r["assessment_date"]] = {
                "assessment_date": r["assessment_date"], "run_id": r["id"],
                "readiness_pct": s["readiness_pct"], "risk_reduction_pct": s["risk_reduction_pct"],
                "assets_ready_pct": s["assets_ready_pct"], "total_risk_score": s["total_risk_score"],
                "agility_score": a.get("score", 0), "agility_level": a.get("level", 1)}
        return sorted(by_date.values(), key=lambda h: h["assessment_date"])

    def delete_org(self, slug: str) -> None:
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM orgs WHERE slug=?", (slug,))


def _run(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["summary"] = json.loads(d.pop("summary_json"))
    d["agility"] = json.loads(d.pop("agility_json"))
    return d


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
