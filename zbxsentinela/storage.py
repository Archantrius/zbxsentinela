from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS scores (
        device TEXT NOT NULL,
        ts TEXT NOT NULL,
        score REAL,
        threshold REAL,
        raw_flag INTEGER,
        alert INTEGER,
        max_z REAL,
        contributors TEXT,
        values_json TEXT,
        PRIMARY KEY (device, ts)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_scores_ts ON scores (ts)",
    """CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        start_ts TEXT NOT NULL,
        end_ts TEXT NOT NULL,
        devices TEXT,
        root_candidate TEXT,
        severity TEXT,
        status TEXT,
        hypotheses TEXT,
        events TEXT,
        diagnosis TEXT,
        diagnosis_source TEXT,
        updated_at TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_incidents_start ON incidents (start_ts)",
    """CREATE TABLE IF NOT EXISTS models (
        device TEXT PRIMARY KEY,
        trained_at TEXT,
        n_samples INTEGER,
        metrics TEXT,
        threshold REAL
    )""",
    """CREATE TABLE IF NOT EXISTS state (
        key TEXT PRIMARY KEY,
        value TEXT
    )""",
]


def ts_str(ts: Any) -> str:
    return pd.Timestamp(ts).tz_convert("UTC").strftime("%Y-%m-%dT%H:%M:%SZ")


def fingerprint(devices: list[str], severity: str, hypothesis_titles: list[str]) -> str:
    return json.dumps([sorted(devices), severity, hypothesis_titles], ensure_ascii=False)


def _since(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Storage:
    def __init__(self, url: str, base_dir: Path | None = None):
        self.url = url
        self._lock = threading.Lock()
        if url.startswith("sqlite:///"):
            path = Path(url[len("sqlite:///"):])
            if not path.is_absolute() and base_dir:
                path = base_dir / path
            path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(path), check_same_thread=False)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.kind = "sqlite"
        elif url.startswith(("postgresql://", "postgres://")):
            import psycopg

            self.conn = psycopg.connect(url, autocommit=False)
            self.kind = "postgres"
        else:
            raise ValueError(f"URL de banco não suportada: {url}")
        with self._lock:
            cur = self.conn.cursor()
            for stmt in SCHEMA:
                cur.execute(stmt)
            self.conn.commit()

    @classmethod
    def from_settings(cls, settings) -> "Storage":
        return cls(settings["storage"]["url"], settings.base_dir)

    def _sql(self, q: str) -> str:
        return q.replace("?", "%s") if self.kind == "postgres" else q

    def _exec(self, q: str, params: Iterable = ()) -> None:
        with self._lock:
            cur = self.conn.cursor()
            cur.execute(self._sql(q), tuple(params))
            self.conn.commit()

    def _many(self, q: str, rows: list[tuple]) -> None:
        if not rows:
            return
        with self._lock:
            cur = self.conn.cursor()
            cur.executemany(self._sql(q), rows)
            self.conn.commit()

    def _query(self, q: str, params: Iterable = ()) -> list[dict]:
        with self._lock:
            cur = self.conn.cursor()
            cur.execute(self._sql(q), tuple(params))
            cols = [c[0] for c in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
            if self.kind == "postgres":
                self.conn.commit()
        return rows

    def close(self) -> None:
        self.conn.close()

    def get_state(self, key: str, default: str | None = None) -> str | None:
        rows = self._query("SELECT value FROM state WHERE key = ?", (key,))
        return rows[0]["value"] if rows else default

    def set_state(self, key: str, value: str) -> None:
        self._exec(
            "INSERT INTO state (key, value) VALUES (?, ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def save_scores(self, scored: pd.DataFrame) -> int:
        if scored is None or scored.empty:
            return 0
        rows = [
            (
                r.device,
                ts_str(r.ts),
                float(r.score),
                float(r.threshold),
                int(bool(r.raw_flag)),
                int(bool(r.alert)),
                float(r.max_z),
                json.dumps(r.contributors, ensure_ascii=False),
                json.dumps(r.values, ensure_ascii=False),
            )
            for r in scored.itertuples(index=False)
        ]
        self._many(
            "INSERT INTO scores (device, ts, score, threshold, raw_flag, alert, max_z, contributors, values_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (device, ts) DO UPDATE SET score = excluded.score, threshold = excluded.threshold, "
            "raw_flag = excluded.raw_flag, alert = excluded.alert, max_z = excluded.max_z, "
            "contributors = excluded.contributors, values_json = excluded.values_json",
            rows,
        )
        return len(rows)

    def load_scores(self, since: str, until: str | None = None) -> pd.DataFrame:
        q = "SELECT * FROM scores WHERE ts >= ?"
        params: list = [since]
        if until:
            q += " AND ts <= ?"
            params.append(until)
        rows = self._query(q + " ORDER BY ts", params)
        if not rows:
            return pd.DataFrame()
        df = pd.DataFrame(rows)
        df["ts"] = pd.to_datetime(df["ts"], utc=True)
        df["alert"] = df["alert"].astype(bool)
        df["raw_flag"] = df["raw_flag"].astype(bool)
        df["contributors"] = df["contributors"].map(json.loads)
        df["values"] = df["values_json"].map(json.loads)
        return df.drop(columns=["values_json"])

    def save_incidents(self, incidents: list) -> int:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = []
        for inc in incidents:
            d = inc.to_dict()
            rows.append(
                (
                    d["id"],
                    ts_str(inc.start),
                    ts_str(inc.end),
                    json.dumps(d["devices"], ensure_ascii=False),
                    d["root_candidate"],
                    d["severity"],
                    d["status"],
                    json.dumps(d["hypotheses"], ensure_ascii=False),
                    json.dumps(d["events"], ensure_ascii=False, default=str),
                    d["diagnosis"],
                    d["diagnosis_source"],
                    now,
                )
            )
        self._many(
            "INSERT INTO incidents (id, start_ts, end_ts, devices, root_candidate, severity, status, hypotheses, "
            "events, diagnosis, diagnosis_source, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (id) DO UPDATE SET end_ts = excluded.end_ts, devices = excluded.devices, "
            "root_candidate = excluded.root_candidate, severity = excluded.severity, status = excluded.status, "
            "hypotheses = excluded.hypotheses, events = excluded.events, diagnosis = excluded.diagnosis, "
            "diagnosis_source = excluded.diagnosis_source, updated_at = excluded.updated_at",
            rows,
        )
        return len(rows)

    def close_stale_incidents(self, before: str) -> None:
        self._exec("UPDATE incidents SET status = 'encerrado' WHERE status = 'aberto' AND end_ts < ?", (before,))

    def incident_brief(self, iid: str) -> dict | None:
        rows = self._query(
            "SELECT devices, severity, hypotheses, diagnosis, diagnosis_source FROM incidents WHERE id = ?", (iid,)
        )
        if not rows:
            return None
        r = rows[0]
        return {
            "fingerprint": fingerprint(json.loads(r["devices"]), r["severity"],
                                       [h["title"] for h in json.loads(r["hypotheses"])]),
            "diagnosis": r["diagnosis"],
            "diagnosis_source": r["diagnosis_source"],
        }

    @staticmethod
    def _incident_row(r: dict, full: bool = False) -> dict:
        out = {
            "id": r["id"],
            "start": r["start_ts"],
            "end": r["end_ts"],
            "devices": json.loads(r["devices"]),
            "root_candidate": r["root_candidate"],
            "severity": r["severity"],
            "status": r["status"],
            "hypotheses": json.loads(r["hypotheses"]),
            "diagnosis": r["diagnosis"],
            "diagnosis_source": r["diagnosis_source"],
            "updated_at": r["updated_at"],
        }
        if full:
            out["events"] = json.loads(r["events"])
        return out

    def incidents(self, hours: float = 24, status: str | None = None, limit: int = 200) -> list[dict]:
        q = "SELECT * FROM incidents WHERE end_ts >= ?"
        params: list = [_since(hours)]
        if status:
            q += " AND status = ?"
            params.append(status)
        q += " ORDER BY start_ts DESC LIMIT ?"
        params.append(limit)
        return [self._incident_row(r) for r in self._query(q, params)]

    def incident(self, iid: str) -> dict | None:
        rows = self._query("SELECT * FROM incidents WHERE id = ?", (iid,))
        return self._incident_row(rows[0], full=True) if rows else None

    def save_models(self, models: dict) -> None:
        self._many(
            "INSERT INTO models (device, trained_at, n_samples, metrics, threshold) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (device) DO UPDATE SET trained_at = excluded.trained_at, n_samples = excluded.n_samples, "
            "metrics = excluded.metrics, threshold = excluded.threshold",
            [(m.device, m.trained_at, m.n_samples, json.dumps(m.metrics), m.threshold) for m in models.values()],
        )

    def devices(self) -> list[dict]:
        latest = self._query(
            "SELECT s.* FROM scores s JOIN (SELECT device, MAX(ts) AS m FROM scores GROUP BY device) t "
            "ON s.device = t.device AND s.ts = t.m ORDER BY s.device"
        )
        models = {m["device"]: m for m in self._query("SELECT * FROM models")}
        alerts_24h = {
            r["device"]: r["n"]
            for r in self._query(
                "SELECT device, COUNT(*) AS n FROM scores WHERE alert = 1 AND ts >= ? GROUP BY device", (_since(24),)
            )
        }
        open_inc = self._query("SELECT devices, root_candidate FROM incidents WHERE status = 'aberto'")
        in_incident: dict[str, int] = {}
        for r in open_inc:
            for d in json.loads(r["devices"]):
                in_incident[d] = in_incident.get(d, 0) + 1

        out = []
        for r in latest:
            m = models.get(r["device"], {})
            out.append(
                {
                    "device": r["device"],
                    "last_ts": r["ts"],
                    "score": r["score"],
                    "threshold": r["threshold"],
                    "alert": bool(r["alert"]),
                    "raw_flag": bool(r["raw_flag"]),
                    "values": json.loads(r["values_json"]),
                    "contributors": json.loads(r["contributors"]),
                    "alerts_24h": alerts_24h.get(r["device"], 0),
                    "open_incidents": in_incident.get(r["device"], 0),
                    "model_trained_at": m.get("trained_at"),
                    "model_samples": m.get("n_samples"),
                }
            )
        return out

    def series(self, device: str, hours: float = 6) -> list[dict]:
        rows = self._query(
            "SELECT ts, score, threshold, alert, values_json FROM scores WHERE device = ? AND ts >= ? ORDER BY ts",
            (device, _since(hours)),
        )
        return [
            {"ts": r["ts"], "score": r["score"], "threshold": r["threshold"], "alert": bool(r["alert"]),
             **json.loads(r["values_json"])}
            for r in rows
        ]

    def anomalies(self, hours: float = 24, device: str | None = None, limit: int = 500) -> list[dict]:
        q = "SELECT device, ts, score, max_z, contributors FROM scores WHERE alert = 1 AND ts >= ?"
        params: list = [_since(hours)]
        if device:
            q += " AND device = ?"
            params.append(device)
        q += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        rows = self._query(q, params)
        for r in rows:
            r["contributors"] = json.loads(r["contributors"])
        return rows

    def prune(self, retention_days: int) -> None:
        cutoff = _since(retention_days * 24)
        self._exec("DELETE FROM scores WHERE ts < ?", (cutoff,))
        self._exec("DELETE FROM incidents WHERE end_ts < ?", (cutoff,))
