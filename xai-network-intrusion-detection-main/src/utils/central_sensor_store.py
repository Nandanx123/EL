"""Central registry and shared feed for authenticated remote sensors."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from src.utils.live_store import LiveSensorStore


class CentralSensorStore:
    """Stores sensor credentials and a shared feed that correlates across sensors."""

    def __init__(self, root: str | Path, database: str | Path | None = None):
        self.root = Path(root).resolve()
        configured = database or os.getenv("SENTINELX_CENTRAL_DB")
        self.database = Path(configured).resolve() if configured else self.root / "data" / "runtime" / "central.sqlite3"
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.feed = LiveSensorStore(self.database.parent / "feed")
        with self._connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS sensors (
                sensor_id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL,
                created_at REAL NOT NULL, last_seen REAL NOT NULL DEFAULT 0,
                state TEXT NOT NULL DEFAULT 'offline', interface TEXT NOT NULL DEFAULT '',
                packets INTEGER NOT NULL DEFAULT 0, flows_total INTEGER NOT NULL DEFAULT 0,
                started_at REAL, error TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
                owner_username TEXT NOT NULL DEFAULT ''
            )""")
            columns = {row[1] for row in conn.execute("PRAGMA table_info(sensors)")}
            if "active" not in columns:
                conn.execute("ALTER TABLE sensors ADD COLUMN active INTEGER NOT NULL DEFAULT 1")
            if "interfaces" not in columns:
                conn.execute("ALTER TABLE sensors ADD COLUMN interfaces TEXT NOT NULL DEFAULT '[]'")
            if "owner_username" not in columns:
                conn.execute("ALTER TABLE sensors ADD COLUMN owner_username TEXT NOT NULL DEFAULT ''")
            conn.execute("""CREATE TABLE IF NOT EXISTS sensor_commands (
                command_id TEXT PRIMARY KEY, sensor_id TEXT NOT NULL, command TEXT NOT NULL,
                interface TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'pending',
                created_at REAL NOT NULL, claimed_at REAL, finished_at REAL, error TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(sensor_id) REFERENCES sensors(sensor_id)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS sensor_commands_pending ON sensor_commands(sensor_id,state,created_at)")

    @contextmanager
    def _connection(self):
        conn = sqlite3.connect(self.database, timeout=15)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def register(self, name: str, owner_username: str = "") -> tuple[str, str]:
        name = " ".join(name.strip().split())[:100]
        if not name:
            raise ValueError("Sensor name is required.")
        sensor_id = "sx-" + uuid.uuid4().hex[:16]
        token = secrets.token_urlsafe(40)
        now = time.time()
        with self._connection() as conn:
            conn.execute("INSERT INTO sensors(sensor_id,name,token_hash,created_at,owner_username) VALUES(?,?,?,?,?)",
                         (sensor_id, name, self._hash(token), now, owner_username.strip()[:100]))
        return sensor_id, token

    def authenticate(self, sensor_id: str, token: str) -> bool:
        if not re.fullmatch(r"sx-[a-f0-9]{16}", sensor_id):
            return False
        with self._connection() as conn:
            row = conn.execute("SELECT token_hash,active FROM sensors WHERE sensor_id=?", (sensor_id,)).fetchone()
        return bool(row and row[1] and hmac.compare_digest(row[0], self._hash(token)))

    def revoke(self, sensor_id: str) -> None:
        with self._connection() as conn:
            cursor = conn.execute("UPDATE sensors SET active=0,state='revoked' WHERE sensor_id=?", (sensor_id,))
            if cursor.rowcount != 1:
                raise ValueError("Sensor ID was not found.")

    def heartbeat(self, sensor_id: str, *, state: str, interface: str, packets: int,
                  started_at: float | None = None, error: str = "", interfaces: list[str] | None = None) -> None:
        if state not in {"starting", "capturing", "stopped", "error"}:
            raise ValueError("Invalid sensor state.")
        now = time.time()
        with self._connection() as conn:
            cur = conn.execute("""UPDATE sensors SET last_seen=?,state=?,interface=?,packets=?,
                started_at=COALESCE(?,started_at),error=?,interfaces=? WHERE sensor_id=? AND active=1""",
                               (now, state, interface[:200], max(0, int(packets)), started_at, error[:1000],
                                json.dumps([str(item)[:300] for item in (interfaces or [])[:100]]), sensor_id))
            if cur.rowcount != 1:
                raise ValueError("Sensor is not registered.")

    def enqueue_command(self, sensor_id: str, command: str, interface: str = "") -> str:
        if command not in {"start", "stop"}:
            raise ValueError("Command must be start or stop.")
        now = time.time()
        command_id = uuid.uuid4().hex
        with self._connection() as conn:
            row = conn.execute("SELECT last_seen,state,interfaces,active FROM sensors WHERE sensor_id=?", (sensor_id,)).fetchone()
            if not row or not row[3]:
                raise ValueError("Sensor is not registered or has been revoked.")
            if now - row[0] > 15:
                raise ValueError("Sensor is offline. Start its installed agent and wait for it to connect.")
            available = json.loads(row[2] or "[]")
            if command == "start":
                if row[1] in {"starting", "capturing"}:
                    raise ValueError("Sensor is already capturing.")
                if not interface or interface not in available:
                    raise ValueError("Choose an interface currently reported by this sensor.")
            elif row[1] not in {"starting", "capturing"}:
                raise ValueError("Sensor is not capturing.")
            conn.execute("UPDATE sensor_commands SET state='superseded',finished_at=? WHERE sensor_id=? AND state='pending'", (now, sensor_id))
            conn.execute("INSERT INTO sensor_commands(command_id,sensor_id,command,interface,created_at) VALUES(?,?,?,?,?)",
                         (command_id, sensor_id, command, interface[:300], now))
        return command_id

    def claim_command(self, sensor_id: str, lease_seconds: int = 30) -> dict | None:
        now = time.time()
        with self._connection() as conn:
            row = conn.execute("""SELECT command_id,command,interface FROM sensor_commands
                WHERE sensor_id=? AND (state='pending' OR (state='claimed' AND claimed_at<?))
                ORDER BY created_at LIMIT 1""", (sensor_id, now - lease_seconds)).fetchone()
            if not row:
                return None
            conn.execute("UPDATE sensor_commands SET state='claimed',claimed_at=? WHERE command_id=?", (now, row[0]))
            return {"command_id": row[0], "command": row[1], "interface": row[2]}

    def complete_command(self, sensor_id: str, command_id: str, *, ok: bool, error: str = "") -> None:
        with self._connection() as conn:
            cur = conn.execute("""UPDATE sensor_commands SET state=?,finished_at=?,error=?
                WHERE command_id=? AND sensor_id=? AND state='claimed'""",
                               ("completed" if ok else "failed", time.time(), error[:1000], command_id, sensor_id))
            if cur.rowcount != 1:
                raise ValueError("Command was not found or is no longer active.")

    def ingest(self, sensor_id: str, events: list[dict]) -> int:
        if len(events) > 200:
            raise ValueError("A request may contain at most 200 flow events.")
        if not re.fullmatch(r"sx-[a-f0-9]{16}", sensor_id):
            raise ValueError("Invalid sensor ID.")
        accepted = 0
        for event in events:
            if not isinstance(event, dict) or not isinstance(event.get("record"), dict):
                continue
            indicators = event.get("indicators", [])
            model_result = event.get("model_result", {})
            if not isinstance(indicators, list) or not isinstance(model_result, dict):
                continue
            self.feed.add_flow(event["record"], [str(item)[:300] for item in indicators[:20]], model_result,
                               sensor_id=sensor_id)
            accepted += 1
        with self._connection() as conn:
            conn.execute("UPDATE sensors SET last_seen=?,flows_total=flows_total+? WHERE sensor_id=?",
                         (time.time(), accepted, sensor_id))
        return accepted

    def list_sensors(self) -> list[dict]:
        now = time.time()
        with self._connection() as conn:
            rows = conn.execute("SELECT sensor_id,name,created_at,last_seen,state,interface,packets,flows_total,started_at,error,active,interfaces,owner_username FROM sensors ORDER BY name").fetchall()
        keys = ("sensor_id", "name", "created_at", "last_seen", "state", "interface", "packets", "flows_total", "started_at", "error", "active", "interfaces", "owner_username")
        result = []
        for row in rows:
            item = dict(zip(keys, row))
            try:
                item["interfaces"] = json.loads(item["interfaces"] or "[]")
            except (TypeError, json.JSONDecodeError):
                item["interfaces"] = []
            item["online"] = bool(item["active"] and now - item["last_seen"] <= 15)
            if not item["active"]:
                item["state"] = "revoked"
            elif item["state"] in {"starting", "capturing"} and not item["online"]:
                item["state"] = "offline"
            result.append(item)
        return result

    def snapshot(self, limit: int = 500) -> dict:
        sensors = self.list_sensors()
        feed_snapshot = self.feed.snapshot(limit=limit)
        names = {item["sensor_id"]: item["name"] for item in sensors}
        flows = feed_snapshot["flows"]
        incidents = feed_snapshot["incidents"]
        for flow in flows:
            flow["sensor_name"] = names.get(flow.get("sensor_id", ""), "Unknown sensor")
        for incident in incidents:
            incident["sensor_names"] = [names[item] for item in incident.get("sensor_ids", []) if item in names]
        active = [sensor for sensor in sensors if sensor["state"] in {"starting", "capturing"}]
        status = {
            "state": "capturing" if any(item["state"] == "capturing" for item in active) else "starting" if active else "stopped",
            "interface": f"{len(sensors)} registered sensor(s)",
            "packets": sum(int(item["packets"] or 0) for item in sensors),
            "flows_total": sum(int(item["flows_total"] or 0) for item in sensors),
            "alert_flows": feed_snapshot["status"].get("alert_flows", 0),
            "incident_count": feed_snapshot["status"].get("incident_count", 0),
            "correlated_incidents": feed_snapshot["status"].get("correlated_incidents", 0),
            "sensor_count": len(sensors),
            "online_sensors": sum(1 for item in sensors if item["online"]),
            "updated_at": max([item["last_seen"] for item in sensors] or [0]),
        }
        return {"status": status, "flows": flows, "incidents": incidents, "sensors": sensors}
