"""Shared SQLite feed written by the sensor process and read by all dashboards."""
from __future__ import annotations

import json
import math
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from src.utils.risk import priority_for_score, risk_policy, score_flow


def _value(row: dict, *names: str):
    normalized = {"".join(ch for ch in str(key).lower() if ch.isalnum()): value for key, value in row.items()}
    for name in names:
        key = "".join(ch for ch in name.lower() if ch.isalnum())
        if key in normalized:
            return normalized[key]
    return ""


class LiveSensorStore:
    """Persist one sensor status and a bounded, common flow/alert feed."""

    MAX_FLOWS = 10_000

    def __init__(self, root: str | Path):
        self.database = Path(root).resolve() / "data" / "live" / "shared_sensor.sqlite3"
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS sensor_status (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                state TEXT NOT NULL, interface TEXT NOT NULL DEFAULT '',
                packets INTEGER NOT NULL DEFAULT 0, flows_total INTEGER NOT NULL DEFAULT 0,
                started_at REAL, updated_at REAL NOT NULL, error TEXT NOT NULL DEFAULT '',
                log_path TEXT NOT NULL DEFAULT ''
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS live_flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                captured_at REAL NOT NULL, has_alert INTEGER NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_live_flows_time ON live_flows(captured_at DESC)")
            conn.execute("""CREATE TABLE IF NOT EXISTS live_incidents (
                incident_id TEXT PRIMARY KEY, source TEXT NOT NULL,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL,
                related_flows INTEGER NOT NULL, priority TEXT NOT NULL,
                risk_score REAL NOT NULL, attack_types TEXT NOT NULL,
                destinations TEXT NOT NULL, correlation_state TEXT NOT NULL,
                sensor_ids TEXT NOT NULL DEFAULT '[]',
                sources TEXT NOT NULL DEFAULT '[]',
                correlation_basis TEXT NOT NULL DEFAULT '[]',
                evidence_types TEXT NOT NULL DEFAULT '[]',
                base_risk_score REAL NOT NULL DEFAULT 0
            )""")
            incident_columns = {row[1] for row in conn.execute("PRAGMA table_info(live_incidents)")}
            if "sensor_ids" not in incident_columns:
                conn.execute("ALTER TABLE live_incidents ADD COLUMN sensor_ids TEXT NOT NULL DEFAULT '[]'")
            if "sources" not in incident_columns:
                conn.execute("ALTER TABLE live_incidents ADD COLUMN sources TEXT NOT NULL DEFAULT '[]'")
                for incident_id, source in conn.execute("SELECT incident_id,source FROM live_incidents").fetchall():
                    conn.execute("UPDATE live_incidents SET sources=? WHERE incident_id=?",
                                 (json.dumps([source] if source else []), incident_id))
            if "correlation_basis" not in incident_columns:
                conn.execute("ALTER TABLE live_incidents ADD COLUMN correlation_basis TEXT NOT NULL DEFAULT '[]'")
            if "evidence_types" not in incident_columns:
                conn.execute("ALTER TABLE live_incidents ADD COLUMN evidence_types TEXT NOT NULL DEFAULT '[]'")
            if "base_risk_score" not in incident_columns:
                conn.execute("ALTER TABLE live_incidents ADD COLUMN base_risk_score REAL NOT NULL DEFAULT 0")
                conn.execute("UPDATE live_incidents SET base_risk_score=risk_score WHERE base_risk_score=0")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_live_incidents_source_time ON live_incidents(source,last_seen DESC)")
            conn.execute("""INSERT OR IGNORE INTO sensor_status
                (id,state,updated_at) VALUES(1,'stopped',?)""", (time.time(),))

    @contextmanager
    def _connection(self):
        conn = sqlite3.connect(self.database, timeout=10)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def update_status(
        self, *, state: str, interface: str = "", packets: int = 0,
        started_at: float | None = None, error: str = "", log_path: str = "",
    ) -> None:
        if state not in {"starting", "capturing", "stopped", "error"}:
            raise ValueError("Invalid sensor state")
        with self._connection() as conn:
            conn.execute("""UPDATE sensor_status SET state=?,interface=?,packets=?,
                started_at=COALESCE(?,started_at),updated_at=?,error=?,log_path=? WHERE id=1""",
                         (state, interface, max(0, int(packets)), started_at, time.time(), error[:1000], log_path[:1000]))

    def reset_session(self, *, allow_active: bool = False) -> bool:
        """Clear the previous local monitoring session without touching accounts or models."""
        now = time.time()
        with self._connection() as conn:
            current = conn.execute("SELECT state,updated_at FROM sensor_status WHERE id=1").fetchone()
            if current and current[0] in {"starting", "capturing"} and not allow_active:
                return False
            conn.execute("DELETE FROM live_flows")
            conn.execute("DELETE FROM live_incidents")
            conn.execute("UPDATE sqlite_sequence SET seq=0 WHERE name='live_flows'")
            conn.execute("""UPDATE sensor_status SET state='stopped',interface='',packets=0,
                flows_total=0,started_at=NULL,updated_at=?,error='',log_path='' WHERE id=1""", (now,))
        return True

    def add_flow(self, record: dict, indicators: list[str], model_result: dict | None = None,
                 sensor_id: str = "") -> dict:
        """Store only the flow fields presented to analysts, not the full feature row."""
        model_result = model_result or {"verdict": "Unclassified", "attack_probability": None}
        captured_at = time.time()
        timestamp = str(_value(record, "Timestamp", "Flow Start Time"))
        classes = []
        for indicator in indicators:
            if indicator.casefold().startswith("port-scan-like"):
                classes.append("Port scan-like reconnaissance")
            elif indicator.startswith("High packet rate"):
                classes.append("High packet-rate anomaly")
            elif indicator.startswith("High byte rate"):
                classes.append("High bandwidth anomaly")
        model_verdict = str(model_result.get("verdict", "Unclassified"))
        if model_verdict == "Likely attack":
            if model_result.get("decision_source") == "behavior rule":
                classes.insert(0, "Behavior rule flagged " + str(model_result.get("attack_type") or "attack pattern"))
            else:
                classes.insert(0, "Model flagged likely attack")
        activity_class = " + ".join(dict.fromkeys(classes)) if classes else model_verdict
        if not indicators and model_verdict == "Unclassified":
            activity_class = "Unclassified — no live model available"
        # The current flow heuristics have not passed independent validation;
        # they remain evidence and cannot independently create an alert.
        review = model_verdict in {"Likely attack", "Unknown anomaly"}
        risk = score_flow(record, model_result, indicators)
        item = {
            "captured_epoch": captured_at,
            "sensor_id": sensor_id,
            "time": timestamp or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(captured_at)),
            "source": str(_value(record, "src_ip", "Source IP", "Src IP"))[:64],
            "source_port": str(_value(record, "src_port", "Source Port", "Src Port"))[:12],
            "destination": str(_value(record, "dst_ip", "Destination IP", "Dst IP"))[:64],
            "destination_port": str(_value(record, "dst_port", "Destination Port", "Dst Port"))[:12],
            "protocol": str(_value(record, "Protocol"))[:16],
            "bytes_per_second": str(_value(record, "Flow Bytes/s", "flow_byts_s"))[:32],
            "packets_per_second": str(_value(record, "Flow Packets/s", "flow_pkts_s"))[:32],
            "activity_class": activity_class,
            "model_verdict": model_verdict,
            "attack_probability": model_result.get("attack_probability"),
            "attack_type": str(model_result.get("attack_type", "")),
            "classification_confidence": model_result.get("classification_confidence"),
            "classifier_confidence": model_result.get("classifier_confidence", model_result.get("classification_confidence")),
            "class_probabilities": model_result.get("class_probabilities", [])[:8] if isinstance(model_result.get("class_probabilities", []), list) else [],
            "decision_evidence": model_result.get("decision_evidence", {}) if isinstance(model_result.get("decision_evidence", {}), dict) else {},
            "classifier_decision_evidence": model_result.get("classifier_decision_evidence", {}) if isinstance(model_result.get("classifier_decision_evidence", {}), dict) else {},
            "classifier_verdict": str(model_result.get("classifier_verdict", model_verdict))[:100],
            "classifier_explanation": model_result.get("classifier_explanation", [])[:6] if isinstance(model_result.get("classifier_explanation", []), list) else [],
            "decision_source": str(model_result.get("decision_source", "unknown"))[:80],
            "rule_strength": model_result.get("rule_strength"),
            "behavior_evidence": model_result.get("behavior_evidence", [])[:20] if isinstance(model_result.get("behavior_evidence", []), list) else [],
            "model_threshold": model_result.get("model_threshold"),
            "model_state": model_result.get("model_state", "unavailable"),
            "model_error": str(model_result.get("model_error", ""))[:300],
            "explanation": model_result.get("explanation", [])[:6] if isinstance(model_result.get("explanation", []), list) else [],
            "novelty_evidence": model_result.get("novelty_evidence", [])[:6] if isinstance(model_result.get("novelty_evidence", []), list) else [],
            "explanation_status": str(model_result.get("explanation_status", ""))[:300],
            "novelty_score": model_result.get("novelty_score"),
            "novelty_threshold": model_result.get("novelty_threshold"),
            "review_note": str(model_result.get("review_note", ""))[:300],
            "status": "Needs review" if review else ("Unclassified" if model_verdict == "Unclassified" else model_verdict),
            "indicators": "; ".join(indicators)[:1000],
            **risk,
        }
        with self._connection() as conn:
            source = item["source"]
            attack_type = item["attack_type"] if model_verdict == "Likely attack" else ""
            destination = item["destination"]
            sensor_id = sensor_id or "local"
            # Incident correlation is reserved for classifier/review verdicts.
            # A high heuristic risk score alone must not turn context indicators
            # into an incident or imply a confirmed attack.
            suspicious = review
            if suspicious and (source or destination):
                evidence_types = []
                if attack_type:
                    evidence_types.append("attack:" + attack_type.casefold())
                elif model_verdict == "Unknown anomaly" and model_result.get("decision_source") != "behavior rule":
                    novelty = model_result.get("novelty_evidence", [])
                    feature_signature = ":".join(str(item.get("feature", "")).casefold() for item in novelty[:2] if isinstance(item, dict))
                    if feature_signature:
                        evidence_types.append("model:unknown-anomaly:" + feature_signature)
                for indicator in indicators:
                    lowered = str(indicator).casefold()
                    if "fan-out" in lowered or "port-scan" in lowered:
                        evidence_types.append("behavior:port-scan")
                    elif "brute-force-like" in lowered:
                        evidence_types.append("behavior:auth-burst")
                    elif "ddos-like fan-in" in lowered:
                        evidence_types.append("behavior:service-fan-in")
                    elif "http(s) flow burst" in lowered:
                        evidence_types.append("behavior:web-flow-burst")
                    elif "packet rate" in lowered:
                        evidence_types.append("behavior:packet-rate")
                    elif "byte rate" in lowered:
                        evidence_types.append("behavior:byte-rate")
                if not evidence_types:
                    evidence_types.append("risk:review:" + secrets.token_hex(4))
                evidence_types = list(dict.fromkeys(evidence_types))
                recent = conn.execute(
                    "SELECT incident_id,source,first_seen,related_flows,risk_score,attack_types,destinations,sensor_ids,sources,correlation_basis,evidence_types,base_risk_score "
                    "FROM live_incidents WHERE last_seen>=? ORDER BY last_seen DESC LIMIT 500",
                    (captured_at - 300,),
                ).fetchall()
                incident = None
                basis = ""
                for candidate in recent:
                    (candidate_id, candidate_source, *_rest) = candidate
                    candidate_types = json.loads(candidate[5])
                    candidate_destinations = json.loads(candidate[6])
                    candidate_evidence = json.loads(candidate[10]) if candidate[10] else []
                    same_source = bool(source and candidate_source == source)
                    same_destination = bool(destination and destination in candidate_destinations)
                    shared_evidence = bool(set(evidence_types) & set(candidate_evidence))
                    same_family = bool(attack_type and attack_type in candidate_types)
                    if same_source and (shared_evidence or same_family):
                        matched = sorted(set(evidence_types) & set(candidate_evidence))
                        reason = ", ".join(matched) if matched else attack_type
                        incident, basis = candidate, f"same source and {reason} within 5 minutes"
                        break
                    if same_source and same_destination and attack_type and candidate_types:
                        incident, basis = candidate, "same source and target; different suspicious evidence within 5 minutes"
                        break
                    if (model_verdict == "Likely attack" and attack_type and same_destination
                            and attack_type in candidate_types and sensor_id not in json.loads(candidate[7])):
                        incident, basis = candidate, "same destination and attack family across sensors within 5 minutes"
                        break
                if incident:
                    (incident_id, first_source, first_seen, count, old_score, old_types,
                     old_destinations, old_sensor_ids, old_sources, old_basis, old_evidence, old_base) = incident
                    base_score = max(float(old_base or 0), risk["risk_score"])
                    types = json.loads(old_types)
                    destinations = json.loads(old_destinations)
                    sensor_ids = json.loads(old_sensor_ids)
                    sources = json.loads(old_sources) if old_sources else ([first_source] if first_source else [])
                    correlation_basis = json.loads(old_basis) if old_basis else []
                else:
                    incident_id = "SX-" + time.strftime("%Y%m%d%H%M%S", time.gmtime(captured_at)) + "-" + secrets.token_hex(3).upper()
                    first_seen, count, old_score = captured_at, 0, 0.0
                    base_score = risk["risk_score"]
                    types, destinations = [], []
                    sensor_ids, sources, correlation_basis = [], [], []
                    incident_evidence = []
                if incident:
                    incident_evidence = json.loads(old_evidence) if old_evidence else []
                new_family = bool(attack_type and attack_type not in types and types)
                if attack_type and attack_type not in types:
                    types.append(attack_type)
                new_source = bool(source and source not in sources and sources)
                new_sensor = bool(sensor_id and sensor_id not in sensor_ids and sensor_ids)
                if destination and destination not in destinations:
                    destinations.append(destination)
                if source and source not in sources:
                    sources.append(source)
                if sensor_id and sensor_id not in sensor_ids:
                    sensor_ids.append(sensor_id)
                if basis and basis not in correlation_basis:
                    correlation_basis.append(basis)
                for evidence_type in evidence_types:
                    if evidence_type not in incident_evidence:
                        incident_evidence.append(evidence_type)
                policy = risk_policy()
                def points(name: str, default: float) -> float:
                    try:
                        return max(0.0, float(policy.get(name, default)))
                    except (TypeError, ValueError):
                        return default
                repeated_points = (min(points("correlation_repeat_cap", 12),
                                       points("correlation_repeat_points", 5) * math.log2(count + 1))
                                   if count > 0 else 0.0)
                source_points = points("correlation_new_source_bonus", 8) if new_source else 0.0
                sensor_points = points("correlation_new_sensor_bonus", 5) if new_sensor else 0.0
                family_points = points("correlation_new_family_bonus", 4) if new_family else 0.0
                correlation_points = min(points("correlation_total_cap", 20),
                                         repeated_points + source_points + sensor_points + family_points)
                score = min(100.0, base_score + correlation_points)
                priority = priority_for_score(score, policy)
                state = "Correlated" if count + 1 >= 2 else "Single signal"
                item.update({"incident_id": incident_id, "correlation_state": state,
                             "risk_score": round(score, 1), "risk_level": priority})
                if correlation_points:
                    risk["risk_breakdown"]["correlation_escalation_points"] = round(correlation_points, 1)
                    risk["risk_factors"].append(f"Correlated evidence added {correlation_points:.0f} points to incident priority")
                    item["risk_breakdown"] = risk["risk_breakdown"]
                    item["risk_factors"] = risk["risk_factors"][:8]
                query = """INSERT INTO live_incidents
                    (incident_id,source,first_seen,last_seen,related_flows,priority,risk_score,attack_types,destinations,correlation_state,sensor_ids,sources,correlation_basis,evidence_types,base_risk_score)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET
                    last_seen=excluded.last_seen,related_flows=excluded.related_flows,priority=excluded.priority,
                    risk_score=excluded.risk_score,attack_types=excluded.attack_types,destinations=excluded.destinations,
                    correlation_state=excluded.correlation_state,sensor_ids=excluded.sensor_ids,
                    sources=excluded.sources,correlation_basis=excluded.correlation_basis,evidence_types=excluded.evidence_types,
                    base_risk_score=excluded.base_risk_score"""
                values = (
                    incident_id, (first_source if incident else source), first_seen, captured_at, count + 1, priority, score,
                    json.dumps(types), json.dumps(destinations), state, json.dumps(sensor_ids), json.dumps(sources), json.dumps(correlation_basis), json.dumps(incident_evidence), base_score,
                )
                conn.execute(query, values)
            else:
                item.update({"incident_id": "", "correlation_state": "Uncorrelated"})
            conn.execute(
                "INSERT INTO live_flows(captured_at,has_alert,payload) VALUES(?,?,?)",
                (captured_at, int(review), json.dumps(item, ensure_ascii=True)),
            )
            conn.execute("UPDATE sensor_status SET flows_total=flows_total+1,updated_at=? WHERE id=1", (captured_at,))
            conn.execute("DELETE FROM live_incidents WHERE last_seen < ?", (captured_at - 30 * 86400,))
            conn.execute("""DELETE FROM live_flows WHERE id IN
                (SELECT id FROM live_flows ORDER BY id DESC LIMIT -1 OFFSET ?)""", (self.MAX_FLOWS,))
        return item

    def snapshot(self, limit: int = 500) -> dict:
        limit = max(1, min(int(limit), self.MAX_FLOWS))
        now = time.time()
        with self._connection() as conn:
            row = conn.execute("""SELECT state,interface,packets,flows_total,started_at,
                updated_at,error,log_path FROM sensor_status WHERE id=1""").fetchone()
            flows = conn.execute(
                "SELECT payload FROM live_flows ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            alerts = conn.execute("SELECT COUNT(*) FROM live_flows WHERE has_alert=1").fetchone()[0]
            incidents = conn.execute("""SELECT incident_id,source,first_seen,last_seen,related_flows,
                priority,risk_score,attack_types,destinations,correlation_state,sensor_ids,sources,correlation_basis,evidence_types
                FROM live_incidents ORDER BY last_seen DESC LIMIT 100""").fetchall()
        keys = ("state", "interface", "packets", "flows_total", "started_at", "updated_at", "error", "log_path")
        status = dict(zip(keys, row)) if row else {"state": "stopped", "interface": "", "packets": 0, "flows_total": 0, "started_at": None, "updated_at": 0, "error": "", "log_path": ""}
        if status["state"] in {"starting", "capturing"} and now - status["updated_at"] > 8:
            status["state"] = "error"
            status["error"] = "Sensor heartbeat is stale. Restart sensor_service.py on the capture host."
        status["alert_flows"] = alerts
        keys = ("incident_id", "source", "first_seen", "last_seen", "related_flows", "priority", "risk_score", "attack_types", "destinations", "correlation_state", "sensor_ids", "sources", "correlation_basis", "evidence_types")
        incident_rows = [dict(zip(keys, incident)) for incident in incidents]
        for incident in incident_rows:
            incident["attack_types"] = json.loads(incident["attack_types"])
            incident["destinations"] = json.loads(incident["destinations"])
            incident["sensor_ids"] = json.loads(incident["sensor_ids"])
            incident["sources"] = json.loads(incident["sources"])
            incident["correlation_basis"] = json.loads(incident["correlation_basis"])
            incident["evidence_types"] = json.loads(incident["evidence_types"])
        status["incident_count"] = len(incident_rows)
        status["correlated_incidents"] = sum(1 for incident in incident_rows if incident["related_flows"] >= 2)
        return {"status": status, "flows": [json.loads(item[0]) for item in reversed(flows)], "incidents": incident_rows}
