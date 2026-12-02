"""Local browser-domain monitoring backed by the configured reputation service."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from src.utils.threat_intel import ThreatIntelService


class WebsiteReputationMonitor:
    """Record browser domain checks performed through the loopback sensor agent.

    The companion extension submits a hostname only. No complete URL, query,
    page content, cookie, credential, or browser history is written here.
    """

    MAX_EVENTS = 1000

    def __init__(self, root: str | Path, intelligence: ThreatIntelService):
        self.root = Path(root).resolve()
        self.intelligence = intelligence
        self.database = self.root / "data" / "live" / "website_reputation.sqlite3"
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._connection() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS website_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, observed_at REAL NOT NULL,
                    domain TEXT NOT NULL, verdict TEXT NOT NULL, payload TEXT NOT NULL
                )"""
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_website_events_observed ON website_events(observed_at DESC)")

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

    def status(self, limit: int = 30) -> dict:
        service_status = self.intelligence.status()
        enabled = bool(service_status.get("configured") and service_status.get("provider") == "virustotal")
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT observed_at,domain,verdict,payload FROM website_events ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 100)),),
            ).fetchall()
        events = []
        for observed_at, domain, verdict, raw in rows:
            try:
                payload = json.loads(raw)
            except (TypeError, ValueError):
                payload = {}
            events.append({"observed_at": observed_at, "domain": domain, "verdict": verdict, **payload})
        return {
            "enabled": enabled,
            "detail": (
                "Website reputation monitor is enabled through VirusTotal."
                if enabled else
                "Website reputation monitor needs SENTINELX_THREAT_INTEL_PROVIDER=virustotal and a valid SENTINELX_VIRUSTOTAL_API_KEY."
            ),
            "events": events,
        }

    def observe_domain(self, domain: object) -> dict:
        result = self.intelligence.lookup_domain(domain)
        safe_domain = str(result.get("domain") or domain).strip().casefold()
        verdict = str(result.get("verdict", "error"))
        # Do not retain routine safe browsing activity. The extension may check
        # many sites, but the dashboard is only an analyst queue for actionable
        # or diagnostic reputation outcomes.
        if verdict in {"malicious", "suspicious", "error", "not_configured", "unsupported"}:
            event = {key: value for key, value in result.items() if key not in {"domain", "provider", "checked_at"}}
            with self._lock:
                with self._connection() as conn:
                    conn.execute(
                        "INSERT INTO website_events(observed_at,domain,verdict,payload) VALUES(?,?,?,?)",
                        (time.time(), safe_domain[:253], verdict, json.dumps(event)),
                    )
                    conn.execute("""DELETE FROM website_events WHERE id IN
                        (SELECT id FROM website_events ORDER BY id DESC LIMIT -1 OFFSET ?)""", (self.MAX_EVENTS,))
        return {
            "domain": safe_domain,
            "verdict": verdict,
            "malicious_engines": int(result.get("malicious_engines", 0) or 0),
            "suspicious_engines": int(result.get("suspicious_engines", 0) or 0),
            "message": str(result.get("message", "Website reputation check completed."))[:300],
        }
