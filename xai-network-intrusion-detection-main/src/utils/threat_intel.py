"""Optional, privacy-aware IP reputation lookups for analyst triage.

The service is deliberately disabled until an administrator supplies an API
key through environment variables.  Only public destination IP addresses are
looked up; local, private, multicast, and reserved addresses never leave the
host.  Results are cached locally to reduce rate-limit pressure and exposure.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


class ThreatIntelService:
    """Look up public IP reputation using an explicitly configured provider."""

    CACHE_SECONDS = 24 * 60 * 60
    ERROR_CACHE_SECONDS = 5 * 60
    PROVIDERS = {"virustotal", "abuseipdb"}

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.provider = os.getenv("SENTINELX_THREAT_INTEL_PROVIDER", "off").strip().casefold()
        self.api_key = self._api_key()
        self.database = self.root / "data" / "live" / "threat_intel.sqlite3"
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS ip_reputation_cache (
                    provider TEXT NOT NULL, destination TEXT NOT NULL,
                    checked_at REAL NOT NULL, payload TEXT NOT NULL,
                    PRIMARY KEY(provider, destination)
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS domain_reputation_cache (
                    provider TEXT NOT NULL, domain TEXT NOT NULL,
                    checked_at REAL NOT NULL, payload TEXT NOT NULL,
                    PRIMARY KEY(provider, domain)
                )"""
            )

    def _api_key(self) -> str:
        provider = os.getenv("SENTINELX_THREAT_INTEL_PROVIDER", "off").strip().casefold()
        if provider == "virustotal":
            return os.getenv("SENTINELX_VIRUSTOTAL_API_KEY", "").strip()
        if provider == "abuseipdb":
            return os.getenv("SENTINELX_ABUSEIPDB_API_KEY", "").strip()
        return ""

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

    @staticmethod
    def _public_ip(value: object) -> str | None:
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return None
        if (
            not address.is_global
            or address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
        ):
            return None
        return str(address)

    @staticmethod
    def _domain(value: object) -> str | None:
        """Validate a public DNS hostname without resolving or sending a URL path."""
        domain = str(value or "").strip().rstrip(".").casefold()
        if not domain or len(domain) > 253 or domain in {"localhost", "localhost.localdomain"}:
            return None
        # Domains are deliberately handled separately from IP reputation.
        if ThreatIntelService._public_ip(domain) is not None:
            return None
        labels = domain.split(".")
        if len(labels) < 2 or any(
            not label or len(label) > 63 or not all(char.isalnum() or char == "-" for char in label)
            or label.startswith("-") or label.endswith("-")
            for label in labels
        ):
            return None
        if domain.endswith((".local", ".internal", ".home", ".lan")):
            return None
        return domain

    def status(self) -> dict:
        configured = self.provider in self.PROVIDERS and bool(self.api_key)
        if self.provider in {"", "off", "none"}:
            detail = "Threat-intelligence lookups are disabled."
        elif self.provider not in self.PROVIDERS:
            detail = "Unknown provider. Use virustotal or abuseipdb."
        elif not self.api_key:
            detail = f"{self.provider} is selected, but its API key is not configured."
        else:
            detail = f"{self.provider} lookups are enabled for public destination IPs."
        return {
            "provider": self.provider,
            "configured": configured,
            "detail": detail,
            "privacy_note": "Eligible public destination IPs are submitted to the selected provider. With VirusTotal, the optional browser monitor submits visited domain names only; URLs and page content are not sent.",
        }

    def _cached(self, destination: str) -> dict | None:
        if not self.api_key or self.provider not in self.PROVIDERS:
            return None
        with self._connection() as conn:
            row = conn.execute(
                "SELECT checked_at,payload FROM ip_reputation_cache WHERE provider=? AND destination=?",
                (self.provider, destination),
            ).fetchone()
        if not row:
            return None
        checked_at, raw = row
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            return None
        ttl = self.ERROR_CACHE_SECONDS if payload.get("verdict") == "error" else self.CACHE_SECONDS
        return payload if time.time() - float(checked_at) < ttl else None

    def _save(self, destination: str, payload: dict) -> dict:
        payload = {**payload, "destination": destination, "provider": self.provider, "checked_at": time.time()}
        with self._connection() as conn:
            conn.execute(
                """INSERT INTO ip_reputation_cache(provider,destination,checked_at,payload)
                VALUES(?,?,?,?) ON CONFLICT(provider,destination) DO UPDATE SET
                checked_at=excluded.checked_at,payload=excluded.payload""",
                (self.provider, destination, payload["checked_at"], json.dumps(payload)),
            )
        return payload

    def _cached_domain(self, domain: str) -> dict | None:
        if not self.api_key or self.provider != "virustotal":
            return None
        with self._connection() as conn:
            row = conn.execute(
                "SELECT checked_at,payload FROM domain_reputation_cache WHERE provider=? AND domain=?",
                (self.provider, domain),
            ).fetchone()
        if not row:
            return None
        checked_at, raw = row
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            return None
        ttl = self.ERROR_CACHE_SECONDS if payload.get("verdict") == "error" else self.CACHE_SECONDS
        return payload if time.time() - float(checked_at) < ttl else None

    def _save_domain(self, domain: str, payload: dict) -> dict:
        payload = {**payload, "domain": domain, "provider": self.provider, "checked_at": time.time()}
        with self._connection() as conn:
            conn.execute(
                """INSERT INTO domain_reputation_cache(provider,domain,checked_at,payload)
                VALUES(?,?,?,?) ON CONFLICT(provider,domain) DO UPDATE SET
                checked_at=excluded.checked_at,payload=excluded.payload""",
                (self.provider, domain, payload["checked_at"], json.dumps(payload)),
            )
        return payload

    def lookup_domain(self, domain: object) -> dict:
        """Check a public DNS domain through VirusTotal without sending URL paths.

        AbuseIPDB is intentionally not used here because it is an IP-reputation
        service. A domain result must come from a domain-capable provider.
        """
        safe_domain = self._domain(domain)
        if safe_domain is None:
            return {"domain": str(domain), "provider": self.provider, "verdict": "not_eligible",
                    "message": "Local, invalid, single-label, or IP address — not sent externally."}
        status = self.status()
        if not status["configured"]:
            return {"domain": safe_domain, "provider": self.provider, "verdict": "not_configured", "message": status["detail"]}
        if self.provider != "virustotal":
            return {"domain": safe_domain, "provider": self.provider, "verdict": "unsupported",
                    "message": "Website reputation requires VirusTotal; AbuseIPDB only supports IP reputation."}
        cached = self._cached_domain(safe_domain)
        if cached:
            return cached
        try:
            request = Request(
                f"https://www.virustotal.com/api/v3/domains/{quote(safe_domain, safe='')}",
                headers={"x-apikey": self.api_key, "Accept": "application/json"},
            )
            with urlopen(request, timeout=8) as response:
                body = json.loads(response.read().decode("utf-8"))
            stats = body.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = max(0, int(stats.get("malicious", 0) or 0))
            suspicious = max(0, int(stats.get("suspicious", 0) or 0))
            harmless = max(0, int(stats.get("harmless", 0) or 0))
            verdict = "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else "no_detection")
            return self._save_domain(safe_domain, {"verdict": verdict, "malicious_engines": malicious,
                                                    "suspicious_engines": suspicious, "harmless_engines": harmless,
                                                    "message": "VirusTotal domain reputation result."})
        except HTTPError as exc:
            return self._save_domain(safe_domain, {"verdict": "error", "message": f"Reputation API returned HTTP {exc.code}."})
        except (URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            return self._save_domain(safe_domain, {"verdict": "error", "message": f"Reputation lookup failed: {type(exc).__name__}."})

    def lookup_ip(self, destination: object) -> dict:
        """Return a compact analyst-facing reputation result; never raise on API failure."""
        public_ip = self._public_ip(destination)
        if public_ip is None:
            return {"destination": str(destination), "provider": self.provider, "verdict": "not_eligible",
                    "message": "Private, local, multicast, or invalid address — not sent externally."}
        status = self.status()
        if not status["configured"]:
            return {"destination": public_ip, "provider": self.provider, "verdict": "not_configured",
                    "message": status["detail"]}
        cached = self._cached(public_ip)
        if cached:
            return cached
        try:
            if self.provider == "virustotal":
                request = Request(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{public_ip}",
                    headers={"x-apikey": self.api_key, "Accept": "application/json"},
                )
                with urlopen(request, timeout=8) as response:
                    body = json.loads(response.read().decode("utf-8"))
                stats = body.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = max(0, int(stats.get("malicious", 0) or 0))
                suspicious = max(0, int(stats.get("suspicious", 0) or 0))
                harmless = max(0, int(stats.get("harmless", 0) or 0))
                verdict = "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else "no_detection")
                return self._save(public_ip, {"verdict": verdict, "malicious_engines": malicious,
                                              "suspicious_engines": suspicious, "harmless_engines": harmless,
                                              "message": "VirusTotal IP reputation result."})
            query = urlencode({"ipAddress": public_ip, "maxAgeInDays": 90})
            request = Request(
                f"https://api.abuseipdb.com/api/v2/check?{query}",
                headers={"Key": self.api_key, "Accept": "application/json"},
            )
            with urlopen(request, timeout=8) as response:
                body = json.loads(response.read().decode("utf-8"))
            data = body.get("data", {})
            confidence = max(0, min(100, int(data.get("abuseConfidenceScore", 0) or 0)))
            reports = max(0, int(data.get("totalReports", 0) or 0))
            verdict = "malicious" if confidence >= 75 else ("suspicious" if confidence >= 25 else "no_detection")
            return self._save(public_ip, {"verdict": verdict, "abuse_confidence": confidence,
                                          "reports": reports, "message": "AbuseIPDB IP reputation result."})
        except HTTPError as exc:
            return self._save(public_ip, {"verdict": "error", "message": f"Reputation API returned HTTP {exc.code}."})
        except (URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            return self._save(public_ip, {"verdict": "error", "message": f"Reputation lookup failed: {type(exc).__name__}."})

    def enrich_high_risk_flows(self, flows: list[dict], maximum: int = 3) -> dict[str, dict]:
        """Look up at most a few new public destinations per dashboard refresh."""
        results: dict[str, dict] = {}
        if not self.status()["configured"]:
            return results
        for flow in flows:
            if len(results) >= maximum:
                break
            destination = self._public_ip(flow.get("destination", ""))
            if not destination or destination in results:
                continue
            results[destination] = self.lookup_ip(destination)
        return results
