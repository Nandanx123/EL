"""Optional Gemini-assisted review for high-risk SentinelX flow evidence.

Gemini is used as a secondary analyst aid, never as a source of truth.  It
receives a minimized flow-evidence summary without raw source/destination IP
addresses, packet payloads, credentials, or user content.  Its output is
bounded to a small JSON schema, validated locally, cached, and displayed as
advisory context alongside the deterministic model/risk evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class GeminiTriageService:
    """Run bounded, privacy-minimized Gemini triage on one flow at a time."""

    CACHE_SECONDS = 60 * 60
    ERROR_CACHE_SECONDS = 5 * 60
    DEFAULT_MODEL = "gemini-3.5-flash-lite"
    ASSESSMENTS = {"benign", "suspicious", "likely_malicious", "insufficient_evidence"}
    SEVERITIES = {"low", "medium", "high", "critical"}
    ACTIONS = {"monitor", "investigate", "block_requires_approval"}

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.api_key = (
            os.getenv("SENTINELX_GEMINI_API_KEY", "").strip()
            or os.getenv("GEMINI_API_KEY", "").strip()
        )
        self.model = os.getenv("SENTINELX_GEMINI_MODEL", self.DEFAULT_MODEL).strip() or self.DEFAULT_MODEL
        self.database = self.root / "data" / "live" / "gemini_triage.sqlite3"
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS gemini_triage_cache (
                    evidence_hash TEXT PRIMARY KEY, checked_at REAL NOT NULL,
                    payload TEXT NOT NULL
                )"""
            )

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

    def status(self) -> dict:
        placeholder_key = self.api_key.casefold() in {
            "paste_your_gemini_api_key_here",
            "your_gemini_api_key",
            "replace_with_your_key",
        }
        configured = bool(self.api_key) and not placeholder_key
        return {
            "configured": configured,
            "model": self.model,
            "detail": (
                f"Gemini AI triage is enabled with {self.model}."
                if configured else (
                    "Gemini AI triage is disabled: replace the example GEMINI_API_KEY value in .env with a real key from Google AI Studio."
                    if placeholder_key else
                    "Gemini AI triage is disabled. Set SENTINELX_GEMINI_API_KEY or GEMINI_API_KEY."
                )
            ),
            "privacy_note": (
                "Gemini receives sanitized flow metadata and evidence only; SentinelX omits raw IP addresses, "
                "packet payloads, credentials, and user content."
            ),
        }

    @staticmethod
    def _number(value: object, default: float = 0.0) -> float:
        try:
            number = float(value)
            return number if number == number and abs(number) != float("inf") else default
        except (TypeError, ValueError):
            return default

    def _evidence(self, flow: dict) -> dict:
        """Keep only non-identifying data required for an AI triage summary."""
        probabilities = flow.get("class_probabilities", [])
        class_scores = []
        if isinstance(probabilities, list):
            for item in probabilities[:6]:
                if isinstance(item, dict):
                    class_scores.append({
                        "class": str(item.get("class", ""))[:50],
                        "probability": round(max(0.0, min(1.0, self._number(item.get("probability")))), 4),
                    })
        shap = []
        for item in (flow.get("explanation", []) or [])[:5]:
            if isinstance(item, dict):
                shap.append({
                    "feature": str(item.get("feature", ""))[:80],
                    "contribution": round(self._number(item.get("contribution")), 5),
                })
        return {
            "protocol": str(flow.get("protocol", ""))[:20],
            "destination_port": str(flow.get("destination_port", ""))[:12],
            "model_verdict": str(flow.get("model_verdict", "Unclassified"))[:60],
            "attack_type": str(flow.get("attack_type", ""))[:60],
            "attack_probability": round(max(0.0, min(1.0, self._number(flow.get("attack_probability")))), 4),
            "classification_confidence": round(max(0.0, min(1.0, self._number(flow.get("classification_confidence")))), 4),
            "risk_score": round(max(0.0, min(100.0, self._number(flow.get("risk_score")))), 1),
            "risk_level": str(flow.get("risk_level", "Unscored"))[:20],
            "behavior_indicators": [str(value)[:180] for value in str(flow.get("indicators", "")).split(";") if str(value).strip()][:8],
            "risk_factors": [str(value)[:180] for value in (flow.get("risk_factors", []) or [])[:6]],
            "class_scores": class_scores,
            "top_shap_features": shap,
            "novelty_score": round(self._number(flow.get("novelty_score")), 5) if flow.get("novelty_score") is not None else None,
        }

    @staticmethod
    def _hash(evidence: dict) -> str:
        encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _cache_hash(self, evidence: dict) -> str:
        """Keep error/success caches isolated when the model or API key changes."""
        key_fingerprint = hashlib.sha256(self.api_key.encode("utf-8")).hexdigest()[:16]
        return self._hash({"model": self.model, "key_fingerprint": key_fingerprint, "evidence": evidence})

    def _cached(self, evidence_hash: str) -> dict | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT checked_at,payload FROM gemini_triage_cache WHERE evidence_hash=?", (evidence_hash,)
            ).fetchone()
        if not row:
            return None
        checked_at, raw = row
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            return None
        ttl = self.ERROR_CACHE_SECONDS if payload.get("state") == "error" else self.CACHE_SECONDS
        return payload if time.time() - float(checked_at) < ttl else None

    def _save(self, evidence_hash: str, payload: dict) -> dict:
        result = {**payload, "model": self.model, "checked_at": time.time()}
        with self._connection() as conn:
            conn.execute(
                """INSERT INTO gemini_triage_cache(evidence_hash,checked_at,payload) VALUES(?,?,?)
                ON CONFLICT(evidence_hash) DO UPDATE SET checked_at=excluded.checked_at,payload=excluded.payload""",
                (evidence_hash, result["checked_at"], json.dumps(result)),
            )
        return result

    @classmethod
    def _schema(cls) -> dict:
        return {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "assessment": {"type": "string", "enum": sorted(cls.ASSESSMENTS)},
                "severity": {"type": "string", "enum": sorted(cls.SEVERITIES)},
                "confidence": {"type": "number"},
                "summary": {"type": "string"},
                "recommended_action": {"type": "string", "enum": sorted(cls.ACTIONS)},
                "rationale": {"type": "array", "items": {"type": "string"}},
                "limitations": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["assessment", "severity", "confidence", "summary", "recommended_action", "rationale", "limitations"],
        }

    def _validate(self, value: object) -> dict:
        if not isinstance(value, dict):
            raise ValueError("Gemini returned a non-object response.")
        assessment = str(value.get("assessment", "insufficient_evidence")).casefold()
        severity = str(value.get("severity", "low")).casefold()
        action = str(value.get("recommended_action", "investigate")).casefold()
        if assessment not in self.ASSESSMENTS or severity not in self.SEVERITIES or action not in self.ACTIONS:
            raise ValueError("Gemini response did not meet the expected triage schema.")
        rationale = value.get("rationale", [])
        limitations = value.get("limitations", [])
        return {
            "state": "ready",
            "assessment": assessment,
            "severity": severity,
            "confidence": round(max(0.0, min(1.0, self._number(value.get("confidence")))), 3),
            "summary": str(value.get("summary", ""))[:700],
            "recommended_action": action,
            "rationale": [str(item)[:240] for item in rationale[:5]] if isinstance(rationale, list) else [],
            "limitations": [str(item)[:240] for item in limitations[:4]] if isinstance(limitations, list) else [],
        }

    def triage_flow(self, flow: dict) -> dict:
        """Return a validated Gemini assessment; API errors stay visible and non-fatal."""
        status = self.status()
        if not status["configured"]:
            return {"state": "not_configured", "message": status["detail"], "model": self.model}
        evidence = self._evidence(flow)
        evidence_hash = self._cache_hash(evidence)
        cached = self._cached(evidence_hash)
        if cached:
            return cached
        prompt = (
            "You are a SOC analyst performing cautious secondary triage. Analyze only the supplied "
            "network-flow metadata. Do not claim a confirmed intrusion, exploit, malware infection, "
            "or attribution. Do not propose autonomous containment. Prefer insufficient_evidence when "
            "the evidence is weak. A block recommendation must always be block_requires_approval. "
            "Return the requested JSON only.\n\nSANITIZED FLOW EVIDENCE:\n" + json.dumps(evidence, sort_keys=True)
        )
        request_payload = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0,
                "candidateCount": 1,
                "maxOutputTokens": 700,
                "responseMimeType": "application/json",
                "responseJsonSchema": self._schema(),
            },
        }
        request = Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            data=json.dumps(request_payload).encode("utf-8"),
            headers={"x-goog-api-key": self.api_key, "Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=12) as response:
                payload = json.loads(response.read().decode("utf-8"))
            candidates = payload.get("candidates", [])
            text = candidates[0]["content"]["parts"][0]["text"] if candidates else ""
            return self._save(evidence_hash, self._validate(json.loads(text)))
        except HTTPError as exc:
            # Do not display the provider's raw error body: it may be noisy and is
            # not necessary for an analyst.  These messages cover the actionable
            # configuration cases without exposing secrets.
            messages = {
                400: "Gemini rejected the request. Verify that GEMINI_API_KEY is a real AI Studio key and that the selected model is available to that key.",
                401: "Gemini rejected the API key. Create or copy a valid key from Google AI Studio.",
                403: "This Gemini key or project is not permitted to use the selected model.",
                404: "The selected Gemini model is unavailable. Choose a model listed for this API key in Google AI Studio.",
                429: "Gemini rate limit reached. Wait and try again later.",
            }
            return self._save(evidence_hash, {"state": "error", "message": messages.get(exc.code, f"Gemini API returned HTTP {exc.code}.")})
        except (URLError, TimeoutError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            return self._save(evidence_hash, {"state": "error", "message": f"Gemini triage failed: {type(exc).__name__}."})

    def triage_high_risk_flows(self, flows: list[dict], maximum: int = 1) -> dict[int, dict]:
        """Automatically triage at most one eligible flow during a dashboard refresh."""
        results: dict[int, dict] = {}
        if not self.status()["configured"]:
            return results
        for index, flow in enumerate(flows):
            if len(results) >= maximum:
                break
            verdict = str(flow.get("model_verdict", ""))
            if verdict not in {"Likely attack", "Unknown anomaly"}:
                continue
            if str(flow.get("risk_level", "")).casefold() not in {"high", "critical"}:
                continue
            results[index] = self.triage_flow(flow)
        return results
