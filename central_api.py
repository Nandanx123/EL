"""Authenticated ingestion API for remote SentinelX host sensors."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from src.utils.central_sensor_store import CentralSensorStore

ROOT = Path(__file__).resolve().parent
MAX_REQUEST_BYTES = 2_000_000
store = CentralSensorStore(ROOT)
app = FastAPI(title="SentinelX Sensor Ingestion", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def cap_body_size(request: Request, call_next):
    length = request.headers.get("content-length", "")
    if length.isdigit() and int(length) > MAX_REQUEST_BYTES:
        return JSONResponse({"detail": "Request body is too large."}, status_code=413)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def _authenticate(sensor_id: str, request: Request) -> None:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token or not store.authenticate(sensor_id, token):
        raise HTTPException(status_code=401, detail="Invalid sensor credentials.")


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinelx-ingestion"}


@app.post("/v1/sensors/{sensor_id}/heartbeat")
async def heartbeat(sensor_id: str, request: Request):
    _authenticate(sensor_id, request)
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("Expected a JSON object.")
        state = str(payload.get("state", "capturing"))
        interface = str(payload.get("interface", ""))
        packets = int(payload.get("packets", 0))
        started_at = payload.get("started_at")
        started_at = float(started_at) if started_at is not None else None
        error = str(payload.get("error", ""))
        interfaces = payload.get("interfaces", [])
        if not isinstance(interfaces, list):
            raise ValueError("interfaces must be an array.")
        store.heartbeat(sensor_id, state=state, interface=interface, packets=packets,
                        started_at=started_at, error=error, interfaces=interfaces)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True}


@app.get("/v1/sensors/{sensor_id}/commands")
async def sensor_command(sensor_id: str, request: Request):
    _authenticate(sensor_id, request)
    return {"command": store.claim_command(sensor_id)}


@app.post("/v1/sensors/{sensor_id}/commands/{command_id}/ack")
async def acknowledge_command(sensor_id: str, command_id: str, request: Request):
    _authenticate(sensor_id, request)
    try:
        payload = await request.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("ok"), bool):
            raise ValueError("Expected a JSON object with boolean 'ok'.")
        store.complete_command(sensor_id, command_id, ok=payload["ok"], error=str(payload.get("error", "")))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True}


@app.post("/v1/sensors/{sensor_id}/flows")
async def flows(sensor_id: str, request: Request):
    _authenticate(sensor_id, request)
    try:
        payload = await request.json()
        events = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list):
            raise ValueError("Expected an events array.")
        accepted = store.ingest(sensor_id, events)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "accepted": accepted}
