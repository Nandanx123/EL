"""Loopback-only control agent for the shared privileged packet sensor."""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from src.utils.live_capture import LiveBehaviorMonitor, LiveCapture
from src.utils.live_classifier import LiveFlowClassifier, fuse_behavior_evidence
from src.utils.live_session import reset_local_live_session
from src.utils.live_store import LiveSensorStore
from src.utils.threat_intel import ThreatIntelService
from src.utils.website_monitor import WebsiteReputationMonitor

CONTROL_HOST = "127.0.0.1"
CONTROL_PORT = int(os.getenv("SENTINELX_SENSOR_CONTROL_PORT", "8765"))
MAX_BODY_BYTES = 4096


class TemporaryFirewallBlocks:
    """Manage narrowly scoped, time-limited outbound firewall rules.

    This class is used only inside the already-elevated, loopback-only sensor
    agent.  It rejects non-public destinations and uses an allowlisted command
    argument list (never a shell command).
    """

    RULE_PREFIX = "SentinelX temporary block"
    MAX_MINUTES = 120

    def __init__(self, root: str | Path):
        self.path = Path(root).resolve() / "data" / "live" / "temporary_blocks.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    @staticmethod
    def _public_ip(value: object) -> str:
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError as exc:
            raise ValueError("Enter a valid destination IP address.") from exc
        if (
            not address.is_global
            or address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
        ):
            raise ValueError("Only public destination IPs can be blocked. Local, private, multicast, and reserved addresses are protected.")
        return str(address)

    @staticmethod
    def _default_gateways() -> set[str]:
        """Read IPv4 gateways from the routing table without exposing a shell."""
        if os.name != "nt":
            return set()
        try:
            result = subprocess.run(
                ["route", "print", "-4"], capture_output=True, text=True,
                timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return set()
        gateways: set[str] = set()
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0] == "0.0.0.0" and fields[1] == "0.0.0.0":
                try:
                    gateways.add(str(ipaddress.ip_address(fields[2])))
                except ValueError:
                    continue
        return gateways

    @classmethod
    def _rule_name(cls, destination: str) -> str:
        return f"{cls.RULE_PREFIX} {destination}"

    def _load(self) -> list[dict]:
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
            return value if isinstance(value, list) else []
        except (OSError, ValueError, TypeError):
            return []

    def _save(self, entries: list[dict]) -> None:
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        temp.replace(self.path)

    @staticmethod
    def _run(arguments: list[str]) -> None:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=12, check=False)
        if result.returncode != 0:
            message = (result.stderr or result.stdout or "Windows Firewall command failed.").strip()
            raise RuntimeError(message[:500])

    def _delete_rule(self, destination: str) -> None:
        self._run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={self._rule_name(destination)}"])

    def cleanup_expired(self) -> None:
        with self._lock:
            now = time.time()
            remaining = []
            for entry in self._load():
                if float(entry.get("expires_at", 0) or 0) <= now:
                    try:
                        self._delete_rule(str(entry.get("destination", "")))
                    except (RuntimeError, ValueError):
                        # Retain no stale state: a missing firewall rule is safe.
                        pass
                else:
                    remaining.append(entry)
            self._save(remaining)

    def status(self) -> dict:
        self.cleanup_expired()
        entries = self._load()
        now = time.time()
        blocks = []
        for entry in entries:
            remaining = max(0, int((float(entry.get("expires_at", now)) - now + 59) // 60))
            blocks.append({**entry, "remaining_minutes": remaining})
        return {"supported": os.name == "nt", "blocks": blocks}

    def block(self, destination: object, duration_minutes: object = 15, reason: object = "") -> dict:
        if os.name != "nt":
            raise RuntimeError("Temporary firewall blocks are available only on Windows sensor hosts.")
        address = self._public_ip(destination)
        if address in self._default_gateways():
            raise ValueError("The default network gateway is protected and cannot be blocked.")
        try:
            minutes = int(duration_minutes)
        except (TypeError, ValueError) as exc:
            raise ValueError("Block duration must be a whole number of minutes.") from exc
        minutes = max(1, min(self.MAX_MINUTES, minutes))
        with self._lock:
            self.cleanup_expired()
            entries = [entry for entry in self._load() if entry.get("destination") != address]
            try:
                self._delete_rule(address)
            except RuntimeError:
                pass
            self._run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={self._rule_name(address)}", "dir=out", f"remoteip={address}",
                "action=block", "enable=yes", "profile=any",
            ])
            entry = {
                "destination": address,
                "created_at": time.time(),
                "expires_at": time.time() + minutes * 60,
                "duration_minutes": minutes,
                "reason": str(reason)[:180],
            }
            entries.append(entry)
            self._save(entries)
        return entry

    def unblock(self, destination: object) -> None:
        address = self._public_ip(destination)
        with self._lock:
            self._delete_rule(address)
            self._save([entry for entry in self._load() if entry.get("destination") != address])


class AutoContainmentPolicy:
    """Count qualifying alerts and add a temporary local outbound block.

    This is deliberately conservative.  A traffic-volume threshold alone does
    not establish that a website is hostile, so a flow must also have a High or
    Critical SentinelX risk result and an attack/anomaly verdict.  The policy
    is disabled by default and applies only to public destination IPs; the
    firewall class adds further gateway and address-scope protections.
    """

    QUALIFYING_VERDICTS = {"likely attack", "unknown anomaly"}

    def __init__(self, firewall_blocks: TemporaryFirewallBlocks):
        self.firewall_blocks = firewall_blocks
        self._lock = threading.RLock()
        self._events: dict[str, list[float]] = {}

    @staticmethod
    def _integer(name: str, default: int, minimum: int, maximum: int) -> int:
        try:
            value = int(os.getenv(name, str(default)))
        except (TypeError, ValueError):
            value = default
        return max(minimum, min(maximum, value))

    def settings(self) -> dict:
        enabled = os.getenv("SENTINELX_AUTO_CONTAINMENT_ENABLED", "0").strip().casefold() in {"1", "true", "yes", "on"}
        return {
            "enabled": enabled,
            "threshold": self._integer("SENTINELX_AUTO_CONTAINMENT_THRESHOLD", 20, 2, 500),
            "window_seconds": self._integer("SENTINELX_AUTO_CONTAINMENT_WINDOW_SECONDS", 60, 10, 3600),
            "duration_minutes": self._integer("SENTINELX_AUTO_CONTAINMENT_DURATION_MINUTES", 15, 1, TemporaryFirewallBlocks.MAX_MINUTES),
        }

    def status(self) -> dict:
        settings = self.settings()
        with self._lock:
            now = time.time()
            window = settings["window_seconds"]
            active_counts = {
                destination: len([item for item in timestamps if item >= now - window])
                for destination, timestamps in self._events.items()
            }
        return {**settings, "qualifying_flow_counts": active_counts}

    def observe(self, flow: dict) -> dict | None:
        """Record one classified flow and return a block entry only on action."""
        settings = self.settings()
        if not settings["enabled"]:
            return None
        verdict = str(flow.get("model_verdict", "")).strip().casefold()
        risk_level = str(flow.get("risk_level", "")).strip().casefold()
        if verdict not in self.QUALIFYING_VERDICTS or risk_level not in {"high", "critical"}:
            return None
        try:
            destination = self.firewall_blocks._public_ip(flow.get("destination", ""))
        except ValueError:
            return None
        with self._lock:
            now = time.time()
            cutoff = now - settings["window_seconds"]
            timestamps = [item for item in self._events.get(destination, []) if item >= cutoff]
            timestamps.append(now)
            self._events[destination] = timestamps
            if len(timestamps) < settings["threshold"]:
                return None
            active = self.firewall_blocks.status().get("blocks", [])
            if any(block.get("destination") == destination for block in active):
                return None
            entry = self.firewall_blocks.block(
                destination,
                settings["duration_minutes"],
                f"Automatic containment: {len(timestamps)} qualifying {risk_level} {verdict} flows in {settings['window_seconds']}s",
            )
            # Start a fresh observation window after response.  The active rule
            # prevents a repeated block while the temporary containment exists.
            self._events[destination] = []
            return entry


def _token_file(root: str | Path) -> Path:
    return Path(os.getenv("SENTINELX_SENSOR_TOKEN_FILE", str(Path(root) / ".sensor-control.token")))


def load_or_create_token(root: str | Path, create: bool = False) -> str:
    path = _token_file(root)
    if not path.exists():
        if not create:
            raise RuntimeError("Sensor control token is not ready. Start the Administrator sensor service first.")
        path.parent.mkdir(parents=True, exist_ok=True)
        token = secrets.token_urlsafe(48)
        try:
            with path.open("x", encoding="ascii") as handle:
                handle.write(token)
        except FileExistsError:
            token = path.read_text(encoding="ascii").strip()
        return token
    token = path.read_text(encoding="ascii").strip()
    if len(token) < 32:
        raise RuntimeError("Sensor control token file is invalid. Remove it and restart the Administrator sensor service.")
    return token


class SharedSensorController:
    """Own the single capture process and publish all output into shared storage."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.store = LiveSensorStore(self.root)
        self.classifier = LiveFlowClassifier(self.root)
        self._lock = threading.RLock()
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None
        self.flow_observer = None

    @staticmethod
    def interfaces() -> list[str]:
        from scapy.all import get_if_list

        return list(dict.fromkeys(str(item) for item in get_if_list() if str(item).strip()))

    def start(self, interface: str) -> None:
        interface = interface.strip()
        if not interface:
            raise ValueError("Select a network interface first.")
        if interface not in self.interfaces():
            raise ValueError("Choose an exact interface name from the detected interfaces list.")
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise RuntimeError("Shared capture is already running.")
            if not reset_local_live_session(self.root, store=self.store):
                raise RuntimeError("A live capture is still active. Stop it before starting a fresh session.")
            self._stop_event = threading.Event()
            self.store.update_status(state="starting", interface=interface, packets=0, started_at=time.time())
            self._thread = threading.Thread(
                target=self._capture_loop,
                args=(interface, self._stop_event),
                name="sentinelx-shared-capture",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            thread = self._thread
            stop_event = self._stop_event
        if thread and thread.is_alive() and stop_event:
            stop_event.set()
            thread.join(timeout=18)
            if thread.is_alive():
                raise TimeoutError("Capture is still stopping; check the sensor host console.")
        else:
            self.store.update_status(state="stopped")

    def _capture_loop(self, interface: str, stop_event: threading.Event) -> None:
        capture = LiveCapture(self.root)
        monitor = LiveBehaviorMonitor()
        started_at = time.time()

        def ingest() -> None:
            for record in capture.read_new_rows():
                indicators = monitor.evaluate(record)
                model_result = fuse_behavior_evidence(self.classifier.classify(record), indicators)
                stored_flow = self.store.add_flow(record, indicators, model_result)
                if self.flow_observer:
                    try:
                        self.flow_observer(stored_flow)
                    except Exception:
                        # A containment failure must never interrupt capture,
                        # classification, or persistence of this flow.
                        pass

        try:
            capture.start(interface)
            self.store.update_status(
                state="capturing", interface=interface, packets=0,
                started_at=started_at, log_path=str(capture.log_path or ""),
            )
            while not stop_event.wait(0.75) and capture.running:
                ingest()
                self.store.update_status(
                    state="capturing", interface=interface, packets=capture.packet_count(),
                    started_at=started_at, log_path=str(capture.log_path or ""),
                )
            if capture.running:
                capture.stop()
            ingest()
            return_code = capture.process.returncode if capture.process else 0
            failed = bool(return_code and not stop_event.is_set())
            error = capture.recent_log(1000) if failed else ""
            self.store.update_status(
                state="error" if failed else "stopped", interface=interface,
                packets=capture.packet_count(), started_at=started_at, error=error,
                log_path=str(capture.log_path or ""),
            )
        except Exception as exc:
            capture.stop()
            try:
                ingest()
                self.store.update_status(
                    state="error", interface=interface, packets=capture.packet_count(),
                    started_at=started_at, error=f"{type(exc).__name__}: {exc}",
                    log_path=str(capture.log_path or ""),
                )
            except Exception:
                pass

    def status(self) -> dict:
        status = self.store.snapshot(limit=1)["status"]
        status["live_classifier"] = self.classifier.status()
        return status

    def reset_session(self, *, allow_active: bool = False) -> bool:
        return reset_local_live_session(self.root, store=self.store, allow_active=allow_active)


def serve_control_agent(root: str | Path) -> None:
    root = Path(root).resolve()
    controller = SharedSensorController(root)
    firewall_blocks = TemporaryFirewallBlocks(root)
    auto_containment = AutoContainmentPolicy(firewall_blocks)
    website_monitor = WebsiteReputationMonitor(root, ThreatIntelService(root))
    controller.flow_observer = auto_containment.observe
    # sensor_service.py holds the singleton process lock before this function
    # runs, so no second local agent can be writing these files during reset.
    controller.reset_session(allow_active=True)
    token = load_or_create_token(root, create=True)

    class Handler(BaseHTTPRequestHandler):
        server_version = "SentinelXSensorControl/1.0"

        def _reply(self, code: int, payload: dict) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _browser_reply(self, code: int, payload: dict) -> None:
            """Reply to the companion extension; endpoint remains loopback-only."""
            data = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(data)

        def _sensor_status(self) -> dict:
            return {
                **controller.status(),
                "response": {
                    **firewall_blocks.status(),
                    "automatic_containment": auto_containment.status(),
                },
                "website_monitor": website_monitor.status(),
            }

        def _authorized(self) -> bool:
            supplied = self.headers.get("X-SentinelX-Token", "")
            return bool(supplied) and hmac.compare_digest(supplied, token)

        def do_GET(self) -> None:
            if not self._authorized():
                self._reply(401, {"error": "Unauthorized sensor control request."})
                return
            try:
                if self.path == "/interfaces":
                    self._reply(200, {"interfaces": controller.interfaces()})
                elif self.path == "/status":
                    self._reply(200, {"status": self._sensor_status()})
                elif self.path == "/response/status":
                    self._reply(200, {
                        **firewall_blocks.status(),
                        "automatic_containment": auto_containment.status(),
                    })
                elif self.path == "/browser/status":
                    self._reply(200, website_monitor.status())
                else:
                    self._reply(404, {"error": "Unknown sensor control route."})
            except Exception as exc:
                self._reply(500, {"error": f"{type(exc).__name__}: {exc}"})

        def do_OPTIONS(self) -> None:
            if self.path == "/browser/visit":
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Max-Age", "600")
                self.end_headers()
            else:
                self._reply(404, {"error": "Unknown sensor control route."})

        def do_POST(self) -> None:
            # The extension endpoint is intentionally not token-authenticated:
            # a browser extension cannot safely hold the privileged control
            # token. It is bound to loopback and offers only reputation logging,
            # never sensor, firewall, or user-management action.
            browser_visit = self.path == "/browser/visit"
            if not browser_visit and not self._authorized():
                self._reply(401, {"error": "Unauthorized sensor control request."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > MAX_BODY_BYTES:
                    (self._browser_reply if browser_visit else self._reply)(413, {"error": "Request body is too large."})
                    return
                payload = json.loads(self.rfile.read(length) or b"{}")
                if browser_visit:
                    # Hostname only. Do not accept or retain full URLs.
                    self._browser_reply(200, website_monitor.observe_domain(payload.get("domain", "")))
                elif self.path == "/start":
                    controller.start(str(payload.get("interface", "")))
                    self._reply(202, {"ok": True, "state": "starting"})
                elif self.path == "/stop":
                    controller.stop()
                    self._reply(200, {"ok": True, "state": "stopped"})
                elif self.path == "/response/block":
                    entry = firewall_blocks.block(
                        payload.get("destination", ""),
                        payload.get("duration_minutes", 15),
                        payload.get("reason", "SentinelX analyst-approved response"),
                    )
                    self._reply(200, {"ok": True, "block": entry})
                elif self.path == "/response/unblock":
                    firewall_blocks.unblock(payload.get("destination", ""))
                    self._reply(200, {"ok": True})
                else:
                    self._reply(404, {"error": "Unknown sensor control route."})
            except (ValueError, RuntimeError, TimeoutError) as exc:
                (self._browser_reply if browser_visit else self._reply)(409, {"error": str(exc)})
            except Exception as exc:
                (self._browser_reply if browser_visit else self._reply)(500, {"error": f"{type(exc).__name__}: {exc}"})

        def log_message(self, _format: str, *_args) -> None:
            return

    server = ThreadingHTTPServer((CONTROL_HOST, CONTROL_PORT), Handler)
    server.daemon_threads = True
    print(f"SentinelX sensor control agent listening on {CONTROL_HOST}:{CONTROL_PORT}", flush=True)
    print("The agent is loopback-only. Use the dashboard Start/Stop buttons to control the shared sensor.", flush=True)
    print("Keep this Administrator terminal open. Press Ctrl+C to stop the agent.", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            controller.stop()
        except Exception:
            pass
        server.server_close()


class SensorControlClient:
    """Server-side dashboard client; token never enters browser-visible state."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.base_url = os.getenv("SENTINELX_SENSOR_CONTROL_URL", f"http://{CONTROL_HOST}:{CONTROL_PORT}").rstrip("/")

    def _request(self, path: str, payload: dict | None = None) -> dict:
        token = load_or_create_token(self.root, create=False)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = Request(
            self.base_url + path, data=data,
            headers={"X-SentinelX-Token": token, "Content-Type": "application/json"},
            method="POST" if data is not None else "GET",
        )
        try:
            with urlopen(request, timeout=3) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            try:
                message = json.loads(exc.read().decode("utf-8")).get("error", str(exc))
            except Exception:
                message = str(exc)
            raise RuntimeError(message) from exc
        except URLError as exc:
            raise RuntimeError("Sensor agent is offline. Start it from an Administrator PowerShell on the sensor host.") from exc

    def interfaces(self) -> list[str]:
        return self._request("/interfaces").get("interfaces", [])

    def status(self) -> dict:
        return self._request("/status").get("status", {})

    def start(self, interface: str) -> None:
        self._request("/start", {"interface": interface})

    def stop(self) -> None:
        self._request("/stop", {})

    def response_status(self) -> dict:
        return self._request("/response/status")

    def block_destination(self, destination: str, duration_minutes: int, reason: str) -> dict:
        return self._request("/response/block", {
            "destination": destination,
            "duration_minutes": int(duration_minutes),
            "reason": reason,
        }).get("block", {})

    def unblock_destination(self, destination: str) -> None:
        self._request("/response/unblock", {"destination": destination})
