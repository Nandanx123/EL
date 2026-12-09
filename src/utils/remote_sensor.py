"""Capture authorized host traffic and forward completed flow records centrally."""
from __future__ import annotations

import json
import os
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from src.utils.live_capture import LiveBehaviorMonitor, LiveCapture
from src.utils.live_classifier import LiveFlowClassifier, fuse_behavior_evidence


class RemoteSensorClient:
    def __init__(self, base_url: str, sensor_id: str, token: str):
        self.base_url = base_url.rstrip("/")
        self.sensor_id = sensor_id
        self.token = token
        if not self.base_url.startswith("https://") and not self.base_url.startswith(("http://127.0.0.1", "http://localhost")):
            raise ValueError("Remote sensor transport requires HTTPS. HTTP is allowed only for loopback development.")

    def _post(self, route: str, payload: dict) -> dict:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = Request(
            f"{self.base_url}/v1/sensors/{self.sensor_id}/{route}", data=data,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))

    def _get(self, route: str) -> dict:
        request = Request(
            f"{self.base_url}/v1/sensors/{self.sensor_id}/{route}",
            headers={"Authorization": f"Bearer {self.token}"}, method="GET",
        )
        with urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))

    def heartbeat(self, *, state: str, interface: str, packets: int,
                  started_at: float | None = None, error: str = "", interfaces: list[str] | None = None) -> None:
        self._post(
            "heartbeat",
            {"state": state, "interface": interface, "packets": packets,
             "started_at": started_at, "error": error[:1000], "interfaces": interfaces or []},
        )

    def poll_command(self) -> dict | None:
        return self._get("commands").get("command")

    def acknowledge(self, command_id: str, *, ok: bool, error: str = "") -> None:
        self._post(f"commands/{command_id}/ack", {"ok": ok, "error": error[:1000]})

    def send_flows(self, events: list[dict]) -> int:
        sent = 0
        for offset in range(0, len(events), 100):
            result = self._post("flows", {"events": events[offset:offset + 100]})
            sent += int(result.get("accepted", 0))
        return sent


def run_remote_sensor(root: str, interface: str | None = None) -> None:
    base_url = os.getenv("SENTINELX_CENTRAL_URL", "").strip()
    sensor_id = os.getenv("SENTINELX_SENSOR_ID", "").strip()
    token = os.getenv("SENTINELX_SENSOR_TOKEN", "").strip()
    if not all((base_url, sensor_id, token)):
        raise RuntimeError("Set SENTINELX_CENTRAL_URL, SENTINELX_SENSOR_ID, and SENTINELX_SENSOR_TOKEN before starting the sensor agent.")
    client = RemoteSensorClient(base_url, sensor_id, token)
    from scapy.all import get_if_list
    interfaces = list(dict.fromkeys(str(item).strip() for item in get_if_list() if str(item).strip()))
    if interface and interface not in interfaces:
        raise RuntimeError(f"Configured interface is not available: {interface}")
    monitor = LiveBehaviorMonitor()
    classifier = LiveFlowClassifier(root)
    capture: LiveCapture | None = None
    selected_interface = ""
    started_at: float | None = None
    last_packets = 0
    last_heartbeat = 0.0
    last_publish_error = 0.0
    pending_events: list[dict] = []
    print(f"Sensor agent connected to {base_url}; {len(interfaces)} capture interface(s) available.", flush=True)
    print("Start and stop capture from the authenticated SentinelX dashboard. Press Ctrl+C to exit this agent.", flush=True)
    try:
        while True:
            now = time.time()
            if capture and capture.running:
                rows = capture.read_new_rows()
                for row in rows:
                    indicators = monitor.evaluate(row)
                    pending_events.append({"record": row, "indicators": indicators,
                                           "model_result": fuse_behavior_evidence(classifier.classify(row), indicators)})
                if len(pending_events) > 10_000:
                    removed = len(pending_events) - 10_000
                    del pending_events[:removed]
                    print(f"Central service unavailable; dropped {removed} oldest queued flow(s).", flush=True)
            if pending_events:
                try:
                    accepted = client.send_flows(pending_events[:100])
                    del pending_events[:accepted]
                except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
                    if now - last_publish_error >= 10:
                        print(f"Central service not reachable; will retry: {type(exc).__name__}: {exc}", flush=True)
                        last_publish_error = now
            if now - last_heartbeat >= 3:
                try:
                    running = bool(capture and capture.running)
                    failed = bool(capture and capture.process and capture.process.returncode not in (None, 0))
                    state = "capturing" if running else "error" if failed else "stopped"
                    err = capture.recent_log(1000) if failed else ""
                    if running:
                        last_packets = capture.packet_count()
                    client.heartbeat(state=state, interface=selected_interface if running else "",
                                     packets=last_packets,
                                     started_at=started_at if running else None, error=err, interfaces=interfaces)
                except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
                    if now - last_publish_error >= 10:
                        print(f"Central heartbeat failed; will retry: {type(exc).__name__}: {exc}", flush=True)
                        last_publish_error = now
                last_heartbeat = now
            try:
                command = client.poll_command()
            except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
                if now - last_publish_error >= 10:
                    print(f"Command connection failed; retrying: {type(exc).__name__}: {exc}", flush=True)
                    last_publish_error = now
                time.sleep(1)
                continue
            if command:
                command_id = str(command.get("command_id", ""))
                try:
                    action = command.get("command")
                    if action == "start":
                        target = str(command.get("interface", ""))
                        if target not in interfaces:
                            raise ValueError("Requested interface is no longer available on this host.")
                        if capture and capture.running:
                            raise RuntimeError("Capture is already running.")
                        capture = LiveCapture(root)
                        capture.start(target)
                        selected_interface = target
                        started_at = time.time()
                        last_packets = 0
                        client.heartbeat(state="capturing", interface=target, packets=0,
                                         started_at=started_at, interfaces=interfaces)
                        print(f"Capturing authorized traffic on {target}.", flush=True)
                    elif action == "stop":
                        if capture:
                            capture.stop()
                            last_packets = capture.packet_count()
                            rows = capture.read_new_rows()
                            for row in rows:
                                indicators = monitor.evaluate(row)
                                pending_events.append({"record": row, "indicators": indicators,
                                                       "model_result": fuse_behavior_evidence(classifier.classify(row), indicators)})
                            while pending_events:
                                accepted = client.send_flows(pending_events[:100])
                                if accepted <= 0:
                                    break
                                del pending_events[:accepted]
                        selected_interface = ""
                        started_at = None
                        client.heartbeat(state="stopped", interface="", packets=last_packets, interfaces=interfaces)
                        print("Capture stopped from dashboard.", flush=True)
                    else:
                        raise ValueError("Unknown sensor command.")
                    client.acknowledge(command_id, ok=True)
                except Exception as exc:
                    message = f"{type(exc).__name__}: {exc}"
                    try:
                        if capture and not capture.running:
                            capture_error = capture.recent_log(1000)
                            if capture_error:
                                message = capture_error[-1000:]
                        client.heartbeat(state="error", interface=selected_interface, packets=0,
                                         started_at=started_at, error=message, interfaces=interfaces)
                        client.acknowledge(command_id, ok=False, error=message)
                    except Exception as publish_exc:
                        print(f"Could not report command failure: {publish_exc}", flush=True)
                    print(f"Sensor command failed: {message}", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping remote sensor...", flush=True)
    finally:
        if capture:
            capture.stop()
        try:
            client.heartbeat(state="stopped", interface="", packets=last_packets, interfaces=interfaces)
        except Exception as exc:
            print(f"Could not publish final sensor status: {type(exc).__name__}: {exc}", flush=True)
