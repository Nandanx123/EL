"""Manage a local CICFlowMeter capture process for the Streamlit monitor.

Live capture is opt-in and requires CICFlowMeter plus the platform's packet
capture driver (Npcap on Windows). This module only owns process lifecycle and
does not assign attack labels to observed traffic.
"""

from __future__ import annotations

import os
import csv
import io
import importlib.util
import json
import subprocess
import sys
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path


class LiveCapture:
    """Start/stop CICFlowMeter and expose its append-only flow CSV."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.output_path: Path | None = None
        self.log_path: Path | None = None
        self.status_path: Path | None = None
        self.process: subprocess.Popen | None = None
        self._log_handle = None
        self._csv_offset = 0
        self._csv_partial = ""
        self._csv_header: list[str] | None = None

    @property
    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def start(self, interface: str) -> Path:
        """Start a fresh capture on *interface* and return the output CSV."""
        if self.running:
            raise RuntimeError("A live capture is already running.")
        if not interface.strip():
            raise ValueError("Enter the exact network interface name.")

        if importlib.util.find_spec("cicflowmeter") is None:
            raise FileNotFoundError(
                "CICFlowMeter is not installed for the sensor Python environment. "
                "Install it with: powershell -NoProfile -ExecutionPolicy Bypass "
                "-File .\\scripts\\setup_sensor_windows.ps1"
            )

        capture_dir = self.root / "data" / "live"
        capture_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.output_path = capture_dir / f"flows-{stamp}.csv"
        self.log_path = capture_dir / f"capture-{stamp}.log"
        self.status_path = capture_dir / f"status-{stamp}.json"
        self._csv_offset = 0
        self._csv_partial = ""
        self._csv_header = None
        self._log_handle = self.log_path.open("a", encoding="utf-8", errors="replace")

        command = [
            sys.executable, "-m", "src.utils.cicflowmeter_runner",
            "--interface", interface.strip(),
            "--csv", str(self.output_path),
            "--status", str(self.status_path),
        ]
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        try:
            self.process = subprocess.Popen(
                command,
                cwd=self.root,
                stdin=subprocess.DEVNULL,
                stdout=self._log_handle,
                stderr=subprocess.STDOUT,
                creationflags=flags,
                start_new_session=(os.name != "nt"),
            )
        except Exception:
            self._close_log()
            self.process = None
            raise
        return self.output_path

    def read_new_rows(self) -> list[dict[str, str]]:
        """Incrementally read complete CSV records without rescanning history."""
        if self.output_path is None or not self.output_path.exists():
            return []
        try:
            with self.output_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
                fh.seek(self._csv_offset)
                chunk = fh.read()
                self._csv_offset = fh.tell()
        except OSError:
            return []
        if not chunk:
            return []

        text = self._csv_partial + chunk
        last_newline = text.rfind("\n")
        if last_newline < 0:
            self._csv_partial = text
            return []
        complete = text[:last_newline + 1]
        self._csv_partial = text[last_newline + 1:]
        records = list(csv.reader(io.StringIO(complete, newline="")))
        records = [record for record in records if record]
        if not records:
            return []
        if self._csv_header is None:
            self._csv_header = [name.strip() for name in records.pop(0)]
        rows = []
        for values in records:
            if len(values) == len(self._csv_header):
                rows.append(dict(zip(self._csv_header, values)))
        return rows

    def stop(self, timeout: float = 12.0) -> None:
        """Ask CICFlowMeter to flush and exit, then force-stop if necessary."""
        proc = self.process
        if proc is None:
            self._close_log()
            return
        if proc.poll() is None:
            try:
                if os.name == "nt":
                    proc.send_signal(signal_ctrl_break())
                else:
                    proc.terminate()
                proc.wait(timeout=timeout)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
                proc.wait(timeout=3)
        self.process = None
        self._close_log()

    def status(self) -> str:
        if self.process is None:
            return "Stopped"
        code = self.process.poll()
        return "Capturing" if code is None else f"Exited (code {code})"

    def packet_count(self) -> int:
        if self.status_path is None or not self.status_path.exists():
            return 0
        try:
            return int(json.loads(self.status_path.read_text(encoding="utf-8")).get("packets", 0))
        except (OSError, ValueError, TypeError):
            return 0

    def recent_log(self, limit: int = 3000) -> str:
        if self.log_path is None or not self.log_path.exists():
            return ""
        try:
            with self.log_path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(max(0, self.log_path.stat().st_size - limit))
                return fh.read()
        except OSError:
            return ""

    def _close_log(self) -> None:
        if self._log_handle is not None:
            self._log_handle.close()
            self._log_handle = None


class LiveBehaviorMonitor:
    """Stateful, explainable flow-pattern detections for analyst review.

    These rules detect traffic patterns from flow metadata. They cannot inspect
    encrypted payloads or confirm successful authentication/compromise.
    """

    AUTH_PORTS = {21, 22, 23, 25, 110, 143, 389, 445, 587, 636, 993, 995, 1433, 3306, 3389, 5432, 5900}
    WEB_PORTS = {80, 443, 8000, 8080, 8443}

    def __init__(self, window_seconds: int = 60, port_scan_threshold: int = 20,
                 auth_burst_threshold: int = 10, web_burst_threshold: int = 30,
                 ddos_source_threshold: int = 50, ddos_window_seconds: int = 10):
        self.window_seconds = window_seconds
        self.port_scan_threshold = port_scan_threshold
        self.auth_burst_threshold = auth_burst_threshold
        self.web_burst_threshold = web_burst_threshold
        self.ddos_source_threshold = ddos_source_threshold
        self.ddos_window_seconds = ddos_window_seconds
        self._source_windows = defaultdict(deque)
        self._vertical_counts = defaultdict(Counter)
        self._horizontal_counts = defaultdict(Counter)
        self._vertical_ports = defaultdict(lambda: defaultdict(set))
        self._horizontal_hosts = defaultdict(lambda: defaultdict(set))
        self._auth_counts = defaultdict(Counter)
        self._web_counts = defaultdict(Counter)
        self._target_windows = defaultdict(deque)
        self._target_sources = defaultdict(Counter)
        self._alerted_at: dict[tuple, float] = {}

    @staticmethod
    def _flow_time(flow: dict) -> float:
        raw = str(_field(flow, "Timestamp", "Flow Start Time", "time") or "").strip()
        if raw:
            normalized = raw.replace("Z", "+00:00")
            try:
                return datetime.fromisoformat(normalized).timestamp()
            except ValueError:
                for pattern in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%m/%d/%Y %I:%M:%S %p"):
                    try:
                        return datetime.strptime(raw, pattern).timestamp()
                    except ValueError:
                        continue
        return time.time()

    @staticmethod
    def _decrement(counter: Counter, key) -> None:
        counter[key] -= 1
        if counter[key] <= 0:
            del counter[key]

    def _should_emit(self, key: tuple, now: float, cooldown: int | None = None) -> bool:
        cooldown = cooldown or self.window_seconds
        previous = self._alerted_at.get(key, 0.0)
        if now - previous < cooldown:
            return False
        self._alerted_at[key] = now
        return True

    def evaluate(self, flow: dict) -> list[str]:
        """Return evidence-based indicators for a CICFlowMeter flow row."""
        alerts: list[str] = []
        packet_rate = max(
            _number(flow, "Flow Packets/s", "flow_pkts_s"),
            _number(flow, "Fwd Packets/s", "fwd_pkts_s"),
        )
        byte_rate = _number(flow, "Flow Bytes/s", "flow_byts_s")

        if packet_rate >= 1000:
            alerts.append(f"High packet rate ({packet_rate:.0f} packets/s)")
        if byte_rate >= 10_000_000:
            alerts.append(f"High byte rate ({byte_rate / 1_000_000:.1f} MB/s)")

        source = str(_field(flow, "src_ip", "Source IP", "Src IP") or "").strip()
        destination = str(_field(flow, "dst_ip", "Destination IP", "Dst IP") or "").strip()
        protocol = str(_field(flow, "Protocol", "protocol") or "").strip().upper()
        raw_port = _field(flow, "dst_port", "Destination Port", "Dst Port")
        try:
            port = int(float(raw_port))
            if not 1 <= port <= 65535:
                return alerts
        except (TypeError, ValueError):
            return alerts

        now = self._flow_time(flow)
        if source and destination:
            auth = protocol in {"6", "TCP"} and port in self.AUTH_PORTS
            web = protocol in {"6", "TCP"} and port in self.WEB_PORTS
            queue = self._source_windows[source]
            vertical_key = (destination, port)
            horizontal_key = (port, destination)
            auth_key = (destination, port)
            web_key = destination
            syn_packets = _number(flow, "SYN Flag Count", "SYN Flag Cnt", "syn_flag_cnt")
            total_packets = _number(flow, "Total Fwd Packets", "Tot Fwd Pkts", "tot_fwd_pkts") + _number(
                flow, "Total Backward Packets", "Tot Bwd Pkts", "tot_bwd_pkts"
            )
            scan_candidate = protocol in {"6", "TCP"} and syn_packets > 0 and total_packets <= 3
            queue.append((now, destination, port, vertical_key, horizontal_key, scan_candidate,
                          auth_key if auth else None, web_key if web else None))
            if scan_candidate:
                if self._vertical_counts[source][vertical_key] == 0:
                    self._vertical_ports[source][destination].add(port)
                self._vertical_counts[source][vertical_key] += 1
                if self._horizontal_counts[source][horizontal_key] == 0:
                    self._horizontal_hosts[source][port].add(destination)
                self._horizontal_counts[source][horizontal_key] += 1
            if auth:
                self._auth_counts[source][auth_key] += 1
            if web:
                self._web_counts[source][web_key] += 1

            cutoff = now - self.window_seconds
            while queue and queue[0][0] < cutoff:
                _, old_dst, old_port, old_vertical, old_horizontal, old_scan, old_auth, old_web = queue.popleft()
                if old_scan:
                    self._decrement(self._vertical_counts[source], old_vertical)
                    if old_vertical not in self._vertical_counts[source]:
                        self._vertical_ports[source][old_dst].discard(old_port)
                    self._decrement(self._horizontal_counts[source], old_horizontal)
                    if old_horizontal not in self._horizontal_counts[source]:
                        self._horizontal_hosts[source][old_port].discard(old_dst)
                if old_auth:
                    self._decrement(self._auth_counts[source], old_auth)
                if old_web:
                    self._decrement(self._web_counts[source], old_web)

            vertical_total = len(self._vertical_ports[source].get(destination, ()))
            if vertical_total >= self.port_scan_threshold and self._should_emit(("vertical-scan", source, destination), now):
                alerts.append(f"Port-scan-like vertical fan-out: {vertical_total} low-packet TCP SYN flows to {destination} from {source} in {self.window_seconds}s")
            horizontal_total = len(self._horizontal_hosts[source].get(port, ()))
            if horizontal_total >= self.port_scan_threshold and self._should_emit(("horizontal-scan", source, port), now):
                alerts.append(f"Port-scan-like horizontal fan-out: {horizontal_total} low-packet TCP SYN flows on port {port} from {source} in {self.window_seconds}s")

            auth_total = self._auth_counts[source].get(auth_key, 0) if auth else 0
            if auth_total >= self.auth_burst_threshold and self._should_emit(("auth-burst", source, destination, port), now):
                alerts.append(f"Brute-force-like authentication-service burst: {auth_total} TCP flows from {source} to {destination}:{port} in {self.window_seconds}s; login failures are not visible in flow metadata")
            web_total = self._web_counts[source].get(web_key, 0) if web else 0
            if web_total >= self.web_burst_threshold and self._should_emit(("web-burst", source, destination), now):
                alerts.append(f"HTTP(S) flow burst: {web_total} TCP flows from {source} to {destination} in {self.window_seconds}s; request payload and exploit content are not inspected")

            target_key = (destination, port)
            target_queue = self._target_windows[target_key]
            target_queue.append((now, source))
            target_sources = self._target_sources[target_key]
            target_sources[source] += 1
            target_cutoff = now - self.ddos_window_seconds
            while target_queue and target_queue[0][0] < target_cutoff:
                _, old_source = target_queue.popleft()
                self._decrement(target_sources, old_source)
            source_count = len(target_sources)
            if source_count >= self.ddos_source_threshold and self._should_emit(("fan-in", destination, port), now, self.ddos_window_seconds):
                alerts.append(f"DDoS-like fan-in: {source_count} source hosts sent flows to {destination}:{port} in {self.ddos_window_seconds}s; volume alone does not confirm denial of service")

        return alerts


def _field(row: dict, *names: str):
    normalized = {"".join(ch for ch in str(key).lower() if ch.isalnum()): value for key, value in row.items()}
    for name in names:
        key = "".join(ch for ch in name.lower() if ch.isalnum())
        if key in normalized:
            return normalized[key]
    return None


def _number(row: dict, *names: str) -> float:
    value = _field(row, *names)
    try:
        number = float(value)
        return number if number == number else 0.0
    except (TypeError, ValueError):
        return 0.0


def signal_ctrl_break():
    """Return the Windows console event constant without importing on POSIX."""
    import signal

    return signal.CTRL_BREAK_EVENT
