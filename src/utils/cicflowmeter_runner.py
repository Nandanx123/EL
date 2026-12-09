"""Run CICFlowMeter with a tiny packet-count status sidecar for the UI."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path


def _write_status(path: Path, packets: int, state: str, error: str | None = None) -> None:
    payload = {"packets": int(packets), "state": state, "updated": time.time()}
    if error:
        payload["error"] = error
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload), encoding="utf-8")
    try:
        os.replace(temporary, path)
    except PermissionError:
        # Windows readers can briefly hold the previous JSON open.
        time.sleep(0.03)
        os.replace(temporary, path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", required=True)
    parser.add_argument("--csv", required=True)
    parser.add_argument("--status", required=True)
    args = parser.parse_args()

    status_path = Path(args.status)
    sessions = []
    stop_reporter = threading.Event()
    try:
        from cicflowmeter import sniffer
        from cicflowmeter.flow_session import FlowSession
        from cicflowmeter.features.context import PacketDirection, get_packet_flow_key
    except ImportError as exc:
        _write_status(status_path, 0, "error", f"CICFlowMeter import failed: {exc}")
        raise

    original_init = FlowSession.__init__
    # CICFlowMeter 0.2.0 uses Scapy's former on_packet_received callback.
    # Current Scapy calls session.process(packet), so bridge the API here;
    # otherwise the sniffer stays open but silently builds zero flows.
    original_packet_callback = FlowSession.on_packet_received

    def process_packet(self, packet):
        original_packet_callback(self, packet)
        if "TCP" not in packet:
            return
        flags = packet["TCP"].flags
        if "F" not in flags and "R" not in flags:
            return

        # CICFlowMeter 0.2 waits for a long idle timeout even after a TCP
        # close. Emit the matching flow on FIN/RST so the UI gets usable rows.
        keys = {
            get_packet_flow_key(packet, PacketDirection.FORWARD),
            get_packet_flow_key(packet, PacketDirection.REVERSE),
        }
        for flow_key, flow in list(self.flows.items()):
            if flow_key[0] in keys and flow.latest_timestamp == packet.time:
                self.output_writer.write(flow.get_data(self.fields))
                del self.flows[flow_key]

    FlowSession.process = process_packet

    def tracked_init(self, *call_args, **call_kwargs):
        original_init(self, *call_args, **call_kwargs)
        sessions.append(self)

    FlowSession.__init__ = tracked_init

    def report_packets():
        while not stop_reporter.wait(1.0):
            total = sum(getattr(session, "packets_count", 0) for session in sessions)
            _write_status(status_path, total, "capturing")

    reporter = threading.Thread(target=report_packets, name="packet-status", daemon=True)
    reporter.start()
    _write_status(status_path, 0, "capturing")
    sys.argv = [
        "cicflowmeter",
        "-i", args.interface,
        "-c",
        args.csv,
    ]
    error = None
    try:
        sniffer.main()
    except BaseException as exc:
        error = str(exc)
        raise
    finally:
        stop_reporter.set()
        reporter.join(timeout=2)
        total = sum(getattr(session, "packets_count", 0) for session in sessions)
        _write_status(status_path, total, "error" if error else "stopped", error)


if __name__ == "__main__":
    main()
