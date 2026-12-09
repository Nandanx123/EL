"""Enroll, list, and revoke remote sensors for a SentinelX central server."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.utils.central_sensor_store import CentralSensorStore  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="Create a sensor identity and one-time token")
    create.add_argument("--name", required=True, help="Friendly name for the monitored site/host")
    create.add_argument("--owner", default="", help="SentinelX username allowed to control this sensor; omit for admin-only control")
    sub.add_parser("list", help="List registered sensors and last check-in")
    revoke = sub.add_parser("revoke", help="Disable a sensor credential")
    revoke.add_argument("sensor_id")
    args = parser.parse_args()
    store = CentralSensorStore(ROOT)
    if args.command == "create":
        sensor_id, token = store.register(args.name, args.owner)
        print(json.dumps({"sensor_id": sensor_id, "token": token}, indent=2))
        print("Copy the token now. It is stored only as a hash and cannot be retrieved later.")
    elif args.command == "list":
        print(json.dumps(store.list_sensors(), indent=2))
    else:
        store.revoke(args.sensor_id)
        print(f"Revoked {args.sensor_id}; its credentials can no longer publish.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
