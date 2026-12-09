"""Run the one shared host sensor consumed by all SentinelX dashboard users."""
from __future__ import annotations

import argparse
import ctypes
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def _load_local_env(path: Path) -> None:
    """Load simple local .env settings for the isolated sensor environment.

    The capture environment intentionally has a small dependency set, so this
    supports the `NAME=value` entries used by SentinelX without requiring the
    dashboard's dotenv package. Existing operating-system environment values
    take precedence over the file.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        value = value.strip().strip('"').strip("'")
        if name and name.replace("_", "").isalnum():
            os.environ.setdefault(name, value)


_load_local_env(ROOT / ".env")

from src.utils.sensor_control import serve_control_agent
from src.utils.remote_sensor import run_remote_sensor


def _is_admin() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _acquire_singleton_lock(path: Path):
    """Prevent two sensor processes from double-capturing the same host feed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("a+b")
    handle.seek(0)
    if not handle.read(1):
        handle.write(b"\0")
        handle.flush()
        handle.seek(0)
    if os.name == "nt":
        import msvcrt
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            handle.close()
            raise RuntimeError("A shared sensor service already holds the capture lock.")
    else:
        import fcntl
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            raise RuntimeError("A shared sensor service already holds the capture lock.")
    return handle


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--serve", action="store_true", help="Run the local loopback sensor control agent")
    mode.add_argument("--remote", action="store_true", help="Capture locally and publish flows to the central SentinelX server")
    parser.add_argument("--interface", help="Optional default adapter name; normally choose an adapter in the dashboard")
    args = parser.parse_args()
    if not _is_admin():
        parser.error("Run the sensor agent from an Administrator terminal; the dashboard itself can run normally.")

    try:
        lock = _acquire_singleton_lock(ROOT / "data" / "live" / "sensor.lock")
    except RuntimeError as exc:
        parser.error(str(exc))

    try:
        if args.remote:
            run_remote_sensor(str(ROOT), args.interface)
        else:
            serve_control_agent(ROOT)
        return 0
    except KeyboardInterrupt:
        print("Stopping the sensor control agent.", flush=True)
        return 0
    except Exception as exc:
        print(f"Could not start sensor agent: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
