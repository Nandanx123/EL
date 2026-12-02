"""Safe reset helpers for a new local live-monitoring session."""
from __future__ import annotations

from pathlib import Path

from src.utils.live_store import LiveSensorStore


_CAPTURE_FILE_PATTERNS = (
    "flows-*.csv",
    "flows-*.csv.part",
    "capture-*.log",
    "capture-*.log.part",
    "status-*.json",
    "status-*.json.part",
)


def reset_local_live_session(
    root: str | Path,
    *,
    store: LiveSensorStore | None = None,
    allow_active: bool = False,
) -> bool:
    """Reset only live-capture runtime state; keep users, models, data, and config."""
    root_path = Path(root).resolve()
    live_dir = root_path / "data" / "live"
    live_dir.mkdir(parents=True, exist_ok=True)
    live_store = store or LiveSensorStore(root_path)
    if not live_store.reset_session(allow_active=allow_active):
        return False

    for pattern in _CAPTURE_FILE_PATTERNS:
        for path in live_dir.glob(pattern):
            if path.is_file():
                path.unlink()
    return True
