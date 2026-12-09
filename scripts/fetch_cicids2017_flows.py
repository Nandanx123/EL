"""Fetch and convert only CICIDS2017's labeled flow tables (not its PCAPs).

The pinned Hugging Face mirror is converted from CICIDS2017 and links back to
the Canadian Institute for Cybersecurity source. Every downloaded Parquet file
is checked against the pinned repository LFS SHA-256 before conversion.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
REPO = "bvsam/cic-ids-2017"
REVISION = "70bac6246d99cf046186a02e1cce6883e2ffe7ea"
API = f"https://huggingface.co/api/datasets/{REPO}/tree/{REVISION}?recursive=true&expand=true"
USER_AGENT = "SentinelX-research-data-fetcher/1.0"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _download(url: str, path: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response, path.open("wb") as output:
        while True:
            block = response.read(1024 * 1024)
            if not block:
                break
            output.write(block)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data" / "raw" / "cicids2017_day_flows")
    args = parser.parse_args()
    output_dir = args.output_dir.resolve()
    cache_dir = output_dir / ".parquet_cache"
    output_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    request = urllib.request.Request(API, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        entries = json.loads(response.read().decode("utf-8"))
    daily = [entry for entry in entries if entry.get("path", "").startswith("traffic_labels/")
             and entry.get("path", "").endswith(".parquet")]
    if not daily:
        raise RuntimeError("The pinned dataset revision did not return daily traffic-label Parquet files.")

    provenance = {
        "dataset": "CICIDS2017 GeneratedLabelledFlows-derived daily records",
        "original_publisher": "Canadian Institute for Cybersecurity, University of New Brunswick",
        "original_dataset_page": "https://www.unb.ca/cic/datasets/ids-2017.html",
        "mirror": f"https://huggingface.co/datasets/{REPO}",
        "mirror_revision": REVISION,
        "files": [],
    }
    try:
        from scripts.train_live_classifier import _find_column, _label_column, _norm
    except Exception:
        sys.path.insert(0, str(ROOT))
        from scripts.train_live_classifier import _find_column, _label_column, _norm

    for entry in sorted(daily, key=lambda item: item["path"]):
        remote_path = entry["path"]
        expected_size = int(entry["size"])
        expected_sha = str(entry.get("lfs", {}).get("oid", "")).lower()
        if len(expected_sha) != 64:
            raise RuntimeError(f"Pinned SHA-256 metadata is missing for {remote_path}.")
        parquet_name = Path(remote_path).name
        parquet_path = cache_dir / parquet_name
        if not parquet_path.exists():
            url = f"https://huggingface.co/datasets/{REPO}/resolve/{REVISION}/{remote_path}?download=true"
            temp_path = parquet_path.with_suffix(parquet_path.suffix + ".part")
            print(f"Downloading {parquet_name} ({expected_size / 1024 / 1024:.1f} MB)", flush=True)
            try:
                _download(url, temp_path)
                if temp_path.stat().st_size != expected_size or _sha256(temp_path) != expected_sha:
                    raise RuntimeError(f"Size or SHA-256 mismatch for {parquet_name}; refusing to convert it.")
                temp_path.replace(parquet_path)
            finally:
                if temp_path.exists():
                    temp_path.unlink()
        elif parquet_path.stat().st_size != expected_size or _sha256(parquet_path) != expected_sha:
            raise RuntimeError(f"Cached file failed size/SHA-256 verification: {parquet_name}")

        csv_name = parquet_name.removesuffix(".pcap_ISCX.csv.parquet") + ".csv"
        csv_path = output_dir / csv_name
        if csv_path.exists():
            # A previous run may have completed conversion and then failed during
            # Windows file cleanup. Preserve valid outputs and rebuild provenance.
            if csv_path.stat().st_size == 0:
                raise RuntimeError(f"Existing CSV is empty; remove it before retrying: {csv_path}")
            label_counts: Counter[str] = Counter()
            row_count = 0
            columns = list(__import__("pandas").read_csv(csv_path, nrows=0).columns)
            label_col = _label_column(columns)
            if not label_col:
                raise RuntimeError(f"Existing CSV has no recognizable label column: {csv_path}")
            for frame in __import__("pandas").read_csv(csv_path, usecols=[label_col], chunksize=100_000, low_memory=False):
                label_counts.update(frame[label_col].fillna("UNKNOWN").astype(str).value_counts().to_dict())
                row_count += len(frame)
            parquet_path.unlink(missing_ok=True)
            provenance["files"].append({
                "source_path": remote_path, "source_size": expected_size, "source_sha256": expected_sha,
                "csv_file": csv_name, "csv_sha256": _sha256(csv_path), "rows": row_count,
                "labels": dict(label_counts),
            })
            print(f"Reused completed conversion {csv_name}: {row_count:,} rows", flush=True)
            continue
        temp_csv = csv_path.with_suffix(csv_path.suffix + ".part")
        label_counts: Counter[str] = Counter()
        row_count = 0
        parquet = None
        try:
            parquet = pq.ParquetFile(parquet_path)
            columns = parquet.schema.names
            label_col = _label_column(columns)
            if not label_col:
                raise RuntimeError(f"No label column found in {parquet_name}.")
            with temp_csv.open("w", encoding="utf-8-sig", newline="") as output:
                first_batch = True
                for batch in parquet.iter_batches(batch_size=100_000):
                    frame = batch.to_pandas()
                    batch_label_col = _find_column(frame.columns, label_col)
                    label_counts.update(frame[batch_label_col].fillna("UNKNOWN").astype(str).value_counts().to_dict())
                    row_count += len(frame)
                    frame.to_csv(output, index=False, header=first_batch)
                    first_batch = False
            parquet.close()
            parquet = None
            temp_csv.replace(csv_path)
        finally:
            if parquet is not None:
                parquet.close()
            if temp_csv.exists():
                temp_csv.unlink()
            parquet_path.unlink(missing_ok=True)
        provenance["files"].append({
            "source_path": remote_path,
            "source_size": expected_size,
            "source_sha256": expected_sha,
            "csv_file": csv_name,
            "csv_sha256": _sha256(csv_path),
            "rows": row_count,
            "labels": dict(label_counts),
        })
        print(f"Converted {csv_name}: {row_count:,} rows", flush=True)

    cache_dir.rmdir()
    (output_dir / "dataset_provenance.json").write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    print(f"Verified labeled day flows are ready at: {output_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
