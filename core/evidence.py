"""Evidence acquisition, cryptographic hashing, and chain-of-custody logging."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Tuple

CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming buffer


def compute_hashes(file_path: str | Path) -> Tuple[str, str, int, float]:
    """Stream a file in read-only mode and return (md5, sha256, byte_size, elapsed_ms)."""
    path = Path(file_path)
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    total_bytes = 0
    t0 = time.perf_counter()

    with path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            md5.update(chunk)
            sha256.update(chunk)
            total_bytes += len(chunk)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return md5.hexdigest(), sha256.hexdigest(), total_bytes, elapsed_ms


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def acquire_evidence(
    source_path: str | Path,
    dest_dir: str | Path,
    handler: str = "Investigator",
    case_id: str = "CASE-001",
) -> Dict:
    """
    Create a master evidence copy and a working analysis copy byte-for-byte,
    verify MD5/SHA-256 hashes across all three files, and append a chain-of-custody JSON log.
    """
    src = Path(source_path)
    out = Path(dest_dir)
    out.mkdir(parents=True, exist_ok=True)

    stem = src.stem
    suffix = src.suffix or ".img"
    master_path = out / f"{stem}_master{suffix}"
    working_path = out / f"{stem}_working{suffix}"

    t0 = time.perf_counter()
    shutil.copyfile(src, master_path)
    shutil.copyfile(master_path, working_path)
    copy_ms = (time.perf_counter() - t0) * 1000.0

    src_md5, src_sha, src_size, src_hash_ms = compute_hashes(src)
    mst_md5, mst_sha, _, _ = compute_hashes(master_path)
    wrk_md5, wrk_sha, _, _ = compute_hashes(working_path)

    # Mark master copy read-only where supported
    try:
        os.chmod(master_path, 0o444)
    except OSError:
        pass

    integrity_ok = (src_sha == mst_sha == wrk_sha) and (src_md5 == mst_md5 == wrk_md5)
    record = {
        "case_id": case_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "handler": handler,
        "source_file": str(src),
        "master_copy": str(master_path),
        "working_copy": str(working_path),
        "size_bytes": src_size,
        "md5": src_md5,
        "sha256": src_sha,
        "integrity_verified": integrity_ok,
        "copy_elapsed_ms": round(copy_ms, 3),
        "hash_elapsed_ms": round(src_hash_ms, 3),
    }

    log_path = out / "chain_of_custody.json"
    history = []
    if log_path.exists():
        try:
            history = json.loads(log_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            history = []
    history.append(record)
    log_path.write_text(json.dumps(history, indent=2), encoding="utf-8")
    return record


def verify_integrity(file_path: str | Path, expected_sha256: str) -> Dict:
    """Verify a file's SHA-256 hash against an expected digest."""
    md5, sha, size, elapsed_ms = compute_hashes(file_path)
    return {
        "file": str(file_path),
        "size_bytes": size,
        "md5": md5,
        "sha256": sha,
        "expected_sha256": expected_sha256.lower().strip(),
        "match": sha == expected_sha256.lower().strip(),
        "elapsed_ms": round(elapsed_ms, 3),
    }
