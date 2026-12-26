#!/usr/bin/env python3
"""Functional self-tests and real performance benchmarks for PyForensicsLab."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.carving import (
    build_fragmented_disk_image,
    make_png_bytes,
    naive_bgc_png,
    optimized_bgc_png,
    sequential_carve_png,
)
from core.evidence import acquire_evidence, compute_hashes, sha256_bytes
from core.fat12 import create_sample_fat12_image, scan_and_recover_fat12
from core.timeline import build_timeline, create_sample_logs


def run_benchmarks() -> dict:
    report = {"functional_tests": {}, "hash_throughput": [], "bgc_scaling": []}

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)

        # 1. Hashing throughput across 1, 5, 10, 20 MB synthetic images
        for size_mb in (1, 5, 10, 20):
            fpath = td / f"bench_{size_mb}mb.bin"
            fpath.write_bytes(b"\xAB" * (size_mb * 1024 * 1024))
            _, _, nbytes, ms = compute_hashes(fpath)
            mbps = (nbytes / (1024 * 1024)) / (ms / 1000.0) if ms > 0 else 0.0
            report["hash_throughput"].append({
                "size_mb": size_mb,
                "elapsed_ms": round(ms, 3),
                "throughput_mb_s": round(mbps, 2),
            })

        # 2. Evidence acquisition + FAT12 recovery functional test
        fat_img = td / "fat12.img"
        meta = create_sample_fat12_image(fat_img)
        acq = acquire_evidence(fat_img, td / "acq", handler="TestRunner", case_id="T-001")
        assert acq["integrity_verified"], "Acquisition hash mismatch"
        fat_res = scan_and_recover_fat12(acq["working_copy"], td / "fat_out")
        assert len(fat_res["recovered_files"]) == 1
        assert fat_res["recovered_files"][0]["sha256"] == meta["original_deleted_sha256"]
        report["functional_tests"]["evidence_acquisition"] = "PASS"
        report["functional_tests"]["fat12_deleted_recovery"] = f"PASS ({fat_res['elapsed_ms']} ms)"

        # 3. Timeline parsing & operation correlation test
        log_dir = td / "logs"
        create_sample_logs(log_dir)
        tl = build_timeline(log_dir, out_report=td / "tl.txt")
        assert tl["total_events"] == 10
        assert tl["correlated_operations"]["D18"]["outcome"] == "ROLLED_BACK"
        assert tl["correlated_operations"]["C18"]["outcome"] == "COMMITTED"
        report["functional_tests"]["timeline_correlation"] = f"PASS ({tl['elapsed_ms']} ms)"

        # 4. BGC carving scaling benchmark
        png = make_png_bytes(width=96, height=64, seed=42)
        orig_sha = sha256_bytes(png)
        for gap in (0, 1, 10, 40, 80, 120):
            disk = build_fragmented_disk_image(png, gap_sectors=gap, seed=200 + gap)
            r_seq = sequential_carve_png(disk)
            r_naive = naive_bgc_png(disk)
            r_opt = optimized_bgc_png(disk)
            assert r_naive.recovered and r_naive.sha256 == orig_sha
            assert r_opt.recovered and r_opt.sha256 == orig_sha
            report["bgc_scaling"].append({
                "gap_sectors": gap,
                "seq_ok": r_seq.recovered,
                "naive_candidates": r_naive.candidates_tested,
                "naive_ms": round(r_naive.elapsed_ms, 3),
                "opt_candidates": r_opt.candidates_tested,
                "opt_ms": round(r_opt.elapsed_ms, 3),
            })
        report["functional_tests"]["bgc_carving"] = "PASS (100% SHA-256 match)"

    return report


if __name__ == "__main__":
    data = run_benchmarks()
    print(json.dumps(data, indent=2))
