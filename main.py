#!/usr/bin/env python3
"""PyForensicsLab CLI — Unified Course Digital Forensics Toolkit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from core.carving import (
    build_fragmented_disk_image,
    carve_file,
    make_png_bytes,
    scan_signatures,
)
from core.evidence import acquire_evidence, sha256_bytes, verify_integrity
from core.fat12 import create_sample_fat12_image, scan_and_recover_fat12
from core.timeline import build_timeline, create_sample_logs


def cmd_demo(args: argparse.Namespace) -> None:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    print("=== [1/4] FAT12 Deleted-File Recovery ===")
    fat_img = out / "fat12_deleted.img"
    fat_meta = create_sample_fat12_image(fat_img)
    acq = acquire_evidence(fat_img, out / "evidence_case", handler="Wanyin Cheng", case_id="DEMO-FAT12")
    print(f"Acquired: size={acq['size_bytes']} B | SHA-256={acq['sha256']} | Integrity={acq['integrity_verified']}")
    fat_res = scan_and_recover_fat12(acq["working_copy"], out / "recovered_fat12")
    rec_ok = (
        len(fat_res["recovered_files"]) == 1
        and fat_res["recovered_files"][0]["sha256"] == fat_meta["original_deleted_sha256"]
    )
    print(f"Active: {fat_res['active_entries']} | Deleted: {fat_res['deleted_entries']} | SHA-256 Match: {rec_ok} ({fat_res['elapsed_ms']} ms)")

    print("\n=== [2/4] Fragmentation Gap Carving (BGC) ===")
    png = make_png_bytes(width=96, height=64, seed=42)
    orig_hash = sha256_bytes(png)
    frag_img = out / "fragmented_gap40.img"
    frag_img.write_bytes(build_fragmented_disk_image(png, gap_sectors=40, seed=140))
    sig_hits = scan_signatures(frag_img.read_bytes())
    print(f"Signature triage hits: {sig_hits}")
    for mode in ("sequential", "naive-bgc", "optimized-bgc"):
        res = carve_file(frag_img, mode=mode, out_dir=out / f"carved_{mode}")
        match = res["sha256"] == orig_hash if res["recovered"] else False
        print(
            f"  {res['algorithm']:<14} | recovered={str(res['recovered']):<5} | "
            f"match={str(match):<5} | candidates={res['candidates_tested']:>4} | {res['elapsed_ms']} ms"
        )

    print("\n=== [3/4] Multi-Source Log Timeline & Correlation ===")
    log_dir = out / "logs"
    create_sample_logs(log_dir)
    tl = build_timeline(log_dir, out_report=out / "timeline_report.txt")
    print(f"Events parsed: {tl['total_events']} | Correlated ops: {tl['correlated_operations']} ({tl['elapsed_ms']} ms)")

    print(f"\n=== [4/4] Demo artifacts written to: {out.resolve()} ===")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="PyForensicsLab — Course Digital Forensics Toolkit")
    sub = p.add_subparsers(dest="command", required=True)

    s_demo = sub.add_parser("demo", help="Generate synthetic data and run all 4 modules")
    s_demo.add_argument("--out-dir", default="./demo_output")
    s_demo.set_defaults(func=cmd_demo)

    s_acq = sub.add_parser("acquire", help="Create master/working copies and verify MD5/SHA-256")
    s_acq.add_argument("--source", required=True)
    s_acq.add_argument("--dest-dir", required=True)
    s_acq.add_argument("--handler", default="Investigator")
    s_acq.add_argument("--case-id", default="CASE-001")
    s_acq.set_defaults(func=lambda a: print(json.dumps(acquire_evidence(a.source, a.dest_dir, a.handler, a.case_id), indent=2)))

    s_ver = sub.add_parser("verify", help="Verify file SHA-256 digest")
    s_ver.add_argument("--image", required=True)
    s_ver.add_argument("--expected", required=True)
    s_ver.set_defaults(func=lambda a: print(json.dumps(verify_integrity(a.image, a.expected), indent=2)))

    s_fat = sub.add_parser("fat12-recover", help="Scan FAT12 image and recover 0xE5 deleted files")
    s_fat.add_argument("--image", required=True)
    s_fat.add_argument("--out-dir", default="./recovered_fat12")
    s_fat.set_defaults(func=lambda a: print(json.dumps(scan_and_recover_fat12(a.image, a.out_dir), indent=2)))

    s_carve = sub.add_parser("carve", help="Carve PNG from disk image")
    s_carve.add_argument("--image", required=True)
    s_carve.add_argument("--mode", choices=["sequential", "naive-bgc", "optimized-bgc"], default="optimized-bgc")
    s_carve.add_argument("--out-dir", default="./carved")
    s_carve.set_defaults(func=lambda a: print(json.dumps(carve_file(a.image, a.mode, a.out_dir), indent=2)))

    s_tl = sub.add_parser("timeline", help="Build unified timeline and correlate operation IDs")
    s_tl.add_argument("--log-dir", required=True)
    s_tl.add_argument("--out", default="./timeline_report.txt")
    s_tl.set_defaults(func=lambda a: print(json.dumps(build_timeline(a.log_dir, a.out), indent=2)))

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
