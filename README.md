# PyForensicsLab

A lightweight Python 3 digital forensics toolkit built with only the standard library. It covers four common investigative tasks: evidence preservation and hashing, FAT12 deleted-file recovery, PNG fragmentation gap carving (BGC), and multi-source log timeline reconstruction.

## Modules

| Module | Path | Purpose |
| :--- | :--- | :--- |
| Evidence Acquisition | `core/evidence.py` | Byte-for-byte copying, read-only master copies, MD5/SHA-256 hashing, and `chain_of_custody.json` logging |
| FAT12 Recovery | `core/fat12.py` | BPB parsing, active/deleted (`0xE5`) root directory scanning, and single-cluster file recovery |
| File & Gap Carving | `core/carving.py` | PNG/JPEG/PDF signature triage, sequential carving, Naive 2D BGC, and length-pruned 1D BGC (PNG) |
| Timeline Analysis | `core/timeline.py` | Pipe-delimited and JSON log parsing, UTC normalization, and `operation_id` correlation |
| CLI & Benchmarks | `main.py`, `tests/run_benchmark.py` | Command-line interface, end-to-end tests, and throughput/scaling benchmarks |

## Requirements

- Python 3.9+ (standard library only — no extra packages required)

## Usage

Run the full demo (creates synthetic test data and exercises all four modules):

```bash
python3 main.py demo --out-dir ./demo_output
```

Run functional tests and performance benchmarks:

```bash
python3 tests/run_benchmark.py
```

Run individual commands:

```bash
# Acquire evidence copies and log hashes
python3 main.py acquire --source evidence.img --dest-dir ./case_01

# Verify an image against a known SHA-256 digest
python3 main.py verify --image ./case_01/evidence_master.img --expected <sha256>

# Recover deleted (0xE5) files from a FAT12 image
python3 main.py fat12-recover --image ./demo_output/fat12_deleted.img --out-dir ./recovered_fat12

# Carve a PNG from a fragmented image (sequential | naive-bgc | optimized-bgc)
python3 main.py carve --image ./demo_output/fragmented_gap40.img --mode optimized-bgc --out-dir ./carved

# Build a sorted timeline and correlate operation IDs across logs
python3 main.py timeline --log-dir ./demo_output/logs --out ./demo_output/timeline_report.txt
```
