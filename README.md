# PyForensicsLab

A modular, zero-dependency Python 3 digital forensics toolkit developed for the **Advanced Digital Forensics** graduate course final project.

## Course-to-Module Mapping

| Module | File | Course Topic |
| :--- | :--- | :--- |
| Evidence Acquisition & Integrity | `core/evidence.py` | W01/W06: Preservation, read-only copies, MD5/SHA-256 hashing, chain-of-custody |
| FAT12 Deleted-File Recovery | `core/fat12.py` | W05: File systems, root directory parsing (`0xE5`), FAT12 cluster calculation |
| File & Fragmentation Gap Carving | `core/carving.py` | W08: Signature carving (PNG/JPEG/PDF), Naive BGC, Optimized 1D Length-Pruned BGC |
| Multi-Source Log Timeline Analysis | `core/timeline.py` | W02/W03/W04/W07: Network/cloud/agent log parsing, UTC normalization, ID correlation |
| CLI & End-to-End Benchmarks | `main.py`, `tests/run_benchmark.py` | Functional verification & throughput/latency performance evaluation |

## Requirements

- Python 3.9+ (uses **only the Python standard library** — no `pip install` needed)

## Quick Start

```bash
# Run the complete end-to-end demo (generates synthetic evidence and tests all 4 modules)
python3 main.py demo --out-dir ./demo_output

# Run functional tests & performance benchmarks
python3 tests/run_benchmark.py

# Individual CLI commands
python3 main.py acquire --source evidence.img --dest-dir ./case_01
python3 main.py verify --image ./case_01/evidence_master.img --expected <sha256>
python3 main.py fat12-recover --image ./demo_output/fat12_deleted.img --out-dir ./recovered_fat12
python3 main.py carve --image ./demo_output/fragmented_gap40.img --mode optimized-bgc --out-dir ./carved
python3 main.py timeline --log-dir ./demo_output/logs --out ./demo_output/timeline_report.txt
```
