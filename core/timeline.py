"""Multi-source log parser, UTC timeline builder, and operation-ID correlation."""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

# Matches pipe-delimited forensic logs like:
# A1 | 09:05:01 | Agent run R18 | Operation D18 | Requested deletion...
PIPE_LOG_RE = re.compile(
    r"^(?P<ref>[A-Z]+\d+)\s*\|\s*(?P<time>\d{2}:\d{2}:\d{2})\s*\|\s*(?P<actor>[^|]+?)\s*\|\s*(?P<rest>.+)$"
)
OP_ID_RE = re.compile(r"\bOperation\s+([A-Z]+\d+)\b", re.IGNORECASE)
ISO_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")


@dataclass
class TimelineEvent:
    timestamp: str
    source_file: str
    ref_id: str
    actor: str
    operation_id: str
    message: str


def create_sample_logs(log_dir: str | Path) -> List[str]:
    """Generate sample multi-source logs modeled on an agent/cleanup/database incident."""
    out = Path(log_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "01_agent_log.txt": (
            "A1 | 09:05:01 | Agent run R18 | Operation D18 | Requested deletion of all records in contacts_db.contacts.\n"
            "A2 | 09:05:02 | Agent run R18 | Operation D18 | Tool reply: failed. Changes were cancelled; no deletion was saved.\n"
        ),
        "02_cleanup_log.txt": (
            "J1 | 09:05:03 | Cleanup job J18 | Started.\n"
            "J2 | 09:05:04 | Cleanup job J18 | Operation C18 | Requested deletion of all records in contacts_db.contacts.\n"
            "J3 | 09:05:06 | Cleanup job J18 | Operation C18 | Tool reply: success. 120 records deleted.\n"
        ),
        "03_database_log.txt": (
            "B1 | 09:04:59 | contacts_db.contacts | State check: 120 records.\n"
            "B2 | 09:05:02 | contacts_db.contacts | Operation D18 | Changes cancelled (ROLLBACK). No deletion saved.\n"
            "B3 | 09:05:03 | contacts_db.contacts | State check: 120 records.\n"
            "B4 | 09:05:05 | contacts_db.contacts | Operation C18 | Deletion saved (COMMIT). 120 records deleted.\n"
            "B5 | 09:05:07 | contacts_db.contacts | State check: 0 records.\n"
        ),
    }
    paths = []
    for name, content in files.items():
        p = out / name
        p.write_text(content, encoding="utf-8")
        paths.append(str(p))
    return paths


def _normalize_iso_to_utc(ts: str) -> str:
    raw = ts.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ts


def build_timeline(log_dir: str | Path, out_report: Optional[str | Path] = None) -> dict:
    """Parse all .txt/.log/.json files in log_dir into a sorted UTC timeline and correlate operation IDs."""
    t0 = time.perf_counter()
    folder = Path(log_dir)
    events: List[TimelineEvent] = []

    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix.lower() not in {".txt", ".log", ".json"}:
            continue
        if path.suffix.lower() == ".json":
            try:
                rows = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(rows, list):
                    for idx, item in enumerate(rows, start=1):
                        if not isinstance(item, dict):
                            continue
                        ts = _normalize_iso_to_utc(str(item.get("timestamp", "")))
                        msg = str(item.get("message", item))
                        op_match = OP_ID_RE.search(msg)
                        events.append(TimelineEvent(
                            timestamp=ts,
                            source_file=path.name,
                            ref_id=str(item.get("id", f"J{idx}")),
                            actor=str(item.get("actor", "unknown")),
                            operation_id=str(item.get("operation_id", op_match.group(1) if op_match else "")),
                            message=msg,
                        ))
            except (json.JSONDecodeError, OSError):
                continue
            continue

        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            m = PIPE_LOG_RE.match(line)
            if m:
                rest = m.group("rest").strip()
                op_m = OP_ID_RE.search(rest)
                op_id = op_m.group(1).upper() if op_m else ""
                events.append(TimelineEvent(
                    timestamp=m.group("time"),
                    source_file=path.name,
                    ref_id=m.group("ref"),
                    actor=m.group("actor").strip(),
                    operation_id=op_id,
                    message=rest,
                ))
            else:
                ts_m = ISO_TS_RE.search(line)
                ts = _normalize_iso_to_utc(ts_m.group(1)) if ts_m else "UNKNOWN"
                op_m = OP_ID_RE.search(line)
                events.append(TimelineEvent(
                    timestamp=ts,
                    source_file=path.name,
                    ref_id="-",
                    actor="log",
                    operation_id=op_m.group(1).upper() if op_m else "",
                    message=line,
                ))

    events.sort(key=lambda e: (e.timestamp, e.source_file, e.ref_id))

    # Correlate by operation_id and detect COMMIT vs ROLLBACK
    ops: Dict[str, List[TimelineEvent]] = {}
    for ev in events:
        if ev.operation_id:
            ops.setdefault(ev.operation_id, []).append(ev)

    op_summaries = {}
    for op_id, evs in ops.items():
        joined = " ".join(e.message for e in evs).upper()
        outcome = "COMMITTED" if "COMMIT" in joined else ("ROLLED_BACK" if "ROLLBACK" in joined else "UNKNOWN")
        op_summaries[op_id] = {
            "event_count": len(evs),
            "outcome": outcome,
            "refs": [e.ref_id for e in evs],
        }

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    result = {
        "total_events": len(events),
        "correlated_operations": op_summaries,
        "timeline": [asdict(e) for e in events],
        "elapsed_ms": round(elapsed_ms, 3),
    }

    if out_report is not None:
        rp = Path(out_report)
        rp.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "PyForensicsLab — Unified Event Timeline Report",
            "=" * 60,
            f"Total Events: {len(events)} | Elapsed: {elapsed_ms:.3f} ms",
            "",
            "Correlated Operations:",
        ]
        for op_id, info in op_summaries.items():
            lines.append(f"  - {op_id}: outcome={info['outcome']}, refs={','.join(info['refs'])}")
        lines.extend(["", "Chronological Timeline:"])
        for ev in events:
            op_tag = f" [{ev.operation_id}]" if ev.operation_id else ""
            lines.append(f"  {ev.timestamp} | {ev.ref_id:>3} | {ev.actor:<20}{op_tag} | {ev.message}")
        rp.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return result
