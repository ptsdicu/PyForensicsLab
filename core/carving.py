"""File signature carving and Bifragment Gap Carving (Naive 2D & Optimized 1D BGC)."""

from __future__ import annotations

import random
import struct
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from core.evidence import sha256_bytes

SECTOR_SIZE = 512
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"
SIGNATURES = {
    "PNG": (PNG_SIGNATURE, PNG_IEND),
    "JPEG": (b"\xff\xd8\xff", b"\xff\xd9"),
    "PDF": (b"%PDF-", b"%%EOF"),
}


@dataclass
class CarveResult:
    algorithm: str
    recovered: bool
    candidates_tested: int
    elapsed_ms: float
    size_bytes: int
    sha256: str
    data: bytes


def make_png_bytes(width: int = 96, height: int = 64, seed: int = 42) -> bytes:
    """Create a deterministic RGB PNG using only Python stdlib zlib."""
    rng = random.Random(seed)
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            raw.extend((
                (x * 3 + y + rng.randint(0, 40)) % 256,
                (x + y * 4 + rng.randint(0, 40)) % 256,
                (x * 2 + y * 2 + rng.randint(0, 40)) % 256,
            ))

    def chunk(ctype: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return PNG_SIGNATURE + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def validate_png(data: bytes) -> bool:
    """Strict PNG validator oracle checking signature, chunk CRCs, IEND, and zlib decode."""
    if not data.startswith(PNG_SIGNATURE):
        return False
    offset = len(PNG_SIGNATURE)
    ihdr_info = None
    idat_parts = []
    seen_iend = False

    while offset + 8 <= len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        ctype = data[offset + 4 : offset + 8]
        d_start = offset + 8
        d_end = d_start + length
        c_end = d_end + 4
        if c_end > len(data):
            return False

        payload = data[d_start:d_end]
        stored_crc = struct.unpack(">I", data[d_end:c_end])[0]
        if stored_crc != (zlib.crc32(ctype + payload) & 0xFFFFFFFF):
            return False

        if ctype == b"IHDR":
            if length != 13:
                return False
            ihdr_info = struct.unpack(">IIBBBBB", payload)
        elif ctype == b"IDAT":
            idat_parts.append(payload)
        elif ctype == b"IEND":
            if length != 0:
                return False
            seen_iend = True
            break
        offset = c_end

    if not seen_iend or ihdr_info is None or not idat_parts:
        return False
    try:
        raw = zlib.decompress(b"".join(idat_parts))
    except zlib.error:
        return False
    w, h, bit_depth, color_type = ihdr_info[:4]
    return bit_depth == 8 and color_type == 2 and len(raw) == h * (1 + w * 3)


def build_fragmented_disk_image(
    payload: bytes,
    gap_sectors: int = 40,
    prefix_sectors: int = 8,
    suffix_sectors: int = 12,
    seed: int = 100,
) -> bytes:
    """Embed a file into a sector-aligned image with an optional noise gap at midpoint."""
    rem = len(payload) % SECTOR_SIZE
    padded = payload + (b"\x00" * (SECTOR_SIZE - rem) if rem else b"")
    total_sec = len(padded) // SECTOR_SIZE
    rng = random.Random(seed)
    prefix = rng.randbytes(prefix_sectors * SECTOR_SIZE)
    suffix = rng.randbytes(suffix_sectors * SECTOR_SIZE)

    if gap_sectors == 0:
        return prefix + padded + suffix

    split_sec = max(1, total_sec // 2)
    frag1 = padded[: split_sec * SECTOR_SIZE]
    frag2 = padded[split_sec * SECTOR_SIZE :]
    gap = rng.randbytes(gap_sectors * SECTOR_SIZE)
    return prefix + frag1 + gap + frag2 + suffix


def scan_signatures(disk: bytes) -> List[Dict]:
    """Quick triage scan for known file header/footer offsets (PNG, JPEG, PDF)."""
    hits = []
    for ftype, (header, footer) in SIGNATURES.items():
        pos = 0
        while True:
            idx = disk.find(header, pos)
            if idx == -1:
                break
            f_idx = disk.find(footer, idx)
            hits.append({
                "type": ftype,
                "header_offset": idx,
                "footer_offset": f_idx + len(footer) if f_idx != -1 else -1,
            })
            pos = idx + len(header)
    return hits


def sequential_carve_png(disk: bytes) -> CarveResult:
    t0 = time.perf_counter()
    start = disk.find(PNG_SIGNATURE)
    end = disk.find(PNG_IEND, start) if start != -1 else -1
    candidates = 1 if start != -1 else 0
    if start != -1 and end != -1:
        cand = disk[start : end + len(PNG_IEND)]
        if validate_png(cand):
            return CarveResult("Sequential", True, candidates, (time.perf_counter() - t0) * 1000.0, len(cand), sha256_bytes(cand), cand)
    return CarveResult("Sequential", False, candidates, (time.perf_counter() - t0) * 1000.0, 0, "", b"")


def naive_bgc_png(disk: bytes) -> CarveResult:
    t0 = time.perf_counter()
    header_pos = disk.find(PNG_SIGNATURE)
    if header_pos == -1:
        return CarveResult("Naive BGC", False, 0, (time.perf_counter() - t0) * 1000.0, 0, "", b"")
    iend_pos = disk.find(PNG_IEND, header_pos)
    if iend_pos == -1:
        return CarveResult("Naive BGC", False, 0, (time.perf_counter() - t0) * 1000.0, 0, "", b"")

    start_sec = header_pos // SECTOR_SIZE
    end_sec = (iend_pos + len(PNG_IEND) - 1) // SECTOR_SIZE
    end_slice = (iend_pos + len(PNG_IEND)) - (end_sec * SECTOR_SIZE)
    candidates = 0

    contiguous = disk[header_pos : iend_pos + len(PNG_IEND)]
    candidates += 1
    if validate_png(contiguous):
        return CarveResult("Naive BGC", True, candidates, (time.perf_counter() - t0) * 1000.0, len(contiguous), sha256_bytes(contiguous), contiguous)

    for g_start in range(start_sec + 1, end_sec + 1):
        frag1 = disk[start_sec * SECTOR_SIZE : g_start * SECTOR_SIZE]
        for g_end in range(g_start + 1, end_sec + 1):
            frag2 = disk[g_end * SECTOR_SIZE : end_sec * SECTOR_SIZE + end_slice]
            cand = frag1 + frag2
            candidates += 1
            if validate_png(cand):
                return CarveResult("Naive BGC", True, candidates, (time.perf_counter() - t0) * 1000.0, len(cand), sha256_bytes(cand), cand)

    return CarveResult("Naive BGC", False, candidates, (time.perf_counter() - t0) * 1000.0, 0, "", b"")


def optimized_bgc_png(disk: bytes) -> CarveResult:
    """Length-pruned 1D BGC using the PNG IDAT chunk length to infer the exact gap size."""
    t0 = time.perf_counter()
    header_pos = disk.find(PNG_SIGNATURE)
    if header_pos == -1:
        return CarveResult("Optimized BGC", False, 0, (time.perf_counter() - t0) * 1000.0, 0, "", b"")
    iend_pos = disk.find(PNG_IEND, header_pos)
    if iend_pos == -1:
        return CarveResult("Optimized BGC", False, 0, (time.perf_counter() - t0) * 1000.0, 0, "", b"")

    start_sec = header_pos // SECTOR_SIZE
    end_sec = (iend_pos + len(PNG_IEND) - 1) // SECTOR_SIZE
    exact_end = iend_pos + len(PNG_IEND)
    candidates = 0

    contiguous = disk[header_pos:exact_end]
    candidates += 1
    if validate_png(contiguous):
        return CarveResult("Optimized BGC", True, candidates, (time.perf_counter() - t0) * 1000.0, len(contiguous), sha256_bytes(contiguous), contiguous)

    expected_len = None
    if exact_end - header_pos > 41:
        idat_len = struct.unpack(">I", disk[header_pos + 33 : header_pos + 37])[0]
        if disk[header_pos + 37 : header_pos + 41] == b"IDAT" and 0 < idat_len < len(disk):
            expected_len = 33 + (8 + idat_len + 4) + len(PNG_IEND)

    if expected_len is not None:
        implied_gap = (exact_end - header_pos) - expected_len
        if implied_gap > 0 and implied_gap % SECTOR_SIZE == 0:
            gap_sec = implied_gap // SECTOR_SIZE
            for g_start in range(start_sec + 1, end_sec - gap_sec + 1):
                g_end = g_start + gap_sec
                cand = disk[header_pos : g_start * SECTOR_SIZE] + disk[g_end * SECTOR_SIZE : exact_end]
                candidates += 1
                if validate_png(cand):
                    return CarveResult("Optimized BGC", True, candidates, (time.perf_counter() - t0) * 1000.0, len(cand), sha256_bytes(cand), cand)

    return CarveResult("Optimized BGC", False, candidates, (time.perf_counter() - t0) * 1000.0, 0, "", b"")


def carve_file(image_path: str | Path, mode: str = "optimized-bgc", out_dir: str | Path = "./carved") -> dict:
    disk = Path(image_path).read_bytes()
    if mode == "sequential":
        res = sequential_carve_png(disk)
    elif mode == "naive-bgc":
        res = naive_bgc_png(disk)
    else:
        res = optimized_bgc_png(disk)

    saved_path = None
    if res.recovered:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        saved_path = str(out / "recovered.png")
        Path(saved_path).write_bytes(res.data)

    return {
        "algorithm": res.algorithm,
        "recovered": res.recovered,
        "candidates_tested": res.candidates_tested,
        "elapsed_ms": round(res.elapsed_ms, 3),
        "size_bytes": res.size_bytes,
        "sha256": res.sha256,
        "saved_path": saved_path,
    }
