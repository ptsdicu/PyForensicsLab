"""FAT12 disk image builder, root directory parser, and deleted-file recovery (0xE5)."""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from core.evidence import sha256_bytes

SECTOR_SIZE = 512
FLOPPY_144_SIZE = 1_474_560  # 2880 sectors x 512 bytes


@dataclass
class Fat12Entry:
    offset: int
    raw_name: str
    deleted: bool
    attributes: int
    first_cluster: int
    file_size: int
    data_offset: int


def _set_fat12_entry(fat: bytearray, cluster: int, value: int) -> None:
    pos = cluster + (cluster // 2)
    if cluster % 2 == 0:
        fat[pos] = value & 0xFF
        fat[pos + 1] = (fat[pos + 1] & 0xF0) | ((value >> 8) & 0x0F)
    else:
        fat[pos] = (fat[pos] & 0x0F) | ((value << 4) & 0xF0)
        fat[pos + 1] = (value >> 4) & 0xFF


def _format_83_name(filename: str) -> bytes:
    parts = filename.upper().split(".", 1)
    name = parts[0][:8].ljust(8)
    ext = (parts[1][:3] if len(parts) > 1 else "").ljust(3)
    return (name + ext).encode("ascii")


def create_sample_fat12_image(
    output_path: str | Path,
    deleted_filename: str = "TEST.TXT",
    deleted_content: bytes = b"DF-LAB-01\nControlled FAT12 deleted-file recovery test.\nMarker: FAT12-CLASS-ALPHA\n",
    control_filename: str = "KEEP.TXT",
    control_content: bytes = b"Control file kept intact on disk.\n",
    simulate_delete: bool = True,
) -> dict:
    """Create a standard 1.44 MB FAT12 floppy image with one active and one optionally deleted file."""
    img = bytearray(FLOPPY_144_SIZE)

    # Boot Sector (BPB)
    img[0:3] = b"\xeb\x3c\x90"
    img[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", img, 11, 512)   # Bytes per sector
    img[13] = 1                            # Sectors per cluster
    struct.pack_into("<H", img, 14, 1)     # Reserved sectors
    img[16] = 2                            # Number of FATs
    struct.pack_into("<H", img, 17, 224)   # Root entry count (224 * 32 = 7168 = 14 sectors)
    struct.pack_into("<H", img, 19, 2880)  # Total sectors
    img[21] = 0xF0                         # Media descriptor
    struct.pack_into("<H", img, 22, 9)     # Sectors per FAT
    img[510:512] = b"\x55\xaa"

    fat1_off = 1 * SECTOR_SIZE
    fat2_off = (1 + 9) * SECTOR_SIZE
    root_off = (1 + 9 * 2) * SECTOR_SIZE   # 0x2600
    data_off = root_off + (224 * 32)       # 0x4200

    fat = bytearray(9 * SECTOR_SIZE)
    _set_fat12_entry(fat, 0, 0xFF0)
    _set_fat12_entry(fat, 1, 0xFFF)
    _set_fat12_entry(fat, 2, 0xFFF)  # Cluster 2: deleted_filename
    _set_fat12_entry(fat, 3, 0xFFF)  # Cluster 3: control_filename

    # Write file data into clusters 2 and 3
    img[data_off : data_off + len(deleted_content)] = deleted_content
    c3_off = data_off + SECTOR_SIZE
    img[c3_off : c3_off + len(control_content)] = control_content

    # Write directory entries
    e0 = bytearray(32)
    e0[0:11] = _format_83_name(deleted_filename)
    e0[11] = 0x20  # Archive
    struct.pack_into("<H", e0, 26, 2)
    struct.pack_into("<I", e0, 28, len(deleted_content))

    e1 = bytearray(32)
    e1[0:11] = _format_83_name(control_filename)
    e1[11] = 0x20
    struct.pack_into("<H", e1, 26, 3)
    struct.pack_into("<I", e1, 28, len(control_content))

    if simulate_delete:
        e0[0] = 0xE5
        _set_fat12_entry(fat, 2, 0x000)

    img[fat1_off : fat1_off + len(fat)] = fat
    img[fat2_off : fat2_off + len(fat)] = fat
    img[root_off : root_off + 32] = e0
    img[root_off + 32 : root_off + 64] = e1

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(img)

    return {
        "image_path": str(out),
        "image_size": len(img),
        "root_offset_hex": hex(root_off),
        "data_offset_hex": hex(data_off),
        "original_deleted_sha256": sha256_bytes(deleted_content),
        "deleted_size": len(deleted_content),
    }


def parse_bpb(data: bytes) -> dict:
    """Parse FAT12 BIOS Parameter Block and compute key region offsets."""
    bytes_per_sector = struct.unpack_from("<H", data, 11)[0]
    sectors_per_cluster = data[13]
    reserved_sectors = struct.unpack_from("<H", data, 14)[0]
    num_fats = data[16]
    root_entries = struct.unpack_from("<H", data, 17)[0]
    sectors_per_fat = struct.unpack_from("<H", data, 22)[0]

    fat_start = reserved_sectors * bytes_per_sector
    root_start = fat_start + num_fats * sectors_per_fat * bytes_per_sector
    root_size = root_entries * 32
    data_start = root_start + root_size
    cluster_size = bytes_per_sector * sectors_per_cluster

    return {
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "reserved_sectors": reserved_sectors,
        "num_fats": num_fats,
        "root_entries": root_entries,
        "sectors_per_fat": sectors_per_fat,
        "root_start": root_start,
        "data_start": data_start,
        "cluster_size": cluster_size,
    }


def scan_and_recover_fat12(
    image_path: str | Path,
    out_dir: str | Path,
) -> dict:
    """Parse a FAT12 image in read-only mode, list active/deleted entries, and recover 0xE5 files."""
    t0 = time.perf_counter()
    data = Path(image_path).read_bytes()
    bpb = parse_bpb(data)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    entries: List[Fat12Entry] = []
    recovered_files: List[dict] = []

    for i in range(bpb["root_entries"]):
        off = bpb["root_start"] + i * 32
        raw = data[off : off + 32]
        first_byte = raw[0]
        if first_byte == 0x00:
            break
        attr = raw[11]
        if attr == 0x0F or (attr & 0x08):  # Skip LFN & volume labels
            continue

        deleted = first_byte == 0xE5
        name_bytes = bytes([ord("?")]) + raw[1:8] if deleted else raw[0:8]
        name_part = name_bytes.decode("ascii", errors="replace").strip()
        ext_part = raw[8:11].decode("ascii", errors="replace").strip()
        disp_name = f"{name_part}.{ext_part}" if ext_part else name_part
        first_cluster = struct.unpack_from("<H", raw, 26)[0]
        file_size = struct.unpack_from("<I", raw, 28)[0]
        file_off = bpb["data_start"] + (first_cluster - 2) * bpb["cluster_size"] if first_cluster >= 2 else -1

        entry = Fat12Entry(
            offset=off,
            raw_name=disp_name,
            deleted=deleted,
            attributes=attr,
            first_cluster=first_cluster,
            file_size=file_size,
            data_offset=file_off,
        )
        entries.append(entry)

        if deleted and first_cluster >= 2 and file_size > 0 and file_off + file_size <= len(data):
            payload = data[file_off : file_off + file_size]
            safe_name = disp_name.replace("?", "_")
            save_path = out / safe_name
            save_path.write_bytes(payload)
            recovered_files.append({
                "entry_offset_hex": hex(off),
                "display_name": disp_name,
                "saved_as": str(save_path),
                "first_cluster": first_cluster,
                "data_offset_hex": hex(file_off),
                "size_bytes": file_size,
                "sha256": sha256_bytes(payload),
            })

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "image_path": str(image_path),
        "bpb": bpb,
        "total_entries": len(entries),
        "active_entries": [e.raw_name for e in entries if not e.deleted],
        "deleted_entries": [e.raw_name for e in entries if e.deleted],
        "recovered_files": recovered_files,
        "elapsed_ms": round(elapsed_ms, 3),
    }
