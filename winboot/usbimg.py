"""
winboot.usbimg — Reproducible GPT + FAT32 UEFI Bootable USB Disk Writer
=======================================================================
Builds raw GPT-partitioned FAT32 disk images (with protective MBR, CRC-32
verified primary/backup GPT headers & entries, ``EFI/BOOT/BOOTX64.EFI``, and
arbitrary payload staging such as ``sources/install.swm``) without root or VM.
"""

from __future__ import annotations

import os
import struct
import uuid
import zlib
from typing import Dict, List, Optional, Tuple

SECTOR = 512
ESP_PART_GUID = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")  # C12A7328-F81F-11D2-BA4B-00A0C93EC93B
MIN_FAT32_CLUSTERS = 65525
FAT_EOC = 0x0FFFFFFF
FAT32_RESERVED_SECTORS = 32
FAT32_BACKUP_BOOT_SECTOR = 6
# 2020-01-01 00:00:00 in MS-DOS date format (valid month/day, unlike 0x0000)
DOS_DATE = ((2020 - 1980) << 9) | (1 << 5) | 1
_LABEL_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-")
_SHORT_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {
    f"LPT{i}" for i in range(1, 10)
}
_BAD_NAME_CHARS = set('"*/:<>?\\|') | {chr(i) for i in range(32)}


# --------------------------------------------------------------------------- #
# Name / label helpers
# --------------------------------------------------------------------------- #
def _normalize_rel(path: str) -> str:
    raw = str(path).replace("\\", "/")
    if raw.startswith("/") or (len(raw) > 1 and raw[1] == ":"):
        raise ValueError(f"Absolute path is not allowed in a FAT32 image: {path!r}")
    parts = raw.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError(f"Illegal path component {part!r} in {path!r}")
        if any(c in _BAD_NAME_CHARS for c in part):
            raise ValueError(f"Illegal FAT32 character in path {path!r}")
        if len(part.encode("utf-16le")) // 2 > 255:
            raise ValueError(f"FAT32 name longer than 255 characters: {part!r}")
    return "/".join(parts)


def _label_bytes(label: str) -> bytes:
    lbl = (label or "").strip().upper()
    if not lbl:
        raise ValueError("Volume label must not be empty")
    if len(lbl) > 11:
        raise ValueError(f"FAT32 volume label max 11 characters, got {len(lbl)}: {label!r}")
    bad = sorted(set(lbl) - _LABEL_CHARS)
    if bad:
        raise ValueError(f"Illegal FAT32 volume label character(s): {''.join(bad)!r}")
    return lbl.encode("ascii").ljust(11, b" ")


def _short_name(name: str, is_dir: bool, taken: set) -> bytes:
    if is_dir:
        base, ext = name, ""
    elif "." in name:
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""
    b = "".join(c for c in base.upper() if c.isalnum() or c in "_-$")[:8]
    if not b:
        b = "ITEM"
    if b in _SHORT_RESERVED:
        b = ("_" + b)[:8]
    e = "".join(c for c in ext.upper() if c.isalnum())[:3]

    def make(suffix: str) -> bytes:
        bb = (b[: 8 - len(suffix)] + suffix) if suffix else b
        return bb.ljust(8, " ").encode("ascii") + e.ljust(3, " ").encode("ascii")

    cand = make("")
    n = 1
    while cand in taken:
        cand = make(f"~{n}")
        n += 1
        if n > 999999:
            raise ValueError(f"Unable to generate a unique 8.3 name for {name!r}")
    taken.add(cand)
    return cand


def _lfn_units(name: str) -> List[int]:
    raw = name.encode("utf-16le")
    return list(struct.unpack(f"<{len(raw) // 2}H", raw))


def _lfn_checksum(short11: bytes) -> int:
    csum = 0
    for byte in short11:
        csum = (((csum & 1) << 7) + (csum >> 1) + byte) & 0xFF
    return csum


def _pack_entry(name: str, is_dir: bool, first_clus: int, size: int, short11: bytes, lfn: bool = True) -> bytes:
    """Serialize one VFAT long-name record plus its 32-byte directory entry."""
    out = bytearray()
    if lfn:
        csum = _lfn_checksum(short11)
        units = _lfn_units(name)
        chunks = [units[i: i + 13] for i in range(0, len(units), 13)]
        for idx in range(len(chunks) - 1, -1, -1):
            ch = list(chunks[idx])
            if len(ch) < 13:
                ch.append(0x0000)
            while len(ch) < 13:
                ch.append(0xFFFF)
            rec = bytearray(32)
            rec[0] = (idx + 1) | (0x40 if idx == len(chunks) - 1 else 0)
            rec[11] = 0x0F
            rec[12] = 0
            rec[13] = csum
            for pos_i, off in enumerate((1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)):
                struct.pack_into("<H", rec, off, ch[pos_i])
            out.extend(rec)

    srec = bytearray(32)
    srec[0:11] = short11
    srec[11] = 0x10 if is_dir else 0x20
    struct.pack_into("<HH", srec, 14, 0, DOS_DATE)          # create time / date
    struct.pack_into("<H", srec, 18, DOS_DATE)              # access date
    struct.pack_into("<H", srec, 20, (first_clus >> 16) & 0xFFFF)
    struct.pack_into("<HH", srec, 22, 0, DOS_DATE)          # write time / date
    struct.pack_into("<H", srec, 26, first_clus & 0xFFFF)
    struct.pack_into("<I", srec, 28, 0 if is_dir else size)
    out.extend(srec)
    return bytes(out)


# --------------------------------------------------------------------------- #
# FAT32 builder
# --------------------------------------------------------------------------- #
def _build_fat32(
    files: List[Tuple[str, bytes]],
    label: str = "WINPE_USB",
    sec_per_clus: int = 8,
    hidden_sectors: int = 0,
) -> bytes:
    """Create a FAT32 filesystem image with VFAT long names and real directory adjacency."""
    if sec_per_clus not in (1, 2, 4, 8, 16, 32, 64, 128):
        raise ValueError("sec_per_clus must be a power of two between 1 and 128")
    if not 0 <= hidden_sectors <= 0xFFFFFFFF:
        raise ValueError(f"hidden_sectors out of range: {hidden_sectors}")
    clus_bytes = SECTOR * sec_per_clus
    label_b = _label_bytes(label)

    entries: List[Tuple[str, bytes]] = []
    seen: Dict[str, str] = {}
    for path, data in files:
        rel = _normalize_rel(path)
        key = rel.lower()
        if key in seen:
            raise ValueError(f"Duplicate file path (FAT32 names are case-insensitive): {rel}")
        seen[key] = rel
        entries.append((rel, bytes(data)))

    dir_set = {""}
    for rel, _ in entries:
        parts = rel.split("/")
        for i in range(1, len(parts)):
            dir_set.add("/".join(parts[:i]))

    items: Dict[str, List[Tuple[str, bool, str]]] = {d: [] for d in dir_set}
    for rel, _ in entries:
        parts = rel.split("/")
        items["/".join(parts[:-1])].append((parts[-1], False, rel))
    for d in dir_set:
        if d:
            parent = d.rsplit("/", 1)[0] if "/" in d else ""
            items[parent].append((d.rsplit("/", 1)[-1], True, d))
    for d in items:
        items[d].sort(key=lambda e: (not e[1], e[0].upper()))

    data_map = dict(entries)
    short: Dict[str, bytes] = {}
    for d in sorted(dir_set):
        taken: set = set()
        for name, is_dir, full in items[d]:
            short[full] = _short_name(name, is_dir, taken)

    def entry_units(d: str) -> int:
        units = 0 if d == "" else 2
        for name, _is_dir, _full in items[d]:
            units += 1 + (len(_lfn_units(name)) + 12) // 13
        return units

    dir_clusters = {d: max(1, (entry_units(d) * 32 + clus_bytes - 1) // clus_bytes) for d in dir_set}
    file_clusters = {rel: max(1, (len(blob) + clus_bytes - 1) // clus_bytes) for rel, blob in entries}
    needed = sum(dir_clusters.values()) + sum(file_clusters.values())
    clusters = max(MIN_FAT32_CLUSTERS, needed + 32)

    fat_entries = clusters + 2
    fat_sectors = (fat_entries * 4 + SECTOR - 1) // SECTOR
    num_fats = 2
    data_start_sec = FAT32_RESERVED_SECTORS + num_fats * fat_sectors
    total_sectors = data_start_sec + clusters * sec_per_clus
    if total_sectors > 0xFFFFFFFF:
        raise ValueError("FAT32 image would exceed 2 TiB")

    img = bytearray(total_sectors * SECTOR)
    fat = bytearray(fat_sectors * SECTOR)
    struct.pack_into("<II", fat, 0, 0x0FFFFFF8, 0x0FFFFFFF)

    def clus_offset(c: int) -> int:
        return (data_start_sec + (c - 2) * sec_per_clus) * SECTOR

    next_clus = 2

    def link(start: int, count: int) -> None:
        for i in range(count):
            struct.pack_into("<I", fat, (start + i) * 4, (start + i + 1) if i + 1 < count else FAT_EOC)

    def alloc(count: int) -> int:
        nonlocal next_clus
        start = next_clus
        next_clus += count
        if next_clus > clusters + 2:
            raise ValueError("FAT32 image ran out of clusters (internal sizing error)")
        link(start, count)
        return start

    def write_clusters(start: int, count: int, data: bytes) -> None:
        for i in range(count):
            chunk = data[i * clus_bytes: (i + 1) * clus_bytes]
            off = clus_offset(start + i)
            img[off: off + len(chunk)] = chunk

    # Root directory, then file payloads, then subdirectories.
    root_start = alloc(dir_clusters[""])
    dir_start: Dict[str, int] = {"": root_start}
    file_start: Dict[str, int] = {}
    for rel, _ in sorted(entries):
        start = alloc(file_clusters[rel])
        file_start[rel] = start
        write_clusters(start, file_clusters[rel], data_map[rel])
    for d in sorted(dir_set - {""}):
        dir_start[d] = alloc(dir_clusters[d])

    for d in sorted(dir_set):
        buf = bytearray()
        if d:
            parent = d.rsplit("/", 1)[0] if "/" in d else ""
            parent_clus = 0 if parent == "" else dir_start[parent]
            buf.extend(_pack_entry(".", True, dir_start[d], 0, b".          ", lfn=False))
            buf.extend(_pack_entry("..", True, parent_clus, 0, b"..         ", lfn=False))
        for name, is_dir, full in items[d]:
            if is_dir:
                buf.extend(_pack_entry(name, True, dir_start[full], 0, short[full]))
            else:
                buf.extend(_pack_entry(name, False, file_start[full], len(data_map[full]), short[full]))
        capacity = dir_clusters[d] * clus_bytes
        if len(buf) > capacity:
            raise ValueError(f"Directory {d or '<root>'} needs {len(buf)} B but has {capacity} B")
        write_clusters(dir_start[d], dir_clusters[d], bytes(buf))

    used_clusters = next_clus - 2
    free_clusters = clusters - used_clusters
    next_free = next_clus if free_clusters else 0xFFFFFFFF

    # BPB (boot sector + backup at sector 6)
    bpb = bytearray(SECTOR)
    struct.pack_into(
        "<3s8sHBHBHHBHHHIIIHHIHH12xBBBI11s8s",
        bpb,
        0,
        b"\xeb\x58\x90", b"WINBOOT ", SECTOR, sec_per_clus, FAT32_RESERVED_SECTORS, num_fats,
        0, 0, 0xF8, 0, 63, 255, hidden_sectors, total_sectors, fat_sectors,
        0, 0, root_start, 1, FAT32_BACKUP_BOOT_SECTOR, 0x80, 0, 0x29, 0x20261211,
        label_b, b"FAT32   ",
    )
    bpb[510:512] = b"\x55\xaa"
    img[0:SECTOR] = bpb
    img[FAT32_BACKUP_BOOT_SECTOR * SECTOR: (FAT32_BACKUP_BOOT_SECTOR + 1) * SECTOR] = bpb

    # FSInfo at sector 1 (lead signature, free count, next free, trail signature)
    fsi = bytearray(SECTOR)
    struct.pack_into("<I", fsi, 0, 0x41615252)
    struct.pack_into("<I", fsi, 0x1E4, 0x61417272)
    struct.pack_into("<I", fsi, 0x1E8, free_clusters & 0xFFFFFFFF)
    struct.pack_into("<I", fsi, 0x1EC, next_free & 0xFFFFFFFF)
    struct.pack_into("<I", fsi, 0x1FC, 0xAA550000)
    img[SECTOR: 2 * SECTOR] = fsi

    for fi in range(num_fats):
        fo = (FAT32_RESERVED_SECTORS + fi * fat_sectors) * SECTOR
        img[fo: fo + len(fat)] = fat

    return bytes(img)


# --------------------------------------------------------------------------- #
# GPT image builder
# --------------------------------------------------------------------------- #
def build_gpt_usb_image(
    files: List[Tuple[str, bytes]],
    output_path: Optional[str] = None,
    label: str = "WINPE_USB",
    esp_start_lba: int = 2048,
    sec_per_clus: int = 1,
    disk_guid: Optional[bytes] = None,
    part_guid: Optional[bytes] = None,
) -> bytes:
    """Create a UEFI-bootable GPT + FAT32 disk image containing *files*."""
    if esp_start_lba < 34:
        raise ValueError(f"esp_start_lba must be >= 34, got {esp_start_lba}")
    if disk_guid is not None and len(disk_guid) != 16:
        raise ValueError("disk_guid must be 16 raw bytes")
    if part_guid is not None and len(part_guid) != 16:
        raise ValueError("part_guid must be 16 raw bytes")

    fat_bytes = _build_fat32(files, label=label, sec_per_clus=sec_per_clus, hidden_sectors=esp_start_lba)
    fat_secs = len(fat_bytes) // SECTOR
    part_start = esp_start_lba
    part_end = part_start + fat_secs - 1
    total_secs = part_end + 34  # 33 sectors backup PE array + 1 backup header
    if total_secs > 0xFFFFFFFF:
        raise ValueError("Disk image exceeds the 32-bit LBA limit")

    disk = bytearray(total_secs * SECTOR)
    disk[part_start * SECTOR: (part_start + fat_secs) * SECTOR] = fat_bytes

    # Protective MBR (type 0xEE, one entry covering the whole disk)
    mbr = bytearray(SECTOR)
    struct.pack_into(
        "<BBBBBBBBII",
        mbr,
        446,
        0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF,
        1, min(0xFFFFFFFF, total_secs - 1),
    )
    mbr[510:512] = b"\x55\xaa"
    disk[0:SECTOR] = mbr

    # GPT Partition Entry Array (128 entries * 128 B = 32 sectors)
    pe = bytearray(128 * 128)
    part_guid_b = part_guid or uuid.uuid4().bytes_le
    pname = "EFI System Partition".encode("utf-16le")[:72].ljust(72, b"\x00")
    struct.pack_into("<16s16sQQQ72s", pe, 0, ESP_PART_GUID, part_guid_b, part_start, part_end, 0, pname)
    pe_crc = zlib.crc32(pe) & 0xFFFFFFFF

    disk_guid_b = disk_guid or uuid.uuid4().bytes_le
    backup_lba = total_secs - 1
    backup_pe_lba = total_secs - 33

    def pack_gpt_hdr(cur_lba: int, alt_lba: int, pe_lba: int) -> bytes:
        h = bytearray(SECTOR)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            h,
            0,
            b"EFI PART", 0x00010000, 92, 0, 0,
            cur_lba, alt_lba, 34, total_secs - 34,
            disk_guid_b, pe_lba, 128, 128, pe_crc,
        )
        struct.pack_into("<I", h, 16, zlib.crc32(h[:92]) & 0xFFFFFFFF)
        return bytes(h)

    disk[1 * SECTOR: 2 * SECTOR] = pack_gpt_hdr(1, backup_lba, 2)
    disk[2 * SECTOR: 2 * SECTOR + len(pe)] = pe
    disk[backup_pe_lba * SECTOR: backup_pe_lba * SECTOR + len(pe)] = pe
    disk[backup_lba * SECTOR: (backup_lba + 1) * SECTOR] = pack_gpt_hdr(backup_lba, 1, backup_pe_lba)

    out = bytes(disk)
    if output_path:
        parent = os.path.dirname(os.path.abspath(output_path))
        os.makedirs(parent or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(out)
    return out


# --------------------------------------------------------------------------- #
# FAT32 reader & verification
# --------------------------------------------------------------------------- #
def _fat_layout(img: bytes, part_start_lba: int = 2048) -> Dict[str, int]:
    base = part_start_lba * SECTOR
    if base + SECTOR > len(img):
        raise ValueError("Partition start lies outside the disk image")
    bpb = img[base: base + SECTOR]
    if bpb[510:512] != b"\x55\xaa":
        raise ValueError("ESP boot sector is missing the 0x55AA signature")
    bps, spc, reserved, num_fats = struct.unpack_from("<HBHB", bpb, 11)
    fat_sz = struct.unpack_from("<I", bpb, 36)[0]
    root_clus = struct.unpack_from("<I", bpb, 44)[0]
    total_sectors = struct.unpack_from("<I", bpb, 32)[0]
    if bps != SECTOR:
        raise ValueError(f"Unsupported FAT bytes-per-sector {bps} (expected 512)")
    if spc == 0 or spc & (spc - 1):
        raise ValueError(f"Invalid FAT sectors-per-cluster {spc}")
    if reserved < 1 or num_fats < 1 or fat_sz == 0:
        raise ValueError("Corrupt FAT32 BPB (reserved sectors / FAT size)")
    if bpb[82:90] != b"FAT32   ":
        raise ValueError("ESP partition is not formatted as FAT32")
    if root_clus < 2:
        raise ValueError(f"Invalid FAT32 root cluster {root_clus}")
    data_sectors = total_sectors - (reserved + num_fats * fat_sz)
    if data_sectors <= 0:
        raise ValueError("FAT32 BPB declares no data region")
    return {
        "base": base,
        "bps": bps,
        "spc": spc,
        "reserved": reserved,
        "num_fats": num_fats,
        "fat_sz": fat_sz,
        "fat_off": base + reserved * bps,
        "data_off": base + (reserved + num_fats * fat_sz) * bps,
        "clus_bytes": bps * spc,
        "root_clus": root_clus,
        "total_sectors": total_sectors,
        "total_clusters": data_sectors // spc,
    }


def _fat_chain(img: bytes, layout: Dict[str, int], start: int) -> List[int]:
    chain: List[int] = []
    seen = set()
    c = start
    limit = layout["total_clusters"] + 2
    while 2 <= c < limit:
        if c in seen:
            raise ValueError(f"FAT cluster chain loop at cluster {c}")
        seen.add(c)
        chain.append(c)
        nxt = struct.unpack_from("<I", img, layout["fat_off"] + c * 4)[0] & 0x0FFFFFFF
        if nxt >= 0x0FFFFFF8:
            return chain
        if nxt == 0:
            raise ValueError(f"FAT cluster chain from {start} runs into free cluster {c}")
        c = nxt
    raise ValueError(f"FAT cluster chain from {start} leaves the data region")


def list_fat32_files(img: bytes, part_start_lba: int = 2048) -> Dict[str, int]:
    """Read a FAT32 ESP and return ``{path: size}`` for every file (VFAT long names)."""
    layout = _fat_layout(img, part_start_lba)
    clus_bytes = layout["clus_bytes"]
    files: Dict[str, int] = {}

    def read_chain(start: int) -> bytes:
        buf = bytearray()
        for c in _fat_chain(img, layout, start):
            off = layout["data_off"] + (c - 2) * clus_bytes
            buf.extend(img[off: off + clus_bytes])
        return bytes(buf)

    def short_name(raw: bytes) -> str:
        base = raw[0:8].decode("ascii", "replace").rstrip(" ")
        ext = raw[8:11].decode("ascii", "replace").rstrip(" ")
        return f"{base}.{ext}" if ext else base

    def walk(start: int, prefix: str, depth: int = 0) -> None:
        if depth > 64:
            raise ValueError("FAT directory tree is nested too deeply")
        data = read_chain(start)
        lfn: List[int] = []
        for i in range(0, len(data), 32):
            ent = data[i: i + 32]
            if len(ent) < 32 or ent[0] == 0x00:
                break
            if ent[0] == 0xE5:
                lfn = []
                continue
            attr = ent[11]
            if attr & 0x3F == 0x0F:
                units = [
                    struct.unpack_from("<H", ent, off)[0]
                    for off in (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
                ]
                lfn = [u for u in units if u not in (0x0000, 0xFFFF)] + lfn
                continue
            if attr & 0x08:
                lfn = []
                continue
            name = "".join(chr(u) for u in lfn) if lfn else short_name(ent[0:11])
            lfn = []
            hi = struct.unpack_from("<H", ent, 20)[0]
            lo = struct.unpack_from("<H", ent, 26)[0]
            clus = (hi << 16) | lo
            size = struct.unpack_from("<I", ent, 28)[0]
            full = name if prefix == "" else f"{prefix}/{name}"
            if attr & 0x10:
                if name not in (".", ".."):
                    if clus == 0:
                        raise ValueError(f"Directory {full} has no cluster")
                    walk(clus, full, depth + 1)
            else:
                files[full] = size

    walk(layout["root_clus"], "")
    return files


def _check_gpt_header(hdr: bytes, total_sectors: int, my_lba: int, alt_lba: int, pe_lba: int) -> Tuple[int, int, int]:
    if hdr[:8] != b"EFI PART":
        raise ValueError(f"GPT header at LBA {my_lba} is missing the 'EFI PART' signature")
    rev, hsize, hcrc, _reserved = struct.unpack_from("<IIII", hdr, 8)
    if rev != 0x00010000:
        raise ValueError(f"Unsupported GPT revision 0x{rev:08X}")
    if hsize != 92:
        raise ValueError(f"Unsupported GPT header size {hsize}")
    tmp = bytearray(hdr[:hsize])
    struct.pack_into("<I", tmp, 16, 0)
    if (zlib.crc32(tmp) & 0xFFFFFFFF) != hcrc:
        raise ValueError(f"GPT header CRC-32 mismatch at LBA {my_lba}")
    cur, alt, first_usable, last_usable = struct.unpack_from("<QQQQ", hdr, 24)
    if cur != my_lba:
        raise ValueError(f"GPT header MyLBA is {cur}, expected {my_lba}")
    if alt != alt_lba:
        raise ValueError(f"GPT header AlternateLBA is {alt}, expected {alt_lba}")
    table_lba, num_pe, pe_sz, pe_crc = struct.unpack_from("<QIII", hdr, 72)
    if table_lba != pe_lba:
        raise ValueError(f"GPT header PartitionEntryLBA is {table_lba}, expected {pe_lba}")
    if num_pe != 128 or pe_sz != 128:
        raise ValueError(f"Unexpected GPT entry count/size {num_pe}/{pe_sz}")
    if last_usable != total_sectors - 34 or first_usable != 34:
        raise ValueError(
            f"Unexpected GPT usable range {first_usable}..{last_usable} (expected 34..{total_sectors - 34})"
        )
    return pe_lba, num_pe * pe_sz, pe_crc


def verify_gpt_usb_image(img: bytes, require_boot_file: bool = False) -> Dict[str, object]:
    """Verify protective MBR, primary/backup GPT CRCs, ESP bounds and the FAT32 contents."""
    if len(img) < 40 * SECTOR:
        raise ValueError("Disk image too small for GPT")
    if img[510:512] != b"\x55\xaa":
        raise ValueError("Missing MBR 0x55AA signature")
    part_type = img[446 + 4]
    mbr_lba = struct.unpack_from("<I", img, 446 + 8)[0]
    if part_type != 0xEE:
        raise ValueError(f"Protective MBR partition type is 0x{part_type:02X}, expected 0xEE")
    if mbr_lba != 1:
        raise ValueError(f"Protective MBR starts at LBA {mbr_lba}, expected 1")
    total_sectors = len(img) // SECTOR
    if total_sectors * SECTOR != len(img):
        raise ValueError("Disk image length is not a whole number of 512-byte sectors")
    backup_lba = total_sectors - 1
    backup_pe_lba = total_sectors - 33

    pe_size, pe_crc = _check_gpt_header(img[SECTOR: 2 * SECTOR], total_sectors, 1, backup_lba, 2)[1:]
    pe_raw = img[2 * SECTOR: 2 * SECTOR + pe_size]
    if (zlib.crc32(pe_raw) & 0xFFFFFFFF) != pe_crc:
        raise ValueError("Primary GPT Partition Entry Array CRC-32 mismatch")

    _bpe_size, bpe_crc = _check_gpt_header(
        img[backup_lba * SECTOR: (backup_lba + 1) * SECTOR], total_sectors, backup_lba, 1, backup_pe_lba
    )[1:]
    bpe_raw = img[backup_pe_lba * SECTOR: backup_pe_lba * SECTOR + pe_size]
    if (zlib.crc32(bpe_raw) & 0xFFFFFFFF) != bpe_crc:
        raise ValueError("Backup GPT Partition Entry Array CRC-32 mismatch")
    if bpe_raw != pe_raw:
        raise ValueError("Primary and backup GPT partition entry arrays differ")

    ptype, _pid, flba, llba, _attrs = struct.unpack_from("<16s16sQQQ", pe_raw, 0)
    if ptype != ESP_PART_GUID:
        raise ValueError("First GPT partition is not an EFI System Partition")
    if not 34 <= flba <= llba < backup_pe_lba:
        raise ValueError(f"ESP partition bounds {flba}..{llba} overlap the GPT metadata")

    layout = _fat_layout(img, flba)
    boot_sector_backup = img[(flba + FAT32_BACKUP_BOOT_SECTOR) * SECTOR:][:SECTOR]
    if boot_sector_backup != img[flba * SECTOR: (flba + 1) * SECTOR]:
        raise ValueError("FAT32 backup boot sector differs from the primary boot sector")

    files = list_fat32_files(img, flba)
    boot_file = next(
        (p for p in files if p.upper() == "EFI/BOOT/BOOTX64.EFI" or (
            p.upper().startswith("EFI/BOOT/BOOT") and p.upper().endswith(".EFI")
        )),
        "",
    )
    if require_boot_file and not boot_file:
        raise ValueError("ESP contains no EFI/BOOT/BOOT*.EFI boot application")

    return {
        "part_start_lba": flba,
        "part_end_lba": llba,
        "total_bytes": len(img),
        "cluster_size": layout["clus_bytes"],
        "total_clusters": layout["total_clusters"],
        "files": files,
        "boot_file": boot_file,
        "has_efi_boot": bool(boot_file),
    }
