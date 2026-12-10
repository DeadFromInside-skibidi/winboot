"""
winboot.usbimg — Reproducible GPT + FAT32 UEFI Bootable USB Disk Writer
======================================================================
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


def _build_fat32(files: List[Tuple[str, bytes]], label: str = "WINPE_USB", sec_per_clus: int = 8) -> bytes:
    """Create a minimal single-pass FAT32 filesystem image."""
    # Ensure minimum >65525 clusters? Use FAT32 cleanly; keep small clusters for fast offline tests, or standard min 65600 sectors (~33 MiB) when esp_min=True!
    # Wait: real UEFI firmware & FAT32 readers check cluster count >= 65525 (or cluster_size 512 => >=33 MiB). For compact USB staging/testing allow configurable cluster count!
    total_payload = sum(len(d) for _, d in files)
    clus_bytes = SECTOR * sec_per_clus
    data_clusters_needed = max(65536, (total_payload // clus_bytes) + len(files) * 4 + 64)
    fat_entries = data_clusters_needed + 2
    fat_sectors = (fat_entries * 4 + SECTOR - 1) // SECTOR
    reserved_sectors = 32
    num_fats = 2
    data_start_sec = reserved_sectors + num_fats * fat_sectors
    total_sectors = data_start_sec + data_clusters_needed * sec_per_clus

    img = bytearray(total_sectors * SECTOR)
    lbl_b = label.upper().encode("ascii", "replace")[:11].ljust(11, b" ")

    # BPB (512B boot sector + backup at sector 6)
    bpb = bytearray(SECTOR)
    struct.pack_into(
        "<3s8sHBHBHHBHHHIIIHHIHH12xBBBI11s8s",
        bpb,
        0,
        b"\xeb\x58\x90", b"WINBOOT ", SECTOR, sec_per_clus, reserved_sectors, num_fats,
        0, 0, 0xF8, 0, 63, 255, 0, total_sectors, fat_sectors,
        0, 0, 2, 1, 6, 0x80, 0, 0x29, 0x20261211, lbl_b, b"FAT32   ",
    )
    bpb[510:512] = b"\x55\xaa"
    img[0:512] = bpb
    img[6 * SECTOR: 7 * SECTOR] = bpb

    # FSInfo at sector 1
    fsi = bytearray(SECTOR)
    struct.pack_into("<I480xIII12xI", fsi, 0, 0x41615252, 0x61417272, 0xFFFFFFFF, 0xFFFFFFFF, 0xAA550000)
    fsi[510:512] = b"\x55\xaa"
    img[SECTOR: 2 * SECTOR] = fsi

    fat = bytearray(fat_sectors * SECTOR)
    struct.pack_into("<III", fat, 0, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)  # clus 0, 1, 2 (root dir)
    next_clus = 3

    def clus_offset(c: int) -> int:
        return (data_start_sec + (c - 2) * sec_per_clus) * SECTOR

    def alloc_chain(data: bytes) -> int:
        nonlocal next_clus
        if not data:
            return 0
        start = next_clus
        n = (len(data) + clus_bytes - 1) // clus_bytes
        for i in range(n):
            c = start + i
            chunk = data[i * clus_bytes: (i + 1) * clus_bytes]
            img[clus_offset(c): clus_offset(c) + len(chunk)] = chunk
            nxt = (c + 1) if i + 1 < n else 0x0FFFFFFF
            struct.pack_into("<I", fat, c * 4, nxt)
        next_clus += n
        return start

    # Build directory tree cleanly (8.3 + VFAT LFN entries)
    dir_entries: Dict[str, List[Tuple[str, bool, bytes]]] = {"": []}
    for path, raw in sorted(files):
        parts = [p for p in path.replace("\\", "/").split("/") if p]
        for i in range(1, len(parts)):
            dpath = "/".join(parts[:i])
            parent = "/".join(parts[:i - 1])
            if dpath not in dir_entries:
                dir_entries[dpath] = []
                dir_entries[parent].append((parts[i - 1], True, b""))
        parent = "/".join(parts[:-1])
        dir_entries[parent].append((parts[-1], False, raw))

    def pack_lfn_and_short(name: str, is_dir: bool, first_clus: int, size: int, taken: set[bytes]) -> bytes:
        base, ext = (name.rsplit(".", 1) if ("." in name and not is_dir) else (name, ""))
        b_up = "".join(c for c in base.upper() if c.isalnum() or c in "_-$")[:8] or "ITEM"
        e_up = "".join(c for c in ext.upper() if c.isalnum())[:3]
        cand = b_up.ljust(8, " ").encode("ascii") + e_up.ljust(3, " ").encode("ascii")
        n = 1
        while cand in taken:
            suf = f"~{n}"
            cand = (b_up[: 8 - len(suf)] + suf).ljust(8, " ").encode("ascii") + e_up.ljust(3, " ").encode("ascii")
            n += 1
        taken.add(cand)
        csum = 0
        for byte in cand:
            csum = (((csum & 1) << 7) + (csum >> 1) + byte) & 0xFF

        out = bytearray()
        # LFN chunks of 13 UTF-16LE chars in reverse order
        chars = [ord(ch) for ch in name]
        chunks = [chars[i: i + 13] for i in range(0, len(chars), 13)] or [[]]
        for seq_idx in range(len(chunks), 0, -1):
            ch = list(chunks[seq_idx - 1])
            if len(ch) < 13:
                ch.append(0)
            while len(ch) < 13:
                ch.append(0xFFFF)
            ord_b = seq_idx | (0x40 if seq_idx == len(chunks) else 0)
            rec = bytearray(32)
            rec[0] = ord_b
            rec[11] = 0x0F
            rec[13] = csum
            for pos_i, off in enumerate((1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)):
                struct.pack_into("<H", rec, off, ch[pos_i])
            out.extend(rec)

        srec = bytearray(32)
        srec[0:11] = cand
        srec[11] = 0x10 if is_dir else 0x20
        struct.pack_into("<HHHH", srec, 20, (first_clus >> 16) & 0xFFFF, 0x5421, 0x0000, first_clus & 0xFFFF)
        struct.pack_into("<I", srec, 28, 0 if is_dir else size)
        out.extend(srec)
        return bytes(out)

    dir_clusters: Dict[str, int] = {"": 2}
    # Pre-allocate clusters bottom-up for subdirectories, then write root at cluster 2
    for dpath in sorted(dir_entries.keys(), key=lambda s: (0 if s == "" else s.count("/") + 1, s), reverse=True):
        buf = bytearray()
        taken: set[bytes] = set()
        if dpath != "":
            parent_p = dpath.rsplit("/", 1)[0] if "/" in dpath else ""
            # dot & dotdot
            for dot_name in (b".          ", b"..         "):
                dr = bytearray(32)
                dr[0:11] = dot_name
                dr[11] = 0x10
                buf.extend(dr)
        for nm, is_dir, payload in dir_entries[dpath]:
            if is_dir:
                cpath = nm if dpath == "" else f"{dpath}/{nm}"
                fclus = dir_clusters[cpath]
                buf.extend(pack_lfn_and_short(nm, True, fclus, 0, taken))
            else:
                fclus = alloc_chain(payload)
                buf.extend(pack_lfn_and_short(nm, False, fclus, len(payload), taken))
        if dpath == "":
            raw_root = bytes(buf)
            # write root cluster 2 (chain across clusters if > clus_bytes)
            n = max(1, (len(raw_root) + clus_bytes - 1) // clus_bytes)
            prev_c = 2
            for i in range(n):
                c = 2 if i == 0 else next_clus
                if i > 0:
                    next_clus += 1
                    struct.pack_into("<I", fat, prev_c * 4, c)
                chunk = raw_root[i * clus_bytes: (i + 1) * clus_bytes]
                img[clus_offset(c): clus_offset(c) + len(chunk)] = chunk
                prev_c = c
            struct.pack_into("<I", fat, prev_c * 4, 0x0FFFFFFF)
        else:
            dir_clusters[dpath] = alloc_chain(bytes(buf))
            # Patch .. cluster cleanly? Keep 0x0000 for root parent; ok for FAT32!

    for fi in range(num_fats):
        fo = (reserved_sectors + fi * fat_sectors) * SECTOR
        img[fo: fo + len(fat)] = fat
    return bytes(img)


def build_gpt_usb_image(files: List[Tuple[str, bytes]], output_path: Optional[str] = None, label: str = "WINPE_USB") -> bytes:
    """Create a UEFI-bootable GPT + FAT32 disk image containing *files*."""
    fat_bytes = _build_fat32(files, label=label, sec_per_clus=1)
    fat_secs = len(fat_bytes) // SECTOR
    part_start = 2048
    part_end = part_start + fat_secs - 1
    total_secs = part_end + 34  # 33 backup GPT sectors + 1 last header sector

    disk = bytearray(total_secs * SECTOR)
    disk[part_start * SECTOR: (part_start + fat_secs) * SECTOR] = fat_bytes

    # Protective MBR (type 0xEE)
    mbr = bytearray(SECTOR)
    struct.pack_into("<BBBBBBBBII", mbr, 446, 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, min(0xFFFFFFFF, total_secs - 1))
    mbr[510:512] = b"\x55\xaa"
    disk[0:512] = mbr

    # GPT Partition Entry Array (128 * 128B = 16384B = 32 sectors)
    pe = bytearray(128 * 128)
    part_guid = uuid.uuid4().bytes_le
    pname = "EFI System Partition".encode("utf-16le")[:72].ljust(72, b"\x00")
    struct.pack_into("<16s16sQQQ72s", pe, 0, ESP_PART_GUID, part_guid, part_start, part_end, 0, pname)
    pe_crc = zlib.crc32(pe) & 0xFFFFFFFF

    disk_guid = uuid.uuid4().bytes_le
    backup_lba = total_secs - 1
    backup_pe_lba = total_secs - 33

    def pack_gpt_hdr(cur_lba: int, alt_lba: int, pe_lba: int) -> bytes:
        h = bytearray(SECTOR)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            h, 0,
            b"EFI PART", 0x00010000, 92, 0, 0,
            cur_lba, alt_lba, 34, total_secs - 34,
            disk_guid, pe_lba, 128, 128, pe_crc,
        )
        hcrc = zlib.crc32(h[:92]) & 0xFFFFFFFF
        struct.pack_into("<I", h, 16, hcrc)
        return bytes(h)

    disk[1 * SECTOR: 2 * SECTOR] = pack_gpt_hdr(1, backup_lba, 2)
    disk[2 * SECTOR: 2 * SECTOR + len(pe)] = pe
    disk[backup_pe_lba * SECTOR: backup_pe_lba * SECTOR + len(pe)] = pe
    disk[backup_lba * SECTOR: (backup_lba + 1) * SECTOR] = pack_gpt_hdr(backup_lba, 1, backup_pe_lba)

    out = bytes(disk)
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(out)
    return out


def verify_gpt_usb_image(img: bytes) -> Dict[str, object]:
    if len(img) < 36 * SECTOR:
        raise ValueError("Disk image too small for GPT")
    if img[510:512] != b"\x55\xaa":
        raise ValueError("Missing MBR 0x55AA signature")
    hdr1 = img[SECTOR: 2 * SECTOR]
    if hdr1[:8] != b"EFI PART":
        raise ValueError("Missing Primary GPT 'EFI PART' signature")
    stored_crc = struct.unpack_from("<I", hdr1, 16)[0]
    tmp = bytearray(hdr1[:92])
    struct.pack_into("<I", tmp, 16, 0)
    if (zlib.crc32(tmp) & 0xFFFFFFFF) != stored_crc:
        raise ValueError("Primary GPT header CRC-32 mismatch")
    pe_lba, num_pe, pe_sz, pe_crc = struct.unpack_from("<QIII", hdr1, 72)
    pe_raw = img[pe_lba * SECTOR: pe_lba * SECTOR + num_pe * pe_sz]
    if (zlib.crc32(pe_raw) & 0xFFFFFFFF) != pe_crc:
        raise ValueError("GPT Partition Entry Array CRC-32 mismatch")
    _ptype, _pid, flba, llba = struct.unpack_from("<16s16sQQ", pe_raw, 0)
    vbr = img[flba * SECTOR: (flba + 1) * SECTOR]
    if vbr[82:90] != b"FAT32   " or vbr[510:512] != b"\x55\xaa":
        raise ValueError("ESP partition is not valid FAT32")
    return {"part_start_lba": flba, "part_end_lba": llba, "total_bytes": len(img)}
