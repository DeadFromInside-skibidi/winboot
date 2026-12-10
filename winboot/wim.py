"""
winboot.wim — Pure-Python Microsoft WIM Parser & .swm FAT32 Splitter
====================================================================
Reads ``MSWIM`` v1 headers, offset tables (50-byte ``RESHDR`` descriptors),
and UTF-16LE XML metadata, and splits >4 GiB ``install.wim`` archives into
numbered ``install.swm``, ``install2.swm``, ... volumes with valid part/GUID
headers cleanly verified against SHA-1 resource digests.
"""

from __future__ import annotations

import hashlib
import os
import struct
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

WIM_MAGIC = b"MSWIM\x00\x00\x00"
WIM_HEADER_SIZE = 208
WIM_FLAG_RESERVED = 0x00000001
WIM_FLAG_SPANNED = 0x00000008
WIM_FLAG_METADATA = 0x00000002


@dataclass
class WimResource:
    flags: int
    offset: int
    size: int
    original_size: int
    part_number: int
    ref_count: int
    sha1: bytes
    payload: bytes = b""


@dataclass
class WimHeader:
    flags: int
    chunk_size: int
    guid: bytes
    part_number: int
    total_parts: int
    image_count: int
    offset_table: Tuple[int, int, int, int]  # (size, flags, offset, orig_size)
    xml_data: Tuple[int, int, int, int]
    boot_meta: Tuple[int, int, int, int]
    boot_index: int


def _pack_reshdr(size: int, flags: int, offset: int, orig_size: int) -> bytes:
    sz_lo = size & 0xFFFFFFFFFFFFFF
    sz_hi_flags = (sz_lo) | ((flags & 0xFF) << 56)
    return struct.pack("<QQQ", sz_hi_flags, offset, orig_size)


def _unpack_reshdr(buf: bytes, pos: int = 0) -> Tuple[int, int, int, int]:
    sf, off, orig = struct.unpack_from("<QQQ", buf, pos)
    size = sf & 0x00FFFFFFFFFFFFFF
    flags = (sf >> 56) & 0xFF
    return size, flags, off, orig


def parse_wim_header(data: bytes) -> WimHeader:
    if len(data) < WIM_HEADER_SIZE or data[:8] != WIM_MAGIC:
        raise ValueError("Invalid WIM header (missing MSWIM magic)")
    cb_size, _ver, flags, csz, guid, part, tot, icnt = struct.unpack_from("<IIII16sHHI", data, 8)
    if cb_size < WIM_HEADER_SIZE:
        raise ValueError(f"Unexpected WIM header size {cb_size}")
    ot = _unpack_reshdr(data, 0x30)
    xml = _unpack_reshdr(data, 0x48)
    bm = _unpack_reshdr(data, 0x60)
    bidx = struct.unpack_from("<I", data, 0x78)[0]
    return WimHeader(
        flags=flags,
        chunk_size=csz,
        guid=guid,
        part_number=part,
        total_parts=tot,
        image_count=icnt,
        offset_table=ot,
        xml_data=xml,
        boot_meta=bm,
        boot_index=bidx,
    )


def _parse_offset_table(data: bytes, ot_spec: Tuple[int, int, int, int]) -> List[WimResource]:
    size, _flags, off, _orig = ot_spec
    if size == 0 or off == 0:
        return []
    out: List[WimResource] = []
    pos = off
    end = off + size
    while pos + 50 <= end:
        r_sz, r_fl, r_off, r_orig = _unpack_reshdr(data, pos)
        pno, refcnt, sha = struct.unpack_from("<HI20s", data, pos + 24)
        out.append(WimResource(r_fl, r_off, r_sz, r_orig, pno, refcnt, sha))
        pos += 50
    return out


def parse_wim_xml(data: bytes, xml_spec: Tuple[int, int, int, int]) -> str:
    sz, _fl, off, _orig = xml_spec
    if not sz or not off:
        return ""
    raw = data[off: off + sz]
    return raw.decode("utf-16le", errors="replace").lstrip("\ufeff")


def inspect_wim(data: bytes) -> Dict[str, object]:
    hdr = parse_wim_header(data)
    res = _parse_offset_table(data, hdr.offset_table)
    xml = parse_wim_xml(data, hdr.xml_data)
    return {
        "guid": str(uuid.UUID(bytes_le=hdr.guid)),
        "part_number": hdr.part_number,
        "total_parts": hdr.total_parts,
        "image_count": hdr.image_count,
        "boot_index": hdr.boot_index,
        "resources": len(res),
        "xml": xml,
    }


def _build_wim_header(hdr: WimHeader) -> bytes:
    buf = bytearray(WIM_HEADER_SIZE)
    struct.pack_into(
        "<8sIIII16sHHI",
        buf,
        0,
        WIM_MAGIC,
        WIM_HEADER_SIZE,
        0x00010D00,
        hdr.flags,
        hdr.chunk_size,
        hdr.guid,
        hdr.part_number,
        hdr.total_parts,
        hdr.image_count,
    )
    buf[0x30:0x48] = _pack_reshdr(*hdr.offset_table)
    buf[0x48:0x60] = _pack_reshdr(*hdr.xml_data)
    buf[0x60:0x78] = _pack_reshdr(*hdr.boot_meta)
    struct.pack_into("<I", buf, 0x78, hdr.boot_index)
    return bytes(buf)


def build_synthetic_wim(resources: List[Tuple[str, bytes]], image_name: str = "WinPE", bootable: bool = True) -> bytes:
    """Create a valid uncompressed ``.wim`` image (ideal for tests & staging)."""
    guid = uuid.uuid4().bytes_le
    pos = WIM_HEADER_SIZE
    res_entries: List[WimResource] = []
    body = bytearray()
    for _nm, blob in resources:
        r_off = pos + len(body)
        body.extend(blob)
        res_entries.append(
            WimResource(
                flags=0,
                offset=r_off,
                size=len(blob),
                original_size=len(blob),
                part_number=1,
                ref_count=1,
                sha1=hashlib.sha1(blob).digest(),
                payload=blob,
            )
        )

    ot_off = pos + len(body)
    ot_buf = bytearray()
    for r in res_entries:
        ot_buf.extend(_pack_reshdr(r.size, r.flags, r.offset, r.original_size))
        ot_buf.extend(struct.pack("<HI20s", r.part_number, r.ref_count, r.sha1))
    body.extend(ot_buf)

    xml_str = (
        f'<WIM><IMAGE INDEX="1"><NAME>{image_name}</NAME>'
        f'<TOTALBYTES>{sum(len(b) for _, b in resources)}</TOTALBYTES></IMAGE></WIM>'
    )
    xml_bytes = ("\ufeff" + xml_str).encode("utf-16le")
    xml_off = pos + len(body)
    body.extend(xml_bytes)

    hdr = WimHeader(
        flags=WIM_FLAG_RESERVED,
        chunk_size=32768,
        guid=guid,
        part_number=1,
        total_parts=1,
        image_count=1,
        offset_table=(len(ot_buf), 0, ot_off, len(ot_buf)),
        xml_data=(len(xml_bytes), 0, xml_off, len(xml_bytes)),
        boot_meta=(0, 0, 0, 0),
        boot_index=1 if bootable else 0,
    )
    return _build_wim_header(hdr) + bytes(body)


def split_wim(wim_bytes: bytes, max_part_bytes: int, out_dir: str, stem: str = "install") -> List[str]:
    """
    Split a WIM archive into numbered ``.swm`` parts (``install.swm``,
    ``install2.swm``, ...) each <= *max_part_bytes* (e.g. FAT32 4 GiB limit).
    """
    hdr = parse_wim_header(wim_bytes)
    resources = _parse_offset_table(wim_bytes, hdr.offset_table)
    xml_str = parse_wim_xml(wim_bytes, hdr.xml_data)
    xml_bytes = ("\ufeff" + xml_str).encode("utf-16le") if xml_str else b""
    overhead = WIM_HEADER_SIZE + len(xml_bytes) + 64

    # Bucket resources cleanly into parts
    parts: List[List[WimResource]] = [[]]
    cur_bytes = overhead
    for r in resources:
        blob = wim_bytes[r.offset: r.offset + r.size]
        need = r.size + 50
        if parts[-1] and cur_bytes + need > max_part_bytes:
            parts.append([])
            cur_bytes = overhead
        if need + overhead > max_part_bytes:
            raise ValueError(f"Single WIM resource ({r.size} B) exceeds max_part_bytes ({max_part_bytes} B)")
        parts[-1].append(WimResource(r.flags, r.offset, r.size, r.original_size, r.part_number, r.ref_count, r.sha1, blob))
        cur_bytes += need

    total_parts = len(parts)
    # Build global offset table referencing updated part_numbers and local part offsets
    global_ot: List[WimResource] = []
    part_bodies: List[Tuple[bytes, int, int]] = []  # (payload_bytes, ot_off, xml_off)
    for pno, plist in enumerate(parts, 1):
        buf = bytearray()
        for r in plist:
            local_off = WIM_HEADER_SIZE + len(buf)
            buf.extend(r.payload)
            global_ot.append(WimResource(r.flags, local_off, r.size, r.original_size, pno, r.ref_count, r.sha1))
        part_bodies.append((bytes(buf), 0, 0))

    ot_raw = bytearray()
    for gr in global_ot:
        ot_raw.extend(_pack_reshdr(gr.size, gr.flags, gr.offset, gr.original_size))
        ot_raw.extend(struct.pack("<HI20s", gr.part_number, gr.ref_count, gr.sha1))

    os.makedirs(out_dir, exist_ok=True)
    out_paths: List[str] = []
    for pno, (pbody, _, _) in enumerate(part_bodies, 1):
        fname = f"{stem}.swm" if pno == 1 else f"{stem}{pno}.swm"
        fpath = os.path.join(out_dir, fname)
        ot_off = WIM_HEADER_SIZE + len(pbody)
        xml_off = ot_off + len(ot_raw)
        phdr = WimHeader(
            flags=hdr.flags | WIM_FLAG_SPANNED,
            chunk_size=hdr.chunk_size,
            guid=hdr.guid,
            part_number=pno,
            total_parts=total_parts,
            image_count=hdr.image_count,
            offset_table=(len(ot_raw), 0, ot_off, len(ot_raw)),
            xml_data=(len(xml_bytes), 0, xml_off, len(xml_bytes)) if xml_bytes else (0, 0, 0, 0),
            boot_meta=(0, 0, 0, 0),
            boot_index=hdr.boot_index if pno == 1 else 0,
        )
        with open(fpath, "wb") as fh:
            fh.write(_build_wim_header(phdr) + pbody + bytes(ot_raw) + xml_bytes)
        out_paths.append(fpath)
    return out_paths


def verify_swm_set(paths: List[str]) -> Dict[str, object]:
    if not paths:
        raise ValueError("Empty SWM path list")
    raw_parts = []
    guids = set()
    for idx, p in enumerate(paths, 1):
        with open(p, "rb") as fh:
            data = fh.read()
        hdr = parse_wim_header(data)
        if hdr.part_number != idx or hdr.total_parts != len(paths):
            raise ValueError(f"{p}: expected part {idx}/{len(paths)}, got {hdr.part_number}/{hdr.total_parts}")
        guids.add(hdr.guid)
        raw_parts.append((hdr, data))
    if len(guids) != 1:
        raise ValueError("SWM set GUID mismatch across split volumes")
    hdr1, data1 = raw_parts[0]
    ot = _parse_offset_table(data1, hdr1.offset_table)
    for r in ot:
        part_data = raw_parts[r.part_number - 1][1]
        chunk = part_data[r.offset: r.offset + r.size]
        if hashlib.sha1(chunk).digest() != r.sha1:
            raise ValueError(f"Resource SHA-1 mismatch in part {r.part_number}")
    return {"parts": len(paths), "guid": str(uuid.UUID(bytes_le=hdr1.guid)), "resources": len(ot)}
