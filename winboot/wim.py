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
from xml.sax.saxutils import escape as _xml_escape

WIM_MAGIC = b"MSWIM\x00\x00\x00"
WIM_HEADER_SIZE = 208
WIM_VERSION = 0x00010D00
RESOURCE_ENTRY_SIZE = 50
MAX_SIZE_56BIT = 0x00FFFFFFFFFFFFFF

WIM_FLAG_RESERVED = 0x00000001
WIM_FLAG_COMPRESSED = 0x00000002
WIM_FLAG_INTEGRITY = 0x00000004
WIM_FLAG_SPANNED = 0x00000008
WIM_FLAG_RESOURCE_ONLY = 0x00000010
WIM_FLAG_METADATA_ONLY = 0x00000020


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
    if not 0 <= size <= MAX_SIZE_56BIT:
        raise ValueError(f"Resource size {size} does not fit in the 56-bit WIM size field")
    sz_hi_flags = size | ((flags & 0xFF) << 56)
    return struct.pack("<QQQ", sz_hi_flags, offset, orig_size)


def _unpack_reshdr(buf: bytes, pos: int = 0) -> Tuple[int, int, int, int]:
    if pos < 0 or pos + 24 > len(buf):
        raise ValueError(f"Truncated WIM resource header at offset 0x{pos:X}")
    sf, off, orig = struct.unpack_from("<QQQ", buf, pos)
    size = sf & MAX_SIZE_56BIT
    flags = (sf >> 56) & 0xFF
    return size, flags, off, orig


def _check_range(buf: bytes, offset: int, size: int, what: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(buf):
        raise ValueError(
            f"{what} out of bounds (offset=0x{offset:X}, size={size}, file={len(buf)} B)"
        )


def parse_wim_header(data: bytes) -> WimHeader:
    if len(data) < WIM_HEADER_SIZE or data[:8] != WIM_MAGIC:
        raise ValueError("Invalid WIM header (missing MSWIM magic)")
    cb_size, _ver, flags, csz, guid, part, tot, icnt = struct.unpack_from("<IIII16sHHI", data, 8)
    if cb_size < WIM_HEADER_SIZE:
        raise ValueError(f"Unexpected WIM header size {cb_size}")
    if cb_size > len(data):
        raise ValueError(f"WIM header size {cb_size} exceeds file size {len(data)} B")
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
    _check_range(data, off, size, "WIM offset table")
    out: List[WimResource] = []
    pos = off
    end = off + size
    while pos + RESOURCE_ENTRY_SIZE <= end:
        r_sz, r_fl, r_off, r_orig = _unpack_reshdr(data, pos)
        pno, refcnt, sha = struct.unpack_from("<HI20s", data, pos + 24)
        if r_sz:
            _check_range(data, r_off, r_sz, f"WIM resource entry at 0x{pos:X}")
        out.append(WimResource(r_fl, r_off, r_sz, r_orig, pno, refcnt, sha))
        pos += RESOURCE_ENTRY_SIZE
    return out


def parse_wim_xml(data: bytes, xml_spec: Tuple[int, int, int, int]) -> str:
    sz, _fl, off, _orig = xml_spec
    if not sz or not off:
        return ""
    _check_range(data, off, sz, "WIM XML data")
    raw = data[off: off + sz]
    if len(raw) % 2:
        raise ValueError("WIM XML data has an odd byte length (corrupt UTF-16LE)")
    return raw.decode("utf-16le", errors="replace").lstrip("\ufeff")


def _xml_localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].upper()


def parse_wim_image_names(xml: str) -> List[str]:
    """Return the ``<IMAGE><NAME>`` values from WIM XML metadata (namespace tolerant)."""
    if not xml.strip():
        return []
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        raise ValueError("WIM XML metadata is not well-formed XML") from None
    names: List[str] = []
    for el in root.iter():
        if _xml_localname(el.tag) != "IMAGE":
            continue
        name = ""
        for child in el:
            if _xml_localname(child.tag) == "NAME" and (child.text or "").strip():
                name = (child.text or "").strip()
                break
        names.append(name or f"Image {el.get('INDEX', '?')}")
    return names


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
        "flags": hdr.flags,
        "spanned": bool(hdr.flags & WIM_FLAG_SPANNED) or hdr.total_parts > 1,
        "compressed": hdr.chunk_size > 0,
        "chunk_size": hdr.chunk_size,
        "resources": len(res),
        "resource_bytes": sum(r.size for r in res),
        "image_names": parse_wim_image_names(xml),
        "xml": xml,
    }


def verify_wim(data: bytes) -> Dict[str, object]:
    """Verify a standalone ``.wim``: header, resource bounds, SHA-1 digests and XML."""
    hdr = parse_wim_header(data)
    if hdr.total_parts > 1:
        raise ValueError(
            f"This is part {hdr.part_number}/{hdr.total_parts} of a split WIM; "
            "verify the whole set with 'winboot verify *.swm'"
        )
    if hdr.part_number != 1:
        raise ValueError(f"Unspanned WIM must be part 1, got part {hdr.part_number}")
    res = _parse_offset_table(data, hdr.offset_table)
    for idx, r in enumerate(res):
        if r.offset + r.size > len(data):
            raise ValueError(f"Resource {idx} lies outside the file ({r.size} B at 0x{r.offset:X})")
        if hashlib.sha1(data[r.offset: r.offset + r.size]).digest() != r.sha1:
            raise ValueError(f"Resource {idx} SHA-1 digest mismatch (offset 0x{r.offset:X})")
        if r.part_number not in (0, 1):
            raise ValueError(f"Resource {idx} points at part {r.part_number} but this WIM has 1 part")
    xml = parse_wim_xml(data, hdr.xml_data)
    names = parse_wim_image_names(xml)
    if hdr.image_count and len(names) != hdr.image_count:
        raise ValueError(f"Header declares {hdr.image_count} image(s) but XML lists {len(names)}")
    if hdr.boot_index > max(hdr.image_count, 1):
        raise ValueError(f"Boot index {hdr.boot_index} exceeds image count {hdr.image_count}")
    return {
        "guid": str(uuid.UUID(bytes_le=hdr.guid)),
        "images": len(names),
        "image_names": names,
        "resources": len(res),
        "resource_bytes": sum(r.size for r in res),
        "boot_index": hdr.boot_index,
        "compressed": hdr.chunk_size > 0,
    }


def _build_wim_header(hdr: WimHeader) -> bytes:
    buf = bytearray(WIM_HEADER_SIZE)
    struct.pack_into(
        "<8sIIII16sHHI",
        buf,
        0,
        WIM_MAGIC,
        WIM_HEADER_SIZE,
        WIM_VERSION,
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


def _xml_bytes(xml_str: str) -> bytes:
    return ("\ufeff" + xml_str).encode("utf-16le")


def build_synthetic_wim(
    resources: List[Tuple[str, bytes]],
    image_name: str = "WinPE",
    bootable: bool = True,
    image_count: int = 1,
) -> bytes:
    """Create a valid uncompressed ``.wim`` image (ideal for tests & staging)."""
    if not 1 <= image_count <= 0xFFFF:
        raise ValueError("image_count must be between 1 and 65535")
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

    xml_str = "<WIM>"
    for i in range(1, image_count + 1):
        name = image_name if image_count == 1 else f"{image_name} {i}"
        xml_str += (
            f'<IMAGE INDEX="{i}"><NAME>{_xml_escape(name)}</NAME>'
            f"<TOTALBYTES>{sum(len(b) for _, b in resources)}</TOTALBYTES></IMAGE>"
        )
    xml_str += "</WIM>"
    xml_bytes = _xml_bytes(xml_str)
    xml_off = pos + len(body)
    body.extend(xml_bytes)

    hdr = WimHeader(
        flags=0,
        chunk_size=0,
        guid=guid,
        part_number=1,
        total_parts=1,
        image_count=image_count,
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
    if max_part_bytes <= WIM_HEADER_SIZE:
        raise ValueError(f"max_part_bytes ({max_part_bytes}) is smaller than a WIM header")
    if not stem or any(c in stem for c in '\\/:*?"<>|'):
        raise ValueError(f"Invalid output stem: {stem!r}")
    hdr = parse_wim_header(wim_bytes)
    resources = _parse_offset_table(wim_bytes, hdr.offset_table)
    xml_str = parse_wim_xml(wim_bytes, hdr.xml_data)
    xml_bytes = _xml_bytes(xml_str) if xml_str else b""

    # Every part carries the full offset table (shared GUID + part numbers) and XML.
    overhead = WIM_HEADER_SIZE + RESOURCE_ENTRY_SIZE * len(resources) + len(xml_bytes)
    if overhead >= max_part_bytes:
        raise ValueError(
            f"max_part_bytes ({max_part_bytes} B) is too small: header + offset table + XML "
            f"need {overhead} B for {len(resources)} resource(s)"
        )

    parts: List[List[WimResource]] = [[]]
    cur_bytes = overhead
    for r in resources:
        need = r.size + RESOURCE_ENTRY_SIZE
        if need + overhead > max_part_bytes:
            raise ValueError(
                f"Single WIM resource ({r.size} B at 0x{r.offset:X}) does not fit in a "
                f"{max_part_bytes} B part (usable payload is {max_part_bytes - overhead} B)"
            )
        if parts[-1] and cur_bytes + need > max_part_bytes:
            parts.append([])
            cur_bytes = overhead
        blob = wim_bytes[r.offset: r.offset + r.size]
        if hashlib.sha1(blob).digest() != r.sha1:
            raise ValueError(f"Source WIM resource at 0x{r.offset:X} fails its SHA-1 digest")
        parts[-1].append(
            WimResource(r.flags, r.offset, r.size, r.original_size, r.part_number, r.ref_count, r.sha1, blob)
        )
        cur_bytes += need

    total_parts = len(parts)
    global_ot: List[WimResource] = []
    part_bodies: List[bytes] = []
    for pno, plist in enumerate(parts, 1):
        buf = bytearray()
        for r in plist:
            local_off = WIM_HEADER_SIZE + len(buf)
            buf.extend(r.payload)
            global_ot.append(WimResource(r.flags, local_off, r.size, r.original_size, pno, r.ref_count, r.sha1))
        part_bodies.append(bytes(buf))

    ot_raw = bytearray()
    for gr in global_ot:
        ot_raw.extend(_pack_reshdr(gr.size, gr.flags, gr.offset, gr.original_size))
        ot_raw.extend(struct.pack("<HI20s", gr.part_number, gr.ref_count, gr.sha1))

    os.makedirs(out_dir, exist_ok=True)
    out_paths: List[str] = []
    for pno, pbody in enumerate(part_bodies, 1):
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
        part_raw = _build_wim_header(phdr) + pbody + bytes(ot_raw) + xml_bytes
        if len(part_raw) > max_part_bytes:
            raise ValueError(
                f"Internal sizing error: part {pno} is {len(part_raw)} B > max {max_part_bytes} B"
            )
        with open(fpath, "wb") as fh:
            fh.write(part_raw)
        out_paths.append(fpath)
    return out_paths


def verify_swm_set(paths: List[str]) -> Dict[str, object]:
    """Verify a split ``.swm`` set in any order: parts, shared GUID, tables and SHA-1."""
    if not paths:
        raise ValueError("Empty SWM path list")
    loaded: List[Tuple[str, WimHeader, bytes]] = []
    for p in paths:
        if not os.path.isfile(p):
            raise ValueError(f"Not a file: {p}")
        with open(p, "rb") as fh:
            data = fh.read()
        loaded.append((p, parse_wim_header(data), data))

    totals = {h.total_parts for _, h, _ in loaded}
    if len(totals) != 1:
        raise ValueError("SWM parts disagree on total_parts")
    total = totals.pop()
    if total != len(paths):
        raise ValueError(f"SWM set has {len(paths)} file(s) but headers declare {total} part(s)")

    by_part: Dict[int, Tuple[str, WimHeader, bytes]] = {}
    for p, h, d in loaded:
        if not 1 <= h.part_number <= total:
            raise ValueError(f"{p}: part number {h.part_number} is out of range 1..{total}")
        if h.part_number in by_part:
            raise ValueError(f"Duplicate part number {h.part_number} ({p})")
        if not (h.flags & WIM_FLAG_SPANNED):
            raise ValueError(f"{p}: missing WIM_FLAG_SPANNED")
        by_part[h.part_number] = (p, h, d)
    if set(by_part) != set(range(1, total + 1)):
        missing = sorted(set(range(1, total + 1)) - set(by_part))
        raise ValueError(f"SWM set is missing part(s): {missing}")

    guids = {h.guid for _, h, _ in loaded}
    if len(guids) != 1:
        raise ValueError("SWM set GUID mismatch across split volumes")

    ref_keys: Optional[List[Tuple[bytes, int, int, int]]] = None
    for idx in range(1, total + 1):
        p, h, d = by_part[idx]
        table = _parse_offset_table(d, h.offset_table)
        if not table:
            raise ValueError(f"{p}: empty offset table")
        keys = [(r.sha1, r.part_number, r.size, r.original_size) for r in table]
        if ref_keys is None:
            ref_keys = keys
        elif keys != ref_keys:
            raise ValueError(f"{p}: offset table differs from part 1")
        for r in table:
            if not 1 <= r.part_number <= total:
                raise ValueError(f"{p}: resource points at part {r.part_number} outside 1..{total}")
            if r.part_number == idx:
                if r.offset + r.size > len(d):
                    raise ValueError(f"{p}: resource at 0x{r.offset:X} runs past end of part")
                if hashlib.sha1(d[r.offset: r.offset + r.size]).digest() != r.sha1:
                    raise ValueError(f"{p}: resource SHA-1 mismatch at 0x{r.offset:X}")

    hdr1, data1 = by_part[1][1], by_part[1][2]
    xml = parse_wim_xml(data1, hdr1.xml_data)
    names = parse_wim_image_names(xml)
    if hdr1.image_count and len(names) != hdr1.image_count:
        raise ValueError(f"Part 1 declares {hdr1.image_count} image(s) but XML lists {len(names)}")
    return {
        "parts": total,
        "guid": str(uuid.UUID(bytes_le=hdr1.guid)),
        "resources": len(ref_keys or []),
        "images": len(names),
        "image_names": names,
        "boot_index": hdr1.boot_index,
        "xml": xml,
    }
