"""
winboot.regf — Pure-Python Windows Registry Hive (regf) Reader, Writer & BCD Mutator
====================================================================================
Implements the Windows ``regf`` base block (with XOR-32 header checksum),
``hbin`` pages, ``nk`` key nodes, ``lf``/``lh``/``li`` subkey lists, and ``vk``
value cells so BCD / Registry hives can be inspected and patched without Windows.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Tuple

REGF_MAGIC = b"regf"
HBIN_MAGIC = b"hbin"
BASE_BLOCK_SIZE = 4096
HBIN_HEADER_SIZE = 32

REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11

KEY_COMP_NAME = 0x0020
KEY_HIVE_ENTRY = 0x0004
KEY_NO_DELETE = 0x0008
VALUE_COMP_NAME = 0x0001

NK_HEADER_SIZE = 76
VK_HEADER_SIZE = 20
NK_PARENT_FIELD = 4 + 16  # cell size field + (sig, flags, timestamp, spare)


def _regf_checksum(header512: bytes) -> int:
    csum = 0
    for i in range(0, 508, 4):
        csum ^= struct.unpack_from("<I", header512, i)[0]
    if csum == 0:
        return 1
    if csum == 0xFFFFFFFF:
        return 0xFFFFFFFE
    return csum


def _pack_cell(payload: bytes) -> bytes:
    total = ((4 + len(payload)) + 7) & ~7
    pad = total - (4 + len(payload))
    return struct.pack("<i", -total) + payload + (b"\x00" * pad)


def _cell_size(payload_len: int) -> int:
    return ((4 + payload_len) + 7) & ~7


def _encode_name(name: str) -> Tuple[bytes, bool]:
    """Encode a key/value name as compressed ASCII when possible, else UTF-16LE."""
    try:
        return name.encode("ascii"), True
    except UnicodeEncodeError:
        return name.encode("utf-16le"), False


def _decode_name(raw: bytes, compressed: bool) -> str:
    if compressed:
        return raw.decode("ascii", "replace")
    return raw.decode("utf-16le", "replace")


def _pack_vk(name: str, val_type: int, data: bytes, data_offset: int) -> bytes:
    nb, compressed = _encode_name(name)
    if len(data) <= 4:
        dlen = len(data) | 0x80000000
        doff = struct.unpack("<I", data.ljust(4, b"\x00"))[0]
    else:
        dlen = len(data)
        doff = data_offset
    flags = VALUE_COMP_NAME if compressed else 0
    return _pack_cell(struct.pack("<2sHIIIHH", b"vk", len(nb), dlen, doff, val_type, flags, 0) + nb)


def _pack_nk(
    name: str,
    *,
    is_root: bool,
    parent_off: int,
    subkey_cnt: int = 0,
    subkey_list_off: int = 0xFFFFFFFF,
    val_cnt: int = 0,
    val_list_off: int = 0xFFFFFFFF,
) -> bytes:
    nb, compressed = _encode_name(name)
    base = KEY_HIVE_ENTRY | KEY_NO_DELETE
    flags = (base | KEY_COMP_NAME) if compressed else base
    # nk after the 2B sig: flags(H), wtime(Q), spare(I), parent(I), nsubkeys(I), nvolsubkeys(I),
    # subkey_list(I), vol_subkey_list(I), nvals(I), val_list(I), sec(I), class(I), maxs(I), maxcs(I),
    # maxvn(I), maxvd(I), workvar(I), namelen(H), classlen(H)
    hdr = struct.pack(
        "<2sHQIIIIIIIIIIIIIIIHH",
        b"nk",
        flags,
        133500000000000000,
        0,
        parent_off,
        subkey_cnt,
        0,
        subkey_list_off,
        0xFFFFFFFF,
        val_cnt,
        val_list_off,
        0xFFFFFFFF,
        0xFFFFFFFF,
        16,
        0,
        16,
        64,
        0,
        len(nb),
        0,
    )
    return _pack_cell(hdr + nb)


def _encode_value_data(vtype: int, vdata: Any) -> bytes:
    if vtype == REG_DWORD:
        return struct.pack("<I", int(vdata) & 0xFFFFFFFF)
    if vtype == REG_QWORD:
        return struct.pack("<Q", int(vdata) & 0xFFFFFFFFFFFFFFFF)
    if vtype == REG_SZ:
        return (str(vdata) + "\x00").encode("utf-16le")
    if vtype in (REG_EXPAND_SZ,):
        return (str(vdata) + "\x00").encode("utf-16le")
    if vtype == REG_MULTI_SZ:
        items = [str(x) for x in vdata] if not isinstance(vdata, (str, bytes)) else [str(vdata)]
        return ("\x00".join(items) + "\x00\x00").encode("utf-16le") if items else b"\x00\x00"
    if isinstance(vdata, bytearray):
        return bytes(vdata)
    return bytes(vdata)


def build_regf_hive(tree: Dict[str, Dict[str, Tuple[int, Any]]], root_name: str = "BCD") -> bytes:
    """
    Create a valid ``regf`` Registry hive from ``{subkey_path: {val_name: (reg_type, value)}}``.
    Every key gets valid ``parent`` back-links, ``lf`` subkey lists, value lists and the
    XOR-32 base-block checksum.
    """
    if not root_name:
        raise ValueError("root_name must not be empty")
    hbin = bytearray(HBIN_HEADER_SIZE)  # fill hbin header after packing cells

    key_set = {""}
    for k in tree.keys():
        parts = [p for p in k.split("\\") if p]
        for i in range(1, len(parts) + 1):
            key_set.add("\\".join(parts[:i]))
    sorted_keys = sorted(key_set)
    children: Dict[str, List[str]] = {k: [] for k in sorted_keys}
    for k in sorted_keys:
        if k:
            parent = k.rsplit("\\", 1)[0] if "\\" in k else ""
            children[parent].append(k)

    def add_cell(raw_cell: bytes) -> int:
        off = len(hbin)
        hbin.extend(raw_cell)
        return off

    # Serialize bottom-up so subkey lists know child nk offsets
    nk_offsets: Dict[str, int] = {}
    for k in sorted(sorted_keys, key=lambda s: (0 if s == "" else (s.count("\\") + 1), s), reverse=True):
        vals = tree.get(k, {})
        vk_offs: List[int] = []
        for vname in sorted(vals):
            vtype, vdata = vals[vname]
            raw_val = _encode_value_data(vtype, vdata)
            doff = add_cell(_pack_cell(raw_val)) if len(raw_val) > 4 else 0
            vk_offs.append(add_cell(_pack_vk(vname, vtype, raw_val, doff)))
        val_list_off = add_cell(_pack_cell(struct.pack(f"<{len(vk_offs)}I", *vk_offs))) if vk_offs else 0xFFFFFFFF

        kids = children[k]
        if kids:
            lf_body = bytearray(struct.pack("<2sH", b"lf", len(kids)))
            for ck in kids:
                cname, _ = _encode_name(ck.rsplit("\\", 1)[-1])
                lf_body.extend(struct.pack("<I4s", nk_offsets[ck], cname[:4].ljust(4, b"\x00")))
            sub_list_off = add_cell(_pack_cell(bytes(lf_body)))
        else:
            sub_list_off = 0xFFFFFFFF

        kname = root_name if k == "" else k.rsplit("\\", 1)[-1]
        nk_offsets[k] = add_cell(
            _pack_nk(
                kname,
                is_root=(k == ""),
                parent_off=0xFFFFFFFF,
                subkey_cnt=len(kids),
                subkey_list_off=sub_list_off,
                val_cnt=len(vk_offs),
                val_list_off=val_list_off,
            )
        )

    # Second pass: point every key at its real parent nk cell (root self-links as 0xFFFFFFFF)
    for k, off in nk_offsets.items():
        parent = 0xFFFFFFFF if k == "" else nk_offsets[k.rsplit("\\", 1)[0] if "\\" in k else ""]
        struct.pack_into("<I", hbin, off + NK_PARENT_FIELD, parent)

    # Pad hbin to a 4096-byte boundary with one free cell (a cell may not cross a page)
    rem = (-len(hbin)) % BASE_BLOCK_SIZE
    if rem == 0:
        rem = BASE_BLOCK_SIZE
    if rem < 8:
        rem += BASE_BLOCK_SIZE
    hbin.extend(struct.pack("<i", rem) + b"\x00" * (rem - 4))

    struct.pack_into("<4sIIIIQI", hbin, 0, HBIN_MAGIC, 0, len(hbin), 0, 0, 0, 0)

    hdr = bytearray(BASE_BLOCK_SIZE)
    struct.pack_into(
        "<4sIIQIIIIIIII",
        hdr,
        0,
        REGF_MAGIC,
        1,
        1,
        133500000000000000,
        1,
        5,
        0,
        1,
        nk_offsets[""],
        len(hbin),
        1,
        0,
    )
    fn_enc = root_name.encode("utf-16le")[:64]
    if len(fn_enc) % 2:
        fn_enc = fn_enc[:-1]
    hdr[0x30: 0x30 + len(fn_enc)] = fn_enc
    csum = _regf_checksum(bytes(hdr[:512]))
    struct.pack_into("<I", hdr, 0x1FC, csum)
    return bytes(hdr) + bytes(hbin)


def parse_regf_hive(data: bytes) -> Dict[str, Any]:
    if len(data) < BASE_BLOCK_SIZE + BASE_BLOCK_SIZE or data[:4] != REGF_MAGIC:
        raise ValueError("Invalid regf hive header")
    seq1, seq2, _ts, maj, minv, _t, _f, root_off, hbin_len = struct.unpack_from("<IIQIIIIII", data, 4)
    stored_csum = struct.unpack_from("<I", data, 0x1FC)[0]
    if _regf_checksum(data[:512]) != stored_csum:
        raise ValueError("regf header XOR-32 checksum mismatch")
    if hbin_len <= 0 or BASE_BLOCK_SIZE + hbin_len > len(data):
        raise ValueError(f"regf hbin size {hbin_len} does not fit the file ({len(data)} B)")
    hbin_base = BASE_BLOCK_SIZE
    hbin_end = BASE_BLOCK_SIZE + hbin_len

    root_name = ""

    def read_cell(off: int) -> bytes:
        if off == 0xFFFFFFFF:
            raise ValueError("Dangling 0xFFFFFFFF cell offset")
        pos = hbin_base + off
        if pos < hbin_base or pos + 4 > hbin_end:
            raise ValueError(f"Cell offset 0x{off:X} lies outside the hive bins")
        sz = struct.unpack_from("<i", data, pos)[0]
        if sz >= 0:
            raise ValueError(f"Attempted to read free cell at hbin+0x{off:X}")
        end = pos + (-sz)
        if -sz < 8 or end > hbin_end:
            raise ValueError(f"Cell at hbin+0x{off:X} has an invalid size ({-sz} B)")
        return data[pos + 4: end]

    keys: Dict[str, Dict[str, Tuple[int, Any]]] = {}

    def walk_nk(off: int, path: str, depth: int = 0) -> None:
        nonlocal root_name
        if depth > 512:
            raise ValueError("regf key tree is nested too deeply (loop?)")
        raw = read_cell(off)
        if len(raw) < NK_HEADER_SIZE or raw[:2] != b"nk":
            raise ValueError(f"Expected 'nk' at 0x{off:X}")
        (_sig, fl, _wt, _sp, _par, nsub, _nvsub, sublist_off, _vlist, nval, vlist_off,
         _sec, _cls, _ms, _mcs, _mvn, _mvd, _wv, nlen, _clen) = struct.unpack_from(
            "<2sHQIIIIIIIIIIIIIIIHH", raw, 0
        )
        if NK_HEADER_SIZE + nlen > len(raw):
            raise ValueError(f"Key name length {nlen} exceeds its cell at 0x{off:X}")
        name = _decode_name(raw[NK_HEADER_SIZE: NK_HEADER_SIZE + nlen], bool(fl & KEY_COMP_NAME))
        is_root = path == "" and off == root_off
        if is_root:
            root_name = name
        cur_path = path if is_root else (name if path == "" else f"{path}\\{name}")
        vals: Dict[str, Tuple[int, Any]] = {}
        if nval:
            if vlist_off == 0xFFFFFFFF:
                raise ValueError(f"Key {cur_path or '<root>'} declares {nval} value(s) without a list")
            vlist_raw = read_cell(vlist_off)
            if nval * 4 > len(vlist_raw):
                raise ValueError(f"Value list of {cur_path or '<root>'} is shorter than {nval} entries")
            for vi in range(nval):
                vk_off = struct.unpack_from("<I", vlist_raw, vi * 4)[0]
                vk = read_cell(vk_off)
                if len(vk) < VK_HEADER_SIZE or vk[:2] != b"vk":
                    raise ValueError(f"Expected 'vk' cell at 0x{vk_off:X}")
                (_vsig, vnlen, dlen, doff, vtype, vfl, _vsp) = struct.unpack_from("<2sHIIIHH", vk, 0)
                if VK_HEADER_SIZE + vnlen > len(vk):
                    raise ValueError(f"Value name length {vnlen} exceeds its cell at 0x{vk_off:X}")
                vname = _decode_name(vk[VK_HEADER_SIZE: VK_HEADER_SIZE + vnlen], bool(vfl & VALUE_COMP_NAME))
                if dlen & 0x80000000:
                    real_len = dlen & 0x7FFFFFFF
                    if real_len > 4:
                        raise ValueError(f"Inline value {vname} declares {real_len} B (max 4)")
                    vbytes = struct.pack("<I", doff)[:real_len]
                else:
                    vbytes = read_cell(doff)[:dlen]
                if vtype == REG_DWORD and len(vbytes) == 4:
                    vals[vname] = (vtype, struct.unpack("<I", vbytes)[0])
                elif vtype == REG_QWORD and len(vbytes) == 8:
                    vals[vname] = (vtype, struct.unpack("<Q", vbytes)[0])
                elif vtype in (REG_SZ, REG_EXPAND_SZ):
                    vals[vname] = (vtype, vbytes.decode("utf-16le", "replace").rstrip("\x00"))
                elif vtype == REG_MULTI_SZ:
                    text = vbytes.decode("utf-16le", "replace")
                    vals[vname] = (vtype, [s for s in text.split("\x00") if s])
                else:
                    vals[vname] = (vtype, vbytes)
        keys[cur_path] = vals
        if nsub:
            if sublist_off == 0xFFFFFFFF:
                raise ValueError(f"Key {cur_path or '<root>'} declares {nsub} subkey(s) without a list")
            sl = read_cell(sublist_off)
            if len(sl) < 4:
                raise ValueError(f"Truncated subkey list at 0x{sublist_off:X}")
            sig = sl[:2]
            cnt = struct.unpack_from("<H", sl, 2)[0]
            if sig in (b"lf", b"lh"):
                stride = 8
            elif sig == b"li":
                stride = 4
            else:
                raise ValueError(f"Unsupported subkey list signature {sig!r}")
            if cnt > nsub:
                raise ValueError(f"Subkey list has {cnt} entries but key declares {nsub}")
            if 4 + cnt * stride > len(sl):
                raise ValueError(f"Subkey list at 0x{sublist_off:X} is truncated")
            for i in range(cnt):
                coff = struct.unpack_from("<I", sl, 4 + i * stride)[0]
                walk_nk(coff, cur_path, depth + 1)

    walk_nk(root_off, "")
    return {
        "version": f"{maj}.{minv}",
        "seq": (seq1, seq2),
        "root_name": root_name,
        "hbin_size": hbin_len,
        "keys": keys,
    }


def verify_regf_hive(data: bytes) -> Dict[str, Any]:
    """Verify a ``regf`` hive: checksum, contiguous ``hbin`` pages, cells and key tree."""
    parsed = parse_regf_hive(data)
    hbin_len = parsed["hbin_size"]
    pos = BASE_BLOCK_SIZE
    bins = 0
    while pos < BASE_BLOCK_SIZE + hbin_len:
        if data[pos: pos + 4] != HBIN_MAGIC:
            raise ValueError(f"Missing 'hbin' signature at 0x{pos:X}")
        off, size = struct.unpack_from("<II", data, pos + 4)
        if off != pos - BASE_BLOCK_SIZE:
            raise ValueError(f"hbin at 0x{pos:X} declares offset {off}, expected {pos - BASE_BLOCK_SIZE}")
        if size == 0 or size % BASE_BLOCK_SIZE or pos + size > BASE_BLOCK_SIZE + hbin_len:
            raise ValueError(f"hbin at 0x{pos:X} has an invalid size {size}")
        pos += size
        bins += 1
    if pos != BASE_BLOCK_SIZE + hbin_len:
        raise ValueError("hbin pages do not fill the declared hive size")
    return {
        "version": parsed["version"],
        "root_name": parsed["root_name"],
        "key_count": len(parsed["keys"]),
        "value_count": sum(len(v) for v in parsed["keys"].values()),
        "bins": bins,
        "hbin_size": hbin_len,
    }


def patch_bcd_value(
    hive_bytes: bytes,
    subkey: str,
    value_name: str,
    new_val: Any,
    *,
    create: bool = True,
) -> bytes:
    """Parse a hive, set one value, and re-serialize it with a valid checksum."""
    if not value_name:
        raise ValueError("value_name must not be empty")
    parsed = parse_regf_hive(hive_bytes)
    keys: Dict[str, Dict[str, Tuple[int, Any]]] = {k: dict(v) for k, v in parsed["keys"].items()}
    if subkey not in keys:
        if not create:
            raise ValueError(f"Subkey not found in hive: {subkey or '<root>'}")
        keys[subkey] = {}
    if isinstance(new_val, int) and not isinstance(new_val, bool):
        keys[subkey][value_name] = (REG_DWORD, new_val)
    else:
        keys[subkey][value_name] = (REG_SZ, str(new_val))
    return build_regf_hive(keys, root_name=parsed.get("root_name") or "BCD")
