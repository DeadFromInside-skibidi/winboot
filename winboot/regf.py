"""
winboot.regf — Pure-Python Windows Registry Hive (regf) Reader, Writer & BCD Mutator
====================================================================================
Implements the Windows ``regf`` base block (with XOR-32 header checksum),
``hbin`` pages, ``nk`` key nodes, ``lf``/``lh`` subkey lists, and ``vk``
value cells so BCD / Registry hives can be inspected and patched without Windows.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

REGF_MAGIC = b"regf"
HBIN_MAGIC = b"hbin"

REG_SZ = 1
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7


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


def _pack_vk(name: str, val_type: int, data: bytes, data_offset: int) -> bytes:
    nb = name.encode("ascii")
    flags = 1 if nb else 0  # ASCII/compressed name flag
    if len(data) <= 4:
        dlen = len(data) | 0x80000000
        doff = struct.unpack("<I", data.ljust(4, b"\x00"))[0]
    else:
        dlen = len(data)
        doff = data_offset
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
    nb = name.encode("ascii")
    flags = 0x002C if is_root else 0x0020
    # nk struct after 2B sig: flags(H), wtime(Q), spare(I), parent(I), nsubkeys(I), nvolsubkeys(I),
    # subkey_list(I), vol_subkey_list(I), nvals(I), val_list(I), sec(I), class(I), maxs(I), maxcs(I), maxvn(I), maxvd(I), workvar(I), namelen(H), classlen(H)
    hdr = struct.pack(
        "<2sHQIIIIIIIIIIIIIIIHH",
        b"nk", flags, 133500000000000000, 0, parent_off,
        subkey_cnt, 0, subkey_list_off, 0xFFFFFFFF,
        val_cnt, val_list_off, 0xFFFFFFFF, 0xFFFFFFFF,
        16, 0, 16, 64, 0, len(nb), 0,
    )
    return _pack_cell(hdr + nb)


def build_regf_hive(tree: Dict[str, Dict[str, Tuple[int, Any]]], root_name: str = "BCD") -> bytes:
    """
    Create a valid ``regf`` Registry hive from ``{subkey_path: {val_name: (reg_type, value)}}``.
    """
    hbin = bytearray(32)  # fill hbin header after packing cells
    all_keys = sorted(set([""] + list(tree.keys())))
    # Ensure intermediate parent keys exist cleanly
    key_set = set([""])
    for k in list(tree.keys()):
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
            if vtype == REG_DWORD:
                raw_val = struct.pack("<I", int(vdata) & 0xFFFFFFFF)
            elif vtype == REG_SZ:
                raw_val = (str(vdata) + "\x00").encode("utf-16le")
            else:
                raw_val = bytes(vdata)
            doff = add_cell(_pack_cell(raw_val)) if len(raw_val) > 4 else 0
            vk_offs.append(add_cell(_pack_vk(vname, vtype, raw_val, doff)))
        val_list_off = add_cell(_pack_cell(struct.pack(f"<{len(vk_offs)}I", *vk_offs))) if vk_offs else 0xFFFFFFFF

        kids = children[k]
        if kids:
            lf_body = bytearray(struct.pack("<2sH", b"lf", len(kids)))
            for ck in kids:
                cname = ck.rsplit("\\", 1)[-1].encode("ascii")[:4].ljust(4, b"\x00")
                lf_body.extend(struct.pack("<I4s", nk_offsets[ck], cname))
            sub_list_off = add_cell(_pack_cell(bytes(lf_body)))
        else:
            sub_list_off = 0xFFFFFFFF

        kname = root_name if k == "" else k.rsplit("\\", 1)[-1]
        nk_offsets[k] = add_cell(
            _pack_nk(
                kname,
                is_root=(k == ""),
                parent_off=0x20,
                subkey_cnt=len(kids),
                subkey_list_off=sub_list_off,
                val_cnt=len(vk_offs),
                val_list_off=val_list_off,
            )
        )

    # Pad hbin to 4096-byte page boundary (trailing free cell fills remainder)
    rem = (-len(hbin)) % 4096
    if rem == 0:
        pass
    elif rem >= 8:
        hbin.extend(struct.pack("<i", rem) + b"\x00" * (rem - 4))
    else:
        extra = rem + 4096
        hbin.extend(struct.pack("<i", extra) + b"\x00" * (extra - 4))

    struct.pack_into("<4sIIIIQI", hbin, 0, HBIN_MAGIC, 0, len(hbin), 0, 0, 0, 0)

    hdr = bytearray(4096)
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
    hdr[0x30: 0x30 + len(fn_enc)] = fn_enc
    csum = _regf_checksum(bytes(hdr[:512]))
    struct.pack_into("<I", hdr, 0x1FC, csum)
    return bytes(hdr) + bytes(hbin)


def parse_regf_hive(data: bytes) -> Dict[str, Any]:
    if len(data) < 8192 or data[:4] != REGF_MAGIC:
        raise ValueError("Invalid regf hive header")
    seq1, seq2, _ts, maj, minv, _t, _f, root_off, hbin_len = struct.unpack_from("<IIQIIIIII", data, 4)
    stored_csum = struct.unpack_from("<I", data, 0x1FC)[0]
    if _regf_checksum(data[:512]) != stored_csum:
        raise ValueError("regf header XOR-32 checksum mismatch")
    hbin_base = 4096

    def read_cell(off: int) -> bytes:
        pos = hbin_base + off
        sz = struct.unpack_from("<i", data, pos)[0]
        if sz >= 0:
            raise ValueError(f"Attempted to read free cell at hbin+0x{off:X}")
        return data[pos + 4: pos + (-sz)]

    keys: Dict[str, Dict[str, Tuple[int, Any]]] = {}

    def walk_nk(off: int, path: str) -> None:
        raw = read_cell(off)
        if raw[:2] != b"nk":
            raise ValueError(f"Expected 'nk' at 0x{off:X}")
        _sig, _fl, _wt, _sp, _par, nsub, _nvsub, sublist_off, _vlist, nval, vlist_off, _sec, _cls, _ms, _mcs, _mvn, _mvd, _wv, nlen, _clen = struct.unpack_from(
            "<2sHQIIIIIIIIIIIIIIIHH", raw, 0
        )
        name = raw[76: 76 + nlen].decode("ascii", "replace")
        cur_path = path
        if path != "" or off != root_off:
            cur_path = name if path == "" else f"{path}\\{name}"
        vals: Dict[str, Tuple[int, Any]] = {}
        if nval and vlist_off != 0xFFFFFFFF:
            vlist_raw = read_cell(vlist_off)
            for vi in range(nval):
                vk_off = struct.unpack_from("<I", vlist_raw, vi * 4)[0]
                vk = read_cell(vk_off)
                _vsig, vnlen, dlen, doff, vtype, _vfl, _vsp = struct.unpack_from("<2sHIIIHH", vk, 0)
                vname = vk[20: 20 + vnlen].decode("ascii", "replace")
                if dlen & 0x80000000:
                    real_len = dlen & 0x7FFFFFFF
                    vbytes = struct.pack("<I", doff)[:real_len]
                else:
                    vbytes = read_cell(doff)[:dlen]
                if vtype == REG_DWORD and len(vbytes) == 4:
                    vals[vname] = (vtype, struct.unpack("<I", vbytes)[0])
                elif vtype == REG_SZ:
                    vals[vname] = (vtype, vbytes.decode("utf-16le", "replace").rstrip("\x00"))
                else:
                    vals[vname] = (vtype, vbytes)
        keys[cur_path] = vals
        if nsub and sublist_off != 0xFFFFFFFF:
            sl = read_cell(sublist_off)
            cnt = struct.unpack_from("<H", sl, 2)[0]
            sig = sl[:2]
            if sig in (b"lf", b"lh"):
                for i in range(cnt):
                    coff = struct.unpack_from("<I", sl, 4 + i * 8)[0]
                    walk_nk(coff, cur_path)
            elif sig == b"li":
                for i in range(cnt):
                    coff = struct.unpack_from("<I", sl, 4 + i * 4)[0]
                    walk_nk(coff, cur_path)

    walk_nk(root_off, "")
    return {"version": f"{maj}.{minv}", "seq": (seq1, seq2), "hbin_size": hbin_len, "keys": keys}


def patch_bcd_value(hive_bytes: bytes, subkey: str, value_name: str, new_val: int | str) -> bytes:
    """Parse hive, update a BCD setting cleanly, and re-serialize with valid checksum."""
    parsed = parse_regf_hive(hive_bytes)
    keys: Dict[str, Dict[str, Tuple[int, Any]]] = parsed["keys"]
    if subkey not in keys:
        keys[subkey] = {}
    if isinstance(new_val, int):
        keys[subkey][value_name] = (REG_DWORD, new_val)
    else:
        keys[subkey][value_name] = (REG_SZ, str(new_val))
    return build_regf_hive({k: v for k, v in keys.items() if k != "" or v})
