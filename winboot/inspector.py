"""
winboot.inspector — Unified WIM / SWM / regf / GPT-FAT32 Inspector
==================================================================
Shared between ``winboot inspect`` / ``winboot verify`` and ``winboot gui``.
"""

from __future__ import annotations

from typing import Any, Dict

from .regf import parse_regf_hive, verify_regf_hive
from .usbimg import verify_gpt_usb_image
from .wim import WIM_MAGIC, inspect_wim, verify_wim


def detect_kind(path: str, raw: bytes) -> str:
    low = path.lower()
    if raw[:4] == b"regf":
        return "regf"
    if raw[:8] == WIM_MAGIC:
        return "swm" if low.endswith(".swm") else "wim"
    if len(raw) >= 34 * 512 and raw[512:520] == b"EFI PART":
        return "img"
    raise ValueError(f"Unsupported file type: {path} (expected .wim, .swm, regf hive, or GPT .img)")


def inspect_target(path: str) -> Dict[str, Any]:
    """Inspect and structurally verify a ``.wim``/``.swm``, regf hive, or GPT+FAT32 ``.img``."""
    with open(path, "rb") as fh:
        raw = fh.read()
    kind = detect_kind(path, raw)
    if kind == "regf":
        info = verify_regf_hive(raw)
        keys = parse_regf_hive(raw)["keys"]
        return {"kind": "regf", "path": path, "size": len(raw), **info, "keys": keys}
    if kind == "wim":
        info = inspect_wim(raw)
        info.pop("xml", None)
        verified = verify_wim(raw)
        verified.pop("image_names", None)
        return {"kind": "wim", "path": path, "size": len(raw), **info, **verified}
    if kind == "swm":
        info = inspect_wim(raw)
        info.pop("xml", None)
        return {"kind": "swm", "path": path, "size": len(raw), **info}
    info = verify_gpt_usb_image(raw)
    files = info.pop("files")
    return {
        "kind": "img",
        "path": path,
        "size": len(raw),
        **info,
        "files": files,
        "file_count": len(files),
    }
