"""
winboot.__main__ — Command-Line Interface
=========================================
    winboot wim-info install.wim [--json]
    winboot wim-split install.wim -o swm_out/ --max-mib 3800
    winboot regf-inspect BCD [--json]
    winboot bcd-patch BCD --subkey "Description" --name Type --value 0x10100001
    winboot image staging_dir/ -o winpe_usb.img --label WINPE_USB
    winboot inspect winpe_usb.img [--json]
    winboot verify install.swm install2.swm BCD winpe_usb.img [--json]
    winboot gui
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import struct
import sys
from typing import Any, List, Tuple

from . import __version__
from .inspector import inspect_target
from .regf import parse_regf_hive, patch_bcd_value
from .usbimg import build_gpt_usb_image, verify_gpt_usb_image
from .wim import inspect_wim, split_wim, verify_swm_set, verify_wim

DEFAULT_EXCLUDES = ("__pycache__", "*.pyc", "*.pyo", ".git", ".DS_Store", "Thumbs.db", "desktop.ini")
_SKIP_DIRS = {"__pycache__", ".git", ".svn", "System Volume Information", "$RECYCLE.BIN"}


def _matches(rel_path: str, patterns: Tuple[str, ...]) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(rel_path, p) or fnmatch.fnmatch(name, p) for p in patterns)


def _collect_dir(src: str, excludes: Tuple[str, ...] = DEFAULT_EXCLUDES) -> List[Tuple[str, bytes]]:
    if not os.path.isdir(src):
        raise FileNotFoundError(f"Source directory not found: {src}")
    out: List[Tuple[str, bytes]] = []
    base = os.path.normpath(src)
    for dp, dns, fns in os.walk(base):
        dns[:] = sorted(d for d in dns if d not in _SKIP_DIRS)
        rel = os.path.relpath(dp, base).replace("\\", "/")
        for fn in sorted(fns):
            rf = fn if rel == "." else f"{rel}/{fn}"
            if _matches(rf, excludes):
                continue
            with open(os.path.join(dp, fn), "rb") as fh:
                out.append((rf, fh.read()))
    return out


def _parse_value(raw: str, force_type: str = "auto") -> Any:
    """Parse a CLI value: ``auto`` yields int for 0x/decimal literals, else a string."""
    if force_type == "string":
        return raw
    if force_type == "dword":
        try:
            return int(raw, 0)
        except ValueError:
            raise ValueError(f"--value {raw!r} is not a valid DWORD literal") from None
    text = raw.strip()
    for base_spec in (0, 10):
        try:
            return int(text, base_spec)
        except ValueError:
            continue
    return raw


def _dump(obj: Any) -> str:
    def default(value: Any) -> Any:
        if isinstance(value, (bytes, bytearray)):
            return value.hex()
        return str(value)

    return json.dumps(obj, indent=2, default=default)


def _summary(info: dict) -> str:
    kind = info["kind"]
    if kind == "wim":
        return (
            f"WIM OK: {info['images']} image(s), {info['resources']} resource(s), "
            f"boot_index={info['boot_index']}, GUID={info['guid']}"
        )
    if kind == "swm":
        return (
            f"SWM OK: part {info['part_number']}/{info['total_parts']}, "
            f"{info['resources']} resource(s), GUID={info['guid']}"
        )
    if kind == "regf":
        return (
            f"REGF OK: root={info['root_name']!r}, v{info['version']}, "
            f"{info['key_count']} key(s), {info['value_count']} value(s), "
            f"{info['bins']} hbin page(s)"
        )
    if kind == "img":
        return (
            f"GPT/FAT32 OK: ESP LBA {info['part_start_lba']}..{info['part_end_lba']}, "
            f"{info['file_count']} file(s), boot={info['boot_file'] or 'none'}, "
            f"{info['total_bytes']:,} B"
        )
    return f"{kind.upper()} OK"


def _verify_targets(targets: List[str], require_boot_file: bool) -> List[dict]:
    swm = [t for t in targets if t.lower().endswith(".swm")]
    results: List[dict] = []
    if swm:
        info = verify_swm_set(swm)
        info.pop("xml", None)
        results.append({"kind": "swm-set", "path": ", ".join(swm), **info})
    for t in targets:
        if t.lower().endswith(".swm"):
            continue
        info = inspect_target(t)
        if info["kind"] == "img" and require_boot_file and not info["has_efi_boot"]:
            raise ValueError(f"{t}: no EFI/BOOT/BOOT*.EFI boot application in the ESP")
        results.append(info)
    return results


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(
        prog="winboot",
        description="Pure-Python Windows PE/recovery WIM, Registry regf/BCD & GPT USB tool",
    )
    p.add_argument("--version", action="version", version=f"winboot {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pw = sub.add_parser("wim-info", help="inspect a .wim or .swm archive")
    pw.add_argument("wim")
    pw.add_argument("--json", action="store_true", help="output machine-readable JSON")

    ps = sub.add_parser("wim-split", help="split a large install.wim into .swm volumes for FAT32")
    ps.add_argument("wim")
    ps.add_argument("-o", "--out-dir", required=True)
    ps.add_argument("--max-mib", type=float, default=3800.0)
    ps.add_argument("--stem", default="install")

    pr = sub.add_parser("regf-inspect", help="inspect an offline Windows Registry / BCD regf hive")
    pr.add_argument("hive")
    pr.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pb = sub.add_parser("bcd-patch", help="patch a DWORD or string value in an offline regf/BCD hive")
    pb.add_argument("hive")
    pb.add_argument("--subkey", required=True)
    pb.add_argument("--name", required=True)
    pb.add_argument("--value", required=True)
    pb.add_argument("--type", dest="value_type", default="auto", choices=("auto", "dword", "string"))
    pb.add_argument("-o", "--output", help="write to a new hive instead of patching in place")
    pb.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pi = sub.add_parser("image", help="build a GPT + FAT32 UEFI bootable disk image from a staging dir")
    pi.add_argument("source_dir")
    pi.add_argument("-o", "--output", required=True)
    pi.add_argument("--label", default="WINPE_USB")
    pi.add_argument("--exclude", action="append", default=[], help="extra glob(s) to skip (repeatable)")
    pi.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pin = sub.add_parser("inspect", help="inspect a .wim/.swm, regf hive, or GPT+FAT32 .img")
    pin.add_argument("target")
    pin.add_argument("--json", action="store_true")

    pv = sub.add_parser("verify", help="verify .swm sets, .wim/.img structures, or regf hives")
    pv.add_argument("targets", nargs="+")
    pv.add_argument("--require-boot-file", action="store_true", help="fail .img without EFI/BOOT/BOOT*.EFI")
    pv.add_argument("--json", action="store_true")

    sub.add_parser("gui", help="launch the desktop Tkinter GUI multitool")

    args = p.parse_args(argv)
    try:
        if args.cmd == "wim-info":
            with open(args.wim, "rb") as fh:
                info = inspect_wim(fh.read())
            if args.json:
                print(_dump(info))
            else:
                print(
                    f"WIM GUID={info['guid']} part={info['part_number']}/{info['total_parts']} "
                    f"images={info['image_count']} resources={info['resources']} "
                    f"compressed={info['compressed']}"
                )
                for idx, name in enumerate(info["image_names"], 1):
                    print(f"  [{idx}] {name}")
        elif args.cmd == "wim-split":
            with open(args.wim, "rb") as fh:
                parts = split_wim(
                    fh.read(), int(args.max_mib * 1024 * 1024), args.out_dir, stem=args.stem
                )
            for pt in parts:
                print(f"Created {pt} ({os.path.getsize(pt):,} B)")
        elif args.cmd == "regf-inspect":
            with open(args.hive, "rb") as fh:
                info = parse_regf_hive(fh.read())
            if args.json:
                print(_dump(info))
            else:
                print(f"Hive v{info['version']} root={info['root_name']!r} keys={len(info['keys'])}")
                for k, vals in sorted(info["keys"].items()):
                    print(f"  \\{k}: {sorted(vals)}")
        elif args.cmd == "bcd-patch":
            with open(args.hive, "rb") as fh:
                raw = fh.read()
            value = _parse_value(args.value, args.value_type)
            patched = patch_bcd_value(raw, args.subkey, args.name, value)
            out = args.output or args.hive
            if not args.output:
                backup = f"{args.hive}.bak"
                with open(backup, "wb") as fh:
                    fh.write(raw)
                print(f"Backup saved to {backup}", file=sys.stderr)
            parent = os.path.dirname(os.path.abspath(out))
            os.makedirs(parent or ".", exist_ok=True)
            with open(out, "wb") as fh:
                fh.write(patched)
            if args.json:
                print(_dump({"hive": out, "subkey": args.subkey, "name": args.name, "value": value,
                             "size": len(patched)}))
            else:
                print(f"Patched {args.subkey or '<root>'}\\{args.name} = {value!r} -> {out}")
        elif args.cmd == "image":
            excludes = DEFAULT_EXCLUDES + tuple(args.exclude)
            files = _collect_dir(args.source_dir, excludes)
            if not files:
                raise ValueError(f"No files to package under {args.source_dir}")
            raw = build_gpt_usb_image(files, output_path=args.output, label=args.label)
            info = verify_gpt_usb_image(raw)
            if args.json:
                info.pop("files", None)
                print(_dump({"path": args.output, "size": len(raw), **info}))
            else:
                print(f"Built GPT+FAT32 UEFI image -> {args.output} ({len(raw):,} B)")
                print(_summary({"kind": "img", "file_count": len(info["files"]),
                                "boot_file": info["boot_file"], **info}))
                if not info["has_efi_boot"]:
                    print(
                        "WARNING: no EFI/BOOT/BOOT*.EFI found; the disk will not boot on UEFI firmware",
                        file=sys.stderr,
                    )
        elif args.cmd == "inspect":
            info = inspect_target(args.target)
            if args.json:
                print(_dump(info))
            else:
                print(_summary(info))
                if info["kind"] == "img":
                    for name, size in sorted(info["files"].items()):
                        print(f"  {size:>12,} B  {name}")
                elif info["kind"] in ("wim", "swm"):
                    for idx, name in enumerate(info.get("image_names", []), 1):
                        print(f"  [{idx}] {name}")
                elif info["kind"] == "regf":
                    for key, vals in sorted(info.get("keys", {}).items()) if isinstance(info.get("keys"), dict) else []:
                        print(f"  \\{key}: {sorted(vals)}")
        elif args.cmd == "verify":
            results = _verify_targets(args.targets, args.require_boot_file)
            if args.json:
                print(_dump({"ok": True, "results": results}))
            else:
                for info in results:
                    if info["kind"] == "swm-set":
                        print(
                            f"SWM SET OK: {info['parts']} part(s), {info['resources']} resource(s), "
                            f"{info['images']} image(s), GUID={info['guid']}"
                        )
                    else:
                        print(_summary(info))
        elif args.cmd == "gui":
            from .gui import launch_gui

            launch_gui()
    except (OSError, ValueError, struct.error, IndexError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
