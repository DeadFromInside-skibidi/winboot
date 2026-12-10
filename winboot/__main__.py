"""
winboot.__main__ — Command-Line Interface
=========================================
    winboot wim-info install.wim
    winboot wim-split install.wim -o swm_out/ --max-mib 3800
    winboot regf-inspect BCD
    winboot bcd-patch BCD --subkey "Objects\\{...}\\Elements\\25000024" --name Element --value 1
    winboot image staging_dir/ -o winpe_usb.img --label WINPE_USB
    winboot verify winpe_usb.img | BCD | install.swm ...
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Tuple

from . import __version__
from .regf import parse_regf_hive, patch_bcd_value
from .usbimg import build_gpt_usb_image, verify_gpt_usb_image
from .wim import inspect_wim, split_wim, verify_swm_set


def _collect_dir(src: str) -> List[Tuple[str, bytes]]:
    out: List[Tuple[str, bytes]] = []
    base = os.path.normpath(src)
    for dp, dns, fns in os.walk(base):
        dns.sort()
        rel = os.path.relpath(dp, base).replace("\\", "/")
        for fn in sorted(fns):
            rf = fn if rel == "." else f"{rel}/{fn}"
            with open(os.path.join(dp, fn), "rb") as fh:
                out.append((rf, fh.read()))
    return out


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="winboot", description="Pure-Python Windows PE/recovery WIM, Registry regf/BCD & GPT USB tool")
    p.add_argument("--version", action="version", version=f"winboot {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pw = sub.add_parser("wim-info", help="inspect a .wim or .swm archive")
    pw.add_argument("wim")

    ps = sub.add_parser("wim-split", help="split a large install.wim into .swm volumes for FAT32")
    ps.add_argument("wim")
    ps.add_argument("-o", "--out-dir", required=True)
    ps.add_argument("--max-mib", type=float, default=3800.0)
    ps.add_argument("--stem", default="install")

    pr = sub.add_parser("regf-inspect", help="inspect an offline Windows Registry / BCD regf hive")
    pr.add_argument("hive")

    pb = sub.add_parser("bcd-patch", help="patch a DWORD or string value in an offline regf/BCD hive")
    pb.add_argument("hive")
    pb.add_argument("--subkey", required=True)
    pb.add_argument("--name", required=True)
    pb.add_argument("--value", required=True)
    pb.add_argument("-o", "--output")

    pi = sub.add_parser("image", help="build a GPT + FAT32 UEFI bootable disk image from a staging dir")
    pi.add_argument("source_dir")
    pi.add_argument("-o", "--output", required=True)
    pi.add_argument("--label", default="WINPE_USB")

    pv = sub.add_parser("verify", help="verify a .img GPT/FAT32 disk, regf hive, or .swm set")
    pv.add_argument("targets", nargs="+")

    args = p.parse_args(argv)
    try:
        if args.cmd == "wim-info":
            with open(args.wim, "rb") as fh:
                info = inspect_wim(fh.read())
            print(f"WIM GUID={info['guid']} part={info['part_number']}/{info['total_parts']} images={info['image_count']} resources={info['resources']}")
        elif args.cmd == "wim-split":
            with open(args.wim, "rb") as fh:
                parts = split_wim(fh.read(), int(args.max_mib * 1024 * 1024), args.out_dir, stem=args.stem)
            for pt in parts:
                print(f"Created {pt}")
        elif args.cmd == "regf-inspect":
            with open(args.hive, "rb") as fh:
                info = parse_regf_hive(fh.read())
            print(f"Hive v{info['version']} keys={len(info['keys'])}")
            for k, vals in sorted(info["keys"].items()):
                print(f"  \\{k}: {list(vals.keys())}")
        elif args.cmd == "bcd-patch":
            with open(args.hive, "rb") as fh:
                raw = fh.read()
            val: int | str = int(args.value, 0) if args.value.lstrip("-").isdigit() or args.value.lower().startswith("0x") else args.value
            patched = patch_bcd_value(raw, args.subkey, args.name, val)
            out = args.output or args.hive
            with open(out, "wb") as fh:
                fh.write(patched)
            print(f"Patched regf hive -> {out}")
        elif args.cmd == "image":
            files = _collect_dir(args.source_dir)
            build_gpt_usb_image(files, output_path=args.output, label=args.label)
            print(f"Built GPT+FAT32 UEFI image -> {args.output}")
        elif args.cmd == "verify":
            if args.targets[0].lower().endswith(".swm"):
                print(f"SWM OK: {verify_swm_set(args.targets)}")
            else:
                with open(args.targets[0], "rb") as fh:
                    raw = fh.read()
                if raw[:4] == b"regf":
                    print(f"REGF OK: {len(parse_regf_hive(raw)['keys'])} key(s)")
                else:
                    print(f"GPT/FAT32 OK: {verify_gpt_usb_image(raw)}")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
