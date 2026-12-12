"""Offline tests for winboot (WIM .swm split, regf BCD hive, GPT+FAT32 UEFI image)."""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import struct
import tempfile
import unittest

from winboot.__main__ import _collect_dir, _parse_value, main
from winboot.inspector import inspect_target
from winboot.regf import (
    REG_DWORD,
    REG_MULTI_SZ,
    REG_SZ,
    build_regf_hive,
    parse_regf_hive,
    patch_bcd_value,
    verify_regf_hive,
)
from winboot.usbimg import (
    _fat_chain,
    _fat_layout,
    build_gpt_usb_image,
    list_fat32_files,
    verify_gpt_usb_image,
)
from winboot.wim import (
    build_synthetic_wim,
    inspect_wim,
    split_wim,
    verify_swm_set,
    verify_wim,
)


def _find_dir_cluster(img: bytes, layout: dict, start: int, want: str):
    for c in _fat_chain(img, layout, start):
        off = layout["data_off"] + (c - 2) * layout["clus_bytes"]
        block = img[off: off + layout["clus_bytes"]]
        for i in range(0, len(block), 32):
            ent = block[i: i + 32]
            if ent[0] == 0x00:
                return None
            if ent[0] == 0xE5 or ent[11] == 0x0F or (ent[11] & 0x08):
                continue
            base = ent[0:8].decode("ascii", "replace").rstrip()
            ext = ent[8:11].decode("ascii", "replace").rstrip()
            name = f"{base}.{ext}" if ext else base
            if name.upper() == want.upper():
                return (struct.unpack_from("<H", ent, 20)[0] << 16) | struct.unpack_from("<H", ent, 26)[0]
    return None


class TestWinBoot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="winboot_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---------------------------------------------------------------- WIM
    def test_wim_split_and_verify_swm_set(self):
        wim = build_synthetic_wim([
            ("a.bin", b"A" * 4000),
            ("b.bin", b"B" * 4000),
            ("c.bin", b"C" * 4000),
        ], image_name="Win11Setup")
        winfo = inspect_wim(wim)
        self.assertEqual(winfo["resources"], 3)
        self.assertEqual(winfo["image_names"], ["Win11Setup"])
        self.assertFalse(winfo["compressed"])
        verified = verify_wim(wim)
        self.assertEqual(verified["resources"], 3)

        parts = split_wim(wim, max_part_bytes=6000, out_dir=self.tmp, stem="install")
        self.assertGreaterEqual(len(parts), 2)
        for pt in parts:
            self.assertLessEqual(os.path.getsize(pt), 6000)
        sinfo = verify_swm_set(parts)
        self.assertEqual(sinfo["parts"], len(parts))
        self.assertEqual(sinfo["resources"], 3)
        self.assertEqual(sinfo["image_names"], ["Win11Setup"])

        # Part order must not matter for verification
        self.assertEqual(verify_swm_set(list(reversed(parts)))["parts"], len(parts))

    def test_wim_split_respects_offset_table_overhead(self):
        wim = build_synthetic_wim([(f"r{i}.bin", bytes([i]) * 200) for i in range(30)], image_name="Many")
        max_part = 4500
        parts = split_wim(wim, max_part_bytes=max_part, out_dir=self.tmp, stem="m")
        self.assertGreaterEqual(len(parts), 2)
        for pt in parts:
            self.assertLessEqual(os.path.getsize(pt), max_part, pt)
        self.assertEqual(verify_swm_set(parts)["resources"], 30)

    def test_wim_verify_detects_corrupted_resource(self):
        wim = bytearray(build_synthetic_wim([("a.bin", b"A" * 64)], image_name="X"))
        wim[208] ^= 0xFF  # first payload byte
        with self.assertRaisesRegex(ValueError, "SHA-1"):
            verify_wim(bytes(wim))

    def test_wim_verify_rejects_split_part(self):
        wim = build_synthetic_wim([("a.bin", b"A" * 512), ("b.bin", b"B" * 512)])
        parts = split_wim(wim, max_part_bytes=1100, out_dir=self.tmp, stem="s")
        self.assertGreaterEqual(len(parts), 2)
        with open(parts[0], "rb") as fh:
            with self.assertRaisesRegex(ValueError, "split WIM"):
                verify_wim(fh.read())

    def test_swm_set_detects_tampered_part(self):
        wim = build_synthetic_wim([("a.bin", b"A" * 4096), ("b.bin", b"B" * 4096)])
        parts = split_wim(wim, max_part_bytes=5000, out_dir=self.tmp, stem="t")
        self.assertGreaterEqual(len(parts), 2)
        with open(parts[1], "r+b") as fh:
            fh.seek(208 + 8)
            byte = fh.read(1)
            fh.seek(208 + 8)
            fh.write(bytes([byte[0] ^ 0xFF]))
        with self.assertRaisesRegex(ValueError, "SHA-1"):
            verify_swm_set(parts)

    # --------------------------------------------------------------- regf
    def test_regf_hive_build_parse_and_bcd_patch(self):
        hive = build_regf_hive({
            "Description": {"Type": (REG_DWORD, 0x10100001)},
            "Objects\\{default}\\Elements\\12000004": {"Element": (REG_SZ, "Windows PE")},
        })
        parsed = parse_regf_hive(hive)
        self.assertEqual(parsed["root_name"], "BCD")
        self.assertEqual(parsed["keys"]["Description"]["Type"], (REG_DWORD, 0x10100001))
        self.assertEqual(
            parsed["keys"]["Objects\\{default}\\Elements\\12000004"]["Element"], (REG_SZ, "Windows PE")
        )

        patched = patch_bcd_value(hive, "Objects\\{default}\\Elements\\25000024", "Element", 1)
        p2 = parse_regf_hive(patched)
        self.assertEqual(
            p2["keys"]["Objects\\{default}\\Elements\\25000024"]["Element"], (REG_DWORD, 1)
        )
        self.assertEqual(p2["root_name"], "BCD")
        verify_regf_hive(patched)

    def test_regf_patch_preserves_root_name_and_unicode_names(self):
        hive = build_regf_hive({
            "Settings": {"Größe": (REG_SZ, "groß"), "Tags": (REG_MULTI_SZ, ["a", "b"])},
        }, root_name="SYSTEM")
        parsed = parse_regf_hive(hive)
        self.assertEqual(parsed["root_name"], "SYSTEM")
        self.assertEqual(parsed["keys"]["Settings"]["Größe"], (REG_SZ, "groß"))
        self.assertEqual(parsed["keys"]["Settings"]["Tags"], (REG_MULTI_SZ, ["a", "b"]))

        patched = patch_bcd_value(hive, "Settings", "Größe", "klein")
        p2 = parse_regf_hive(patched)
        self.assertEqual(p2["root_name"], "SYSTEM")
        self.assertEqual(p2["keys"]["Settings"]["Größe"], (REG_SZ, "klein"))
        self.assertEqual(p2["keys"]["Settings"]["Tags"], (REG_MULTI_SZ, ["a", "b"]))

    def test_regf_parent_links_and_verification(self):
        hive = build_regf_hive({"A\\B": {"X": (REG_DWORD, 7)}})
        parsed = parse_regf_hive(hive)
        self.assertIn("A\\B", parsed["keys"])
        info = verify_regf_hive(hive)
        self.assertEqual(info["key_count"], 3)
        self.assertGreaterEqual(info["bins"], 1)

        corrupt = bytearray(hive)
        corrupt[0x1FC] ^= 0xFF  # header checksum
        with self.assertRaisesRegex(ValueError, "checksum"):
            parse_regf_hive(bytes(corrupt))

        bad_bin = bytearray(hive)
        bad_bin[4096:4100] = b"xxxx"
        with self.assertRaisesRegex(ValueError, "hbin"):
            verify_regf_hive(bytes(bad_bin))

    # ------------------------------------------------------------- USB img
    def test_gpt_fat32_usb_image_and_verify(self):
        img = build_gpt_usb_image([
            ("EFI/BOOT/BOOTX64.EFI", b"MZ" + b"\x00" * 512),
            ("sources/boot.wim", b"MSWIM\x00\x00\x00" + b"\x00" * 128),
        ])
        info = verify_gpt_usb_image(img, require_boot_file=True)
        self.assertGreater(info["part_end_lba"], info["part_start_lba"])
        self.assertEqual(info["boot_file"], "EFI/BOOT/BOOTX64.EFI")
        self.assertEqual(info["files"]["sources/boot.wim"], 136)
        self.assertEqual(list_fat32_files(img, info["part_start_lba"]), info["files"])

    def test_fat32_dot_and_dotdot_clusters(self):
        img = build_gpt_usb_image([("deep/nested/x.txt", b"hello world")])
        info = verify_gpt_usb_image(img)
        layout = _fat_layout(img, info["part_start_lba"])
        deep = _find_dir_cluster(img, layout, layout["root_clus"], "DEEP")
        self.assertIsNotNone(deep)
        nested = _find_dir_cluster(img, layout, deep, "NESTED")
        self.assertIsNotNone(nested)
        self.assertEqual(_find_dir_cluster(img, layout, nested, ".."), deep)
        self.assertEqual(_find_dir_cluster(img, layout, nested, "."), nested)

    def test_fat32_large_payload_and_long_names(self):
        payload = bytes(range(256)) * 800  # 204,800 B
        long_name = "a-very-long-linux-filename-with-many-characters.tar.gz"
        img = build_gpt_usb_image([(f"tools/{long_name}", payload)])
        info = verify_gpt_usb_image(img)
        self.assertEqual(info["files"][f"tools/{long_name}"], len(payload))
        self.assertFalse(info["has_efi_boot"])

    def test_fat32_rejects_bad_paths_and_labels(self):
        for bad in ("../evil", "/abs.bin", "a/./b", "a//b"):
            with self.assertRaises(ValueError, msg=bad):
                build_gpt_usb_image([(bad, b"x")])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            build_gpt_usb_image([("A.txt", b"1"), ("a.TXT", b"2")])
        with self.assertRaisesRegex(ValueError, "label"):
            build_gpt_usb_image([("a.txt", b"1")], label="THIS_LABEL_IS_TOO_LONG")

    def test_gpt_verify_detects_backup_corruption(self):
        img = bytearray(build_gpt_usb_image([("EFI/BOOT/BOOTX64.EFI", b"MZ" + b"\x00" * 64)]))
        backup = len(img) - 512
        img[backup + 40] ^= 0xFF  # inside the backup GPT header
        with self.assertRaisesRegex(ValueError, "CRC-32"):
            verify_gpt_usb_image(bytes(img))

    # ---------------------------------------------------------- inspector
    def test_inspect_target_kinds(self):
        wim_p = os.path.join(self.tmp, "install.wim")
        with open(wim_p, "wb") as fh:
            fh.write(build_synthetic_wim([("a.bin", b"A" * 32)], image_name="WinPE"))
        self.assertEqual(inspect_target(wim_p)["kind"], "wim")

        hive_p = os.path.join(self.tmp, "BCD")
        with open(hive_p, "wb") as fh:
            fh.write(build_regf_hive({"Description": {"Type": (REG_DWORD, 1)}}))
        regf_info = inspect_target(hive_p)
        self.assertEqual(regf_info["kind"], "regf")
        self.assertEqual(regf_info["root_name"], "BCD")

        img_p = os.path.join(self.tmp, "usb.img")
        build_gpt_usb_image([("EFI/BOOT/BOOTX64.EFI", b"MZ" + b"\x00" * 32)], output_path=img_p)
        img_info = inspect_target(img_p)
        self.assertEqual(img_info["kind"], "img")
        self.assertEqual(img_info["file_count"], 1)

    # ---------------------------------------------------------------- CLI
    def test_cli_value_parsing(self):
        self.assertEqual(_parse_value("0x10100001"), 0x10100001)
        self.assertEqual(_parse_value("010"), 10)
        self.assertEqual(_parse_value("-5"), -5)
        self.assertEqual(_parse_value("Windows PE"), "Windows PE")
        self.assertEqual(_parse_value("0x10", "string"), "0x10")
        with self.assertRaises(ValueError):
            _parse_value("nope", "dword")

    def test_cli_image_and_verify_end_to_end(self):
        src = os.path.join(self.tmp, "stage")
        os.makedirs(os.path.join(src, "EFI", "BOOT"))
        with open(os.path.join(src, "EFI", "BOOT", "BOOTX64.EFI"), "wb") as fh:
            fh.write(b"MZ" + b"\x00" * 100)
        os.makedirs(os.path.join(src, "__pycache__"))
        with open(os.path.join(src, "__pycache__", "x.pyc"), "wb") as fh:
            fh.write(b"skip me")
        names = [n for n, _ in _collect_dir(src)]
        self.assertEqual(names, ["EFI/BOOT/BOOTX64.EFI"])

        out = os.path.join(self.tmp, "usb.img")
        with contextlib.redirect_stdout(io.StringIO()):
            main(["image", src, "-o", out, "--label", "WINPE"])
        with contextlib.redirect_stdout(io.StringIO()):
            main(["verify", out, "--require-boot-file"])

    def test_cli_missing_source_dir_errors(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["image", os.path.join(self.tmp, "does-not-exist"), "-o", os.path.join(self.tmp, "x.img")])
        self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
