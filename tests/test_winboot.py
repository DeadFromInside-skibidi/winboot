"""Offline tests for winboot (WIM .swm split, regf BCD hive, GPT+FAT32 UEFI image)."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from winboot.regf import REG_DWORD, REG_SZ, build_regf_hive, parse_regf_hive, patch_bcd_value
from winboot.usbimg import build_gpt_usb_image, verify_gpt_usb_image
from winboot.wim import build_synthetic_wim, inspect_wim, split_wim, verify_swm_set


class TestWinBoot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="winboot_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_wim_split_and_verify_swm_set(self):
        wim = build_synthetic_wim([
            ("a.bin", b"A" * 4000),
            ("b.bin", b"B" * 4000),
            ("c.bin", b"C" * 4000),
        ], image_name="Win11Setup")
        winfo = inspect_wim(wim)
        self.assertEqual(winfo["resources"], 3)
        parts = split_wim(wim, max_part_bytes=6000, out_dir=self.tmp, stem="install")
        self.assertGreaterEqual(len(parts), 2)
        sinfo = verify_swm_set(parts)
        self.assertEqual(sinfo["parts"], len(parts))
        self.assertEqual(sinfo["resources"], 3)

    def test_regf_hive_build_parse_and_bcd_patch(self):
        hive = build_regf_hive({
            "Description": {"Type": (REG_DWORD, 0x10100001)},
            "Objects\\{default}\\Elements\\12000004": {"Element": (REG_SZ, "Windows PE")},
        })
        parsed = parse_regf_hive(hive)
        self.assertEqual(parsed["keys"]["Description"]["Type"], (REG_DWORD, 0x10100001))
        self.assertEqual(parsed["keys"]["Objects\\{default}\\Elements\\12000004"]["Element"], (REG_SZ, "Windows PE"))

        patched = patch_bcd_value(hive, "Objects\\{default}\\Elements\\25000024", "Element", 1)
        p2 = parse_regf_hive(patched)
        self.assertEqual(p2["keys"]["Objects\\{default}\\Elements\\25000024"]["Element"], (REG_DWORD, 1))

    def test_gpt_fat32_usb_image_and_verify(self):
        img = build_gpt_usb_image([
            ("EFI/BOOT/BOOTX64.EFI", b"MZ" + b"\x00" * 512),
            ("sources/boot.wim", b"MSWIM\x00\x00\x00" + b"\x00" * 128),
        ])
        info = verify_gpt_usb_image(img)
        self.assertGreater(info["part_end_lba"], info["part_start_lba"])


if __name__ == "__main__":
    unittest.main()
