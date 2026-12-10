<div align="center">

# 🥾 WinBoot

### Reproducible WIM `.swm` Splitter, Offline Registry `regf`/BCD Editor & UEFI USB Image Builder

*Split `>4 GiB` Windows `install.wim` files into `.swm` parts for FAT32, edit offline `regf` BCD hives, and emit GPT + FAT32 UEFI bootable images from Linux/macOS/Windows*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Dependencies: Pure Stdlib](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 💡 What Problem Does WinBoot Solve?

Building a bootable Windows installer/PE recovery USB stick on Linux runs straight into three annoying walls: FAT32 rejects files over 4 GiB (`install.wim`), editing boot entries normally expects Windows `bcdedit`, and creating GPT + FAT32 EFI USB images normally requires `root` + loop mounts.

**WinBoot** handles those specs purely in Python:
- **WIM `.swm` Splitter**: parses `MSWIM` v1 headers, UTF-16LE XML, and 50-byte `RESHDR` resource entries and splits oversized `.wim` volumes into `install.swm`, `install2.swm`, … verified by SHA-1 digests.
- **Offline `regf` & BCD Editor**: parses and writes Windows `regf` Registry hives (`hbin`, `nk`, `lf`, `vk`, `REG_DWORD`/`REG_SZ`) with spec-exact XOR-32 header checksums.
- **UEFI GPT + FAT32 Builder**: writes protective MBR, Primary/Backup GPT headers with CRC-32, and a FAT32 EFI System Partition.

## ⚡ Quick Start

```powershell
pip install -e .
winboot wim-split install.wim -o usb_stage\sources --max-mib 3800
winboot bcd-patch usb_stage\boot\BCD --subkey "Description" --name Type --value 1
winboot image usb_stage -o winpe_usb.img --label WINPE_USB
winboot verify winpe_usb.img
```

## 🧪 Testing & Scope

```powershell
python -m unittest discover -s tests -v
```

*(Note: WIM splitting, `regf` parsing/checksums, and GPT+FAT32 formatting are verified offline against synthetic hives/WIMs using `winboot`'s own binary parsers.)*
