<div align="center">

# 🥾 WinBoot

### Reproducible WIM `.swm` Splitter, Offline Registry `regf`/BCD Editor & UEFI USB Image Builder

*Split `>4 GiB` Windows `install.wim` files into `.swm` parts for FAT32, edit offline `regf`/BCD hives without `bcdedit`, and assemble GPT + FAT32 UEFI bootable images on Linux, macOS, or Windows*

[![CI](https://github.com/DeadFromInside-skibidi/winboot/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/winboot/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Recovery & Boot](https://img.shields.io/badge/Domain-WinPE%20%2F%20WIM%20%2F%20GPT-0078D6?logo=windows&logoColor=white)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why WinBoot?](#-why-winboot) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI Reference](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

Trying to create a bootable Windows installer or WinPE recovery USB drive on Linux hits three sudden headaches:
1. Windows `install.wim` files are over **4 GiB**, which **FAT32 USB partitions refuse to hold** (causing Rufus-less Linux copies to silently fail).
2. Modifying Windows Boot Configuration Data (`BCD`) files usually forces you onto Windows `bcdedit.exe` or fragile C tools (`hivex`).
3. Creating UEFI-bootable GPT + FAT32 USB images normally requires `root`, `parted`, and loop mounts.

**WinBoot** handles all three cleanly in pure Python: it reads `MSWIM` headers and splits `install.wim` into FAT32-safe `.swm` pieces (`install.swm`, `install2.swm`, …), reads and edits offline Windows Registry `regf` hives cleanly with valid XOR-32 checksums, and outputs CRC-verified GPT + FAT32 UEFI disk images without root.

---

## 💡 Why WinBoot?

| Manual Linux USB Workarounds | WinBoot |
|---|---|
| FAT32 4 GiB limit breaks `install.wim` copies unless `wimlib-imagex split` is installed | Splits `MSWIM` images by resource entry into valid numbered `.swm` sets verified via SHA-1 digests |
| Requires Windows `bcdedit` or C `libhivex` bindings to tweak offline BCD entries | Parses & re-serializes `regf` `hbin` / `nk` / `lf` / `vk` cells directly in pure Python |
| Creating GPT + FAT32 EFI disks on Linux needs `sudo` loop devices | Writes protective MBR, Primary/Backup GPT CRC-32 headers, and FAT32 LFN filesystem entirely in userspace |
| A malformed USB image only fails on the target PC | `winboot verify` re-reads the finished image: GPT CRCs, ESP bounds, FAT chains and the `EFI/BOOT/BOOT*.EFI` payload |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    WIM["install.wim (>4 GiB)"] -->|winboot wim-split| SWM["winboot.wim<br/>install.swm + install2.swm<br/>(Shared GUID + SHA-1 OT)"]
    BCD["Offline BCD (regf)"] -->|winboot bcd-patch| REGF["winboot.regf<br/>hbin / nk / vk / lf Cells +<br/>XOR-32 Header Checksum"]
    SWM --> USB["winboot.usbimg<br/>Protective MBR + GPT (CRC-32) +<br/>FAT32 VFAT LFN ESP (.img)"]
    REGF --> USB
    USB -->|winboot verify| CHK["GPT / FAT32 / REGF / SWM Check"]
```

| Module | Responsibility |
|---|---|
| `winboot/wim.py` | Microsoft `MSWIM` v1 208-byte header & 50-byte `RESHDR` table parser, UTF-16LE XML extractor, `.swm` splitter & SHA-1 verifier |
| `winboot/regf.py` | Windows Registry `regf` parser, serializer (`nk` key nodes with real parent links, `lf` subkey lists, `vk` values, `REG_DWORD`/`REG_SZ`/`REG_MULTI_SZ`/`REG_QWORD`, ASCII/UTF-16 names), XOR-32 checksum & BCD mutator |
| `winboot/usbimg.py` | Rootless UEFI GPT + FAT32 disk builder (protective MBR, primary/backup GPT CRC-32, VFAT LFN entries, correct `.`/`..` clusters, FAT32 reader for verification) |
| `winboot/inspector.py` | Unified `.wim`/`.swm`/regf/`.img` detection + verification helper |
| `winboot/gui.py` | Desktop Tkinter (`ttk`) GUI multitool (`winboot gui` / `winboot-gui`) |
| `winboot/__main__.py` | CLI entrypoint (`wim-info`, `wim-split`, `regf-inspect`, `bcd-patch`, `image`, `inspect`, `verify`, `gui`) |

---

## ⚙️ Core Logic Explained

1. **WIM Resource Bucketing & Spanned Headers (`winboot.wim`)**: Parses 50-byte `RESHDR` resource entries (24B `RESHDR_DISK_SHORT` + part number, ref count, SHA-1), groups payloads sequentially under `max_part_bytes` **after subtracting the full offset table and XML size** (so a part never overflows FAT32), preserves the shared `gWIMGuid`, sets `WIM_FLAG_SPANNED` with `part_number/total_parts`, and rewrites every part's global offset table pointing back to exact volume offsets & part indices. Every copied resource is re-hashed before it is written.
2. **Windows `regf` Hive Cells & XOR-32 Checksum (`winboot.regf`)**: Decodes 4 KiB `regf` base blocks and 8-byte-aligned negative-size active cells inside `hbin` pages. On `patch_bcd_value()`, the hive is re-serialized bottom-up with real `parent` back-links, the original root key name (for example `BCD` or `SYSTEM`) and the exact XOR-32 checksum (`bytes 0..507`) stamped at offset `0x1FC`. Bounds checks reject truncated cells, dangling offsets and subkey-list overruns.
3. **Single-Pass GPT + FAT32 UEFI Image (`winboot.usbimg`)**: Sizes the FAT32 ESP exactly (file clusters + LFN directory clusters + root), so long names or deep trees cannot overflow the volume. Directories get real `.`/`..` cluster links, valid MS-DOS timestamps, and hidden sectors set to the partition LBA. Primary and backup GPT headers/entries carry identical CRC-32 values.
4. **Read-Back Verification (`verify_gpt_usb_image` / `list_fat32_files`)**: Walks the FAT chains from the root directory, rebuilds every path, detects chains that loop or point at free clusters, and confirms the ESP holds a bootable `EFI/BOOT/BOOT*.EFI`.

> [!NOTE]
> `winboot.wim` splits uncompressed/chunked WIM streams by individual resource boundaries without recompressing solid LZMS chunks. Very rare single solid blobs larger than `--max-mib` report an actionable size error.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/winboot

# 1. Inspect or split install.wim into FAT32-safe .swm volumes
winboot wim-info install.wim
winboot wim-split install.wim -o usb_stage\sources --max-mib 3800

# 2. Inspect or update a value in an offline Registry / BCD hive
winboot regf-inspect usb_stage\boot\BCD
winboot bcd-patch usb_stage\boot\BCD --subkey "Description" --name Type --value 0x10100001 -o BCD.patched

# 3. Assemble & verify a GPT + FAT32 UEFI disk image
winboot image usb_stage -o winpe_usb.img --label WINPE_USB
winboot verify winpe_usb.img --require-boot-file

# 4. One-shot inspection, machine-readable output for CI, or the desktop GUI
winboot inspect winpe_usb.img --json
winboot verify sources\install.swm sources\install2.swm winpe_usb.img --json
winboot gui
```

<details>
<summary>📋 Sample Output (<code>winboot verify</code>)</summary>

```text
Built GPT+FAT32 UEFI image -> winpe_usb.img (35,161,600 B)
GPT/FAT32 OK: ESP LBA 2048..68641, 2 file(s), boot=EFI/BOOT/BOOTX64.EFI, 35,161,600 B
SWM SET OK: 2 part(s), 2 resource(s), 1 image(s), GUID=0f5c...
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `winboot wim-info <wim>` | `--json` | Inspect WIM GUID, image count, part index, resource count, flags and XML image names |
| `winboot wim-split <wim>` | `-o <dir>` *(req)*, `--max-mib <float>`, `--stem <name>` | Split a large `.wim` into `<stem>.swm`, `<stem>2.swm`, … preserving GUID & SHA-1 integrity |
| `winboot regf-inspect <hive>` | `--json` | Verify `regf` checksum and list Registry keys & values |
| `winboot bcd-patch <hive>` | `--subkey`, `--name`, `--value`, `--type auto\|dword\|string`, `-o <out>`, `--json` | Update/create a `REG_DWORD` or `REG_SZ` entry inside an offline `regf` hive (in-place patch keeps a `.bak`) |
| `winboot image <dir>` | `-o <img.img>` *(req)*, `--label <name>`, `--exclude <glob>` (repeatable), `--json` | Package a staging folder into a GPT + FAT32 UEFI disk image and verify the result |
| `winboot inspect <file>` | `--json` | Detect and fully verify a `.wim`, single `.swm`, regf hive, or GPT `.img` |
| `winboot verify <targets...>` | `--require-boot-file`, `--json` | Verify `.swm` sets (any order), `.wim` resources, regf hives, and `.img` GPT/FAT32 structures |
| `winboot gui` | — | Launch the Windows/macOS/Linux Tkinter GUI multitool |

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Stage & verify UEFI recovery image cleanly
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/winboot
    winboot image dist/winpe_stage -o dist/winpe_usb.img --label WINPE_USB
    winboot verify dist/winpe_usb.img --require-boot-file --json
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Verification Scope</strong></summary>

WIM `.swm` splitting, `regf` cell parsing/checksums, and GPT + FAT32 disk formatting are verified offline using synthetic WIM/BCD fixtures and `winboot`'s own parsers, including a read-back of the FAT32 directory tree. When flashing production Windows installer USB drives, boot-test on QEMU/OVMF or target PC UEFI firmware.

</details>

<details>
<summary><strong>Why does <code>bcd-patch</code> refuse my value?</strong></summary>

`--value` accepts `0x…` hex, decimal (including leading zeros), or plain text. Use `--type dword` or `--type string` to force one form. Patching in place writes `<hive>.bak` first; use `-o` to keep the original untouched.

</details>

<details>
<summary><strong>Why is the image at least ~33 MiB?</strong></summary>

FAT32 needs at least 65,525 clusters. With 512-byte clusters that is about 33 MiB, which also keeps the volume readable by every UEFI firmware.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/winboot
cd winboot
pip install -e .
python -m unittest discover -s tests -v
winboot gui
```

## 📄 License

[MIT](LICENSE)
