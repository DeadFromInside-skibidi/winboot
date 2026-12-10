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
| `winboot/regf.py` | Windows Registry `regf` parser, serializer (`nk` key nodes, `lf` subkey lists, `vk` values, `REG_DWORD`/`REG_SZ`), XOR-32 checksum & BCD mutator |
| `winboot/usbimg.py` | Rootless UEFI GPT + FAT32 disk builder (protective MBR, primary/backup GPT CRC-32, VFAT LFN entries, `EFI/BOOT/BOOTX64.EFI` staging) |
| `winboot/__main__.py` | CLI entrypoint (`wim-info`, `wim-split`, `regf-inspect`, `bcd-patch`, `image`, `verify`) |

---

## ⚙️ Core Logic Explained

1. **WIM Resource Bucketing & Spanned Headers (`winboot.wim`)**: Parses 50-byte `RESHDR` resource entries (24B `RESHDR_DISK_SHORT` + part number, ref count, SHA-1), groups payloads sequentially under `max_part_bytes` preserving shared `gWIMGuid`, sets `WIM_FLAG_SPANNED` with `part_number/total_parts`, and rewrites every part's global offset table pointing back to exact volume offsets & part indices.
2. **Windows `regf` Hive Cells & XOR-32 Checksum (`winboot.regf`)**: Decodes 4 KiB `regf` base blocks and 8-byte-aligned negative-size active cells inside `hbin` pages. On `patch_bcd_value()`, updates target `vk` `REG_DWORD` / inline/external `REG_SZ` cells bottom-up and stamps the exact XOR-32 checksum (`bytes 0..507`) at offset `0x1FC`.
3. **Single-Pass GPT + FAT32 UEFI Image (`winboot.usbimg`)**: Allocates a `>= 65,536`-cluster FAT32 ESP with FSInfo, dual FATs, dot/dotdot entries, and VFAT UTF-16LE long filenames, places it at LBA `2048`, and stamps identical CRC-32 checksums on Primary and Backup GPT headers & 128-entry partition arrays.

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
winboot bcd-patch usb_stage\boot\BCD --subkey "Description" --name Type --value 0x10100001

# 3. Assemble & verify a GPT + FAT32 UEFI disk image
winboot image usb_stage -o winpe_usb.img --label WINPE_USB
winboot verify winpe_usb.img
```

<details>
<summary>📋 Sample Output (<code>winboot verify</code>)</summary>

```text
Built GPT+FAT32 UEFI image -> usb.img
GPT/FAT32 OK: {'part_start_lba': 2048, 'part_end_lba': 68641, 'total_bytes': 35161600}
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `winboot wim-info <wim>` | — | Inspect WIM GUID, image count, part index, resource count, and XML metadata |
| `winboot wim-split <wim>` | `-o <dir>` *(req)*, `--max-mib <float>`, `--stem <name>` | Split a large `.wim` into `<stem>.swm`, `<stem>2.swm`, … preserving GUID & SHA-1 integrity |
| `winboot regf-inspect <hive>` | — | Verify `regf` checksum and list Registry keys & value names |
| `winboot bcd-patch <hive>` | `--subkey`, `--name`, `--value`, `-o <out>` | Update/create a `REG_DWORD` or `REG_SZ` entry inside an offline `regf` hive |
| `winboot image <dir>` | `-o <img.img>` *(req)*, `--label <name>` | Package a staging folder into a GPT + FAT32 UEFI disk image |
| `winboot verify <targets...>` | — | Verify `.swm` split volume sets (SHA-1), `regf` hives (XOR-32 + cells), or `.img` GPT/FAT32 structures |

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Stage & verify UEFI recovery image cleanly
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/winboot
    winboot image dist/winpe_stage -o dist/winpe_usb.img --label WINPE_USB
    winboot verify dist/winpe_usb.img
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Verification Scope</strong></summary>

WIM `.swm` splitting, `regf` cell parsing/checksums, and GPT + FAT32 disk formatting are verified offline using synthetic WIM/BCD fixtures and `winboot`'s own parsers; when flashing production Windows installer USB drives, boot-test on QEMU/OVMF or target PC UEFI firmware.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/winboot
cd winboot
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
