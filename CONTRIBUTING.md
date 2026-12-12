# Contributing to WinBoot

Thanks for helping improve **WinBoot**! Keep `.wim`/`.swm` splitting, offline `regf` Registry parsing, and GPT+FAT32 image generation purely stdlib across Linux, macOS, and Windows.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/winboot
cd winboot
pip install -e .
python -m unittest discover -s tests -v
winboot gui
```

## Codebase Map

| Module | Role |
|---|---|
| `winboot/wim.py` | Microsoft `MSWIM` v1 parser, UTF-16LE XML reader, `.swm` volume splitter & split-set verifier |
| `winboot/regf.py` | Windows `regf` base block, `hbin`/`nk`/`lf`/`vk` reader/writer, XOR-32 verification & BCD mutator |
| `winboot/usbimg.py` | Protective MBR, Primary/Backup GPT CRC-32, VFAT LFN FAT32 builder, FAT32 reader & image verifier |
| `winboot/inspector.py` | Unified `.wim`/`.swm`/regf/`.img` detection and verification |
| `winboot/gui.py` | Tkinter (`ttk`) desktop multitool |
| `winboot/__main__.py` | `winboot` CLI entrypoint |

## Guidelines

- **No new dependencies**: only the Python standard library.
- **Bounds-check every parser**: raise `ValueError` with the offset/size context, never let `struct.error` or `IndexError` escape to the user.
- **Never write a part or image that exceeds a declared limit**: subtract header, offset-table and XML overhead before bucketing payloads.
- **Tests are offline and self-contained**: build fixtures with `build_synthetic_wim()`, `build_regf_hive()` and `build_gpt_usb_image()`; no Windows VMs, no root, no network.
- Add a `CHANGELOG.md` entry for user-visible changes and keep the CLI, GUI and README in sync.
