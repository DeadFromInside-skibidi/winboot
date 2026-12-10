# Contributing to WinBoot

Thanks for helping improve **WinBoot**! Keep `.wim`/`.swm` splitting, offline `regf` Registry parsing, and GPT+FAT32 image generation purely stdlib across Linux, macOS, and Windows.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/winboot
cd winboot
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `winboot/wim.py` | Microsoft `MSWIM` v1 parser, UTF-16LE XML reader & `.swm` volume splitter |
| `winboot/regf.py` | Windows `regf` base block, `hbin`/`nk`/`lf`/`vk` reader/writer & BCD mutator |
| `winboot/usbimg.py` | Protective MBR, Primary/Backup GPT CRC-32 & VFAT LFN FAT32 builder |
| `winboot/__main__.py` | `winboot` CLI entrypoint |
