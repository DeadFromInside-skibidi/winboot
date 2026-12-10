# Changelog

## 0.1.0

Initial public release.

### Added
- Pure-Python Microsoft `MSWIM` v1 parser, synthetic test builder & SHA-1 verified `.swm` splitter (`winboot.wim`).
- Offline Windows Registry `regf` hive parser, writer, XOR-32 checksummer & BCD mutator (`winboot.regf`).
- Protective MBR + Primary/Backup GPT (CRC-32) + FAT32 UEFI disk image builder & verifier (`winboot.usbimg`).
- CLI (`winboot`) and offline test suite (`tests/test_winboot.py`).
