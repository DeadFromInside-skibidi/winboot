# Changelog

## 0.2.0

Hardening release: stricter format verification, safer BCD patching, a correct FAT32 directory layout, and a desktop GUI.

### Fixed
- **`.swm` split sizing (`winboot.wim`)**: part budgets now subtract the full offset table and XML overhead, so no part can exceed `--max-mib` (previously large resource counts could overflow FAT32). Every copied resource is re-hashed, and part sizes are asserted before writing.
- **Split-set verification (`winboot.wim`)**: `verify_swm_set()` accepts parts in any order, rejects duplicate/missing/out-of-range part numbers, requires `WIM_FLAG_SPANNED`, compares every part's offset table, and validates SHA-1 only against the part that stores each resource. Truncated headers and tables raise `ValueError` instead of `struct.error`.
- **WIM inspection**: `inspect_wim()` now reports flags, span state, compression and XML image names; header sizes/offsets are bounds-checked.
- **Registry hives (`winboot.regf`)**: re-serialized hives now carry real `parent` back-links (root self-links as `0xFFFFFFFF`), keep the original root key name (`BCD`, `SYSTEM`, …) and keep root values. Reading validates cell sizes, value-list lengths, subkey-list signatures/counts, inline value lengths and key-tree depth.
- **BCD patching (`winboot.regf`, CLI)**: patching in place writes `<hive>.bak` first; value parsing accepts `0x…`, leading-zero decimals and text, with `--type auto|dword|string`. Non-ASCII key/value names round-trip as UTF-16LE (previously they raised `UnicodeEncodeError`).
- **FAT32 layout (`winboot.usbimg`)**: directories now store correct `.`/`..` cluster links (previously `..` was always 0), valid MS-DOS timestamps (previously month/day zero), hidden sectors set to the ESP start LBA and an accurate FSInfo free-cluster count. Cluster reservation counts LFN entries and directory clusters, so long names or deep trees cannot overflow the volume.
- **FAT32 input validation**: absolute paths, `..`, `.`, double separators, illegal characters, case-insensitive duplicate paths, names over 255 characters and invalid volume labels raise clear errors instead of producing a corrupt image.
- **GPT/image verification**: checks the protective MBR type/start LBA, GPT revision/header size, primary **and backup** header and entry-array CRCs, `MyLBA`/`AlternateLBA`/`PartitionEntryLBA`, usable LBA range, ESP GUID/bounds, the FAT32 BPB, the backup boot sector, FAT chains (loop/free-cluster detection) and the staged `EFI/BOOT/BOOT*.EFI`.
- **CLI**: `verify` now checks *all* targets (previously only the first), `image` errors on a missing staging folder (previously produced an empty image) and auto-verifies its output, with `--exclude` globs and `--require-boot-file`.

### Added
- `winboot verify` supports `.wim` files, header-less auto-detection, `--json` and multi-target checks.
- `winboot inspect <file>` for `.wim`/`.swm`/regf hives/GPT `.img`, with `--json`.
- `winboot/inspector.py` shared inspection/verification helper.
- `winboot/gui.py` and the `winboot gui` / `winboot-gui` Tkinter multitool (WIM & SWM, Registry/BCD, USB image tabs).
- Deterministic image builds via optional `disk_guid` / `part_guid` in `build_gpt_usb_image()`.
- `verify_wim()`, `verify_regf_hive()` and `list_fat32_files()` library APIs.
- Tests expanded from 3 to 17 (split overhead, SHA-1 tampering, part-order independence, Unicode registry names, parent links, `.`/`..` clusters, large payloads, path validation, backup GPT corruption, CLI flows).

## 0.1.0

Initial public release.

### Added
- Pure-Python Microsoft `MSWIM` v1 parser, synthetic test builder & SHA-1 verified `.swm` splitter (`winboot.wim`).
- Offline Windows Registry `regf` hive parser, writer, XOR-32 checksummer & BCD mutator (`winboot.regf`).
- Protective MBR + Primary/Backup GPT (CRC-32) + FAT32 UEFI disk image builder & verifier (`winboot.usbimg`).
- CLI (`winboot`) and offline test suite (`tests/test_winboot.py`).
