"""
winboot.gui — Lightweight Desktop Tkinter Multitool
====================================================
Provides a clean, Windows-10-style tabbed dialog UI (``ttk``) for:
1. Inspecting ``.wim``/``.swm`` archives and splitting them for FAT32
2. Inspecting and patching offline ``regf`` / BCD hives
3. Building and verifying GPT + FAT32 UEFI disk images
"""

from __future__ import annotations

import math
import os
import shutil
import sys
import traceback

from . import __version__
from .inspector import inspect_target
from .regf import patch_bcd_value
from .usbimg import build_gpt_usb_image, verify_gpt_usb_image
from .wim import inspect_wim, split_wim


def _collect_dir(src: str):
    from .__main__ import _collect_dir as collect

    return collect(src)


def launch_gui() -> None:
    """Launch the Tkinter desktop GUI for WinBoot."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "Tkinter is not available in this Python installation; use the CLI commands instead."
        ) from exc

    root = tk.Tk()
    root.title(f"WinBoot {__version__} — WIM / regf BCD / UEFI USB Tool")
    root.geometry("860x620")
    root.minsize(760, 540)

    style = ttk.Style(root)
    for theme in ("vista", "xpnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break

    status_var = tk.StringVar(value="Ready")
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=10, pady=(10, 4))

    # ------------------------------------------------------------------ #
    # Tab 1: WIM / SWM
    # ------------------------------------------------------------------ #
    tab_wim = ttk.Frame(nb, padding=10)
    nb.add(tab_wim, text="WIM / SWM")

    wim_var = tk.StringVar()
    wim_top = ttk.Frame(tab_wim)
    wim_top.pack(fill="x", pady=(0, 8))
    ttk.Label(wim_top, text="WIM file:").pack(side="left", padx=(0, 6))
    ttk.Entry(wim_top, textvariable=wim_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    wim_out_frame = ttk.Frame(tab_wim)
    wim_out_frame.pack(fill="x", pady=(0, 8))
    wim_out = tk.Text(wim_out_frame, height=9, wrap="word", state="disabled", font=("Consolas", 9))
    wim_vsb = ttk.Scrollbar(wim_out_frame, orient="vertical", command=wim_out.yview)
    wim_out.configure(yscrollcommand=wim_vsb.set)
    wim_out.pack(side="left", fill="both", expand=True)
    wim_vsb.pack(side="right", fill="y")

    split_box = ttk.LabelFrame(tab_wim, text="Split into FAT32-safe .swm volumes", padding=10)
    split_box.pack(fill="x", pady=(0, 8))
    out_dir_var = tk.StringVar(value="swm_out")
    stem_var = tk.StringVar(value="install")
    max_mib_var = tk.StringVar(value="3800")

    ttk.Label(split_box, text="Output folder:").grid(row=0, column=0, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(split_box, textvariable=out_dir_var).grid(row=0, column=1, sticky="ew", padx=(0, 6))
    ttk.Button(
        split_box,
        text="Browse...",
        command=lambda: out_dir_var.set(filedialog.askdirectory(parent=root, title="Select .swm output folder") or out_dir_var.get()),
    ).grid(row=0, column=2, sticky="w")
    ttk.Label(split_box, text="File stem:").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(split_box, textvariable=stem_var).grid(row=1, column=1, sticky="ew", padx=(0, 6))
    ttk.Label(split_box, text="Max MiB per part:").grid(row=2, column=0, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(split_box, textvariable=max_mib_var, width=12).grid(row=2, column=1, sticky="w", padx=(0, 6))
    split_box.columnconfigure(1, weight=1)

    def _log_wim(msg: str) -> None:
        wim_out.configure(state="normal")
        wim_out.insert("end", msg + "\n")
        wim_out.see("end")
        wim_out.configure(state="disabled")

    def _show_wim(path: str | None = None) -> None:
        if path == "":
            return
        target = (wim_var.get() if path is None else path).strip()
        if not target:
            return
        wim_var.set(target)
        wim_out.configure(state="normal")
        wim_out.delete("1.0", "end")
        wim_out.configure(state="disabled")
        try:
            with open(target, "rb") as fh:
                info = inspect_wim(fh.read())
            _log_wim(f"File: {target} ({os.path.getsize(target):,} B)")
            _log_wim(
                f"Part {info['part_number']}/{info['total_parts']} | {info['image_count']} image(s) | "
                f"{info['resources']} resource(s) | spanned={info['spanned']}"
            )
            _log_wim(f"GUID: {info['guid']}  boot_index={info['boot_index']}  compressed={info['compressed']}")
            for idx, name in enumerate(info["image_names"], 1):
                _log_wim(f"  [{idx}] {name}")
            status_var.set(f"Inspected {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("WIM Error", str(exc), parent=root)
            status_var.set("WIM inspection failed")

    def _split() -> None:
        target = wim_var.get().strip()
        if not target:
            messagebox.showwarning("Missing File", "Select an install.wim first.", parent=root)
            return
        try:
            max_mib = float(max_mib_var.get())
            if not math.isfinite(max_mib) or max_mib <= 0:
                raise ValueError("Max MiB per part must be a positive finite number")
            max_bytes = int(max_mib * 1024 * 1024)
            with open(target, "rb") as fh:
                parts = split_wim(fh.read(), max_bytes, out_dir_var.get().strip() or "swm_out",
                                  stem=stem_var.get().strip() or "install")
            for pt in parts:
                _log_wim(f"Created {pt} ({os.path.getsize(pt):,} B)")
            status_var.set(f"Split into {len(parts)} part(s)")
        except Exception as exc:
            _log_wim(f"[ERROR] {exc}\n{traceback.format_exc(limit=2)}")
            status_var.set("Split failed")
            messagebox.showerror("Split Failed", str(exc), parent=root)

    btn_row = ttk.Frame(tab_wim)
    btn_row.pack(fill="x")
    ttk.Button(
        btn_row,
        text="Open WIM...",
        command=lambda: _show_wim(
            filedialog.askopenfilename(
                parent=root,
                title="Select .wim or .swm",
                filetypes=[("WIM archives", "*.wim *.swm"), ("All files", "*.*")],
            )
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(btn_row, text="Inspect", command=_show_wim).pack(side="left", padx=(0, 6))
    ttk.Button(btn_row, text="Split .swm", command=_split).pack(side="right")

    # ------------------------------------------------------------------ #
    # Tab 2: Registry / BCD
    # ------------------------------------------------------------------ #
    tab_reg = ttk.Frame(nb, padding=10)
    nb.add(tab_reg, text="Registry / BCD")

    hive_var = tk.StringVar()
    hive_top = ttk.Frame(tab_reg)
    hive_top.pack(fill="x", pady=(0, 8))
    ttk.Label(hive_top, text="Hive:").pack(side="left", padx=(0, 6))
    ttk.Entry(hive_top, textvariable=hive_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    hsum_frame = ttk.Frame(tab_reg)
    hsum_frame.pack(fill="x", pady=(0, 8))
    hive_summary = tk.Text(hsum_frame, height=4, wrap="word", state="disabled", font=("Consolas", 9))
    hsum_vsb = ttk.Scrollbar(hsum_frame, orient="vertical", command=hive_summary.yview)
    hive_summary.configure(yscrollcommand=hsum_vsb.set)
    hive_summary.pack(side="left", fill="both", expand=True)
    hsum_vsb.pack(side="right", fill="y")

    tree_frame = ttk.Frame(tab_reg)
    tree_frame.pack(fill="both", expand=True, pady=(0, 8))
    tree = ttk.Treeview(tree_frame, columns=("type", "value"), show="tree headings")
    tree.heading("#0", text="Key / Value")
    tree.heading("type", text="Type")
    tree.heading("value", text="Value")
    tree.column("#0", width=420)
    tree.column("type", width=110)
    tree.column("value", width=260)
    vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vsb.set)
    tree.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    type_names = {1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}
    hive_cache: dict = {"raw": b"", "keys": {}}

    def _show_hive(path: str | None = None) -> None:
        if path == "":
            return
        target = (hive_var.get() if path is None else path).strip()
        if not target:
            return
        hive_var.set(target)
        for item in tree.get_children():
            tree.delete(item)
        try:
            info = inspect_target(target)
            with open(target, "rb") as fh:
                hive_cache["raw"] = fh.read()
            hive_cache["keys"] = info.get("keys", {})
            hive_summary.configure(state="normal")
            hive_summary.delete("1.0", "end")
            hive_summary.insert(
                "1.0",
                f"File: {target} ({info['size']:,} B)\n"
                f"Root: {info['root_name']!r}  version {info['version']}  "
                f"{info['key_count']} key(s), {info['value_count']} value(s) [VERIFIED OK]",
            )
            hive_summary.configure(state="disabled")
            for key in sorted(hive_cache["keys"]):
                label = f"\\{key}" if key else "<root>"
                parent = tree.insert("", "end", text=label, values=("", ""))
                for vname, (vtype, vval) in sorted(hive_cache["keys"][key].items()):
                    if isinstance(vval, (bytes, bytearray)):
                        shown = vval[:32].hex() + ("..." if len(vval) > 32 else "")
                    else:
                        shown = str(vval)
                    tree.insert(parent, "end", text=vname, values=(type_names.get(vtype, str(vtype)), shown))
            status_var.set(f"Inspected {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("Hive Error", str(exc), parent=root)
            status_var.set("Hive inspection failed")

    patch_box = ttk.LabelFrame(tab_reg, text="Patch one value (writes a new hive)", padding=10)
    patch_box.pack(fill="x")
    subkey_var = tk.StringVar(value="Description")
    name_var = tk.StringVar(value="Type")
    value_var = tk.StringVar(value="0x10100001")
    vtype_var = tk.StringVar(value="auto")

    ttk.Label(patch_box, text="Subkey:").grid(row=0, column=0, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(patch_box, textvariable=subkey_var, width=44).grid(row=0, column=1, columnspan=3, sticky="ew", pady=3)
    ttk.Label(patch_box, text="Value name:").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(patch_box, textvariable=name_var).grid(row=1, column=1, sticky="ew", padx=(0, 8), pady=3)
    ttk.Label(patch_box, text="New value:").grid(row=1, column=2, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(patch_box, textvariable=value_var).grid(row=1, column=3, sticky="ew", pady=3)
    ttk.Label(patch_box, text="Type:").grid(row=2, column=0, sticky="w", padx=(0, 6), pady=3)
    ttk.Combobox(patch_box, textvariable=vtype_var, values=("auto", "dword", "string"), width=10,
                 state="readonly").grid(row=2, column=1, sticky="w", pady=3)
    patch_box.columnconfigure(1, weight=1)
    patch_box.columnconfigure(3, weight=1)

    def _patch() -> None:
        if not hive_cache["raw"]:
            messagebox.showwarning("No Hive", "Inspect a regf hive first.", parent=root)
            return
        try:
            from .__main__ import _parse_value

            value = _parse_value(value_var.get(), vtype_var.get())
            patched = patch_bcd_value(hive_cache["raw"], subkey_var.get().strip(), name_var.get().strip(), value)
            src_hive = hive_var.get().strip()
            out = filedialog.asksaveasfilename(
                parent=root,
                title="Save patched hive",
                initialfile=os.path.basename(src_hive) + ".patched",
            )
            if not out:
                return
            in_place = bool(src_hive) and os.path.abspath(out) == os.path.abspath(src_hive)
            if in_place:
                shutil.copy2(src_hive, src_hive + ".bak")
            with open(out, "wb") as fh:
                fh.write(patched)
            extra = f"\nBackup saved to:\n{src_hive}.bak" if in_place else ""
            messagebox.showinfo("Patched", f"Saved patched hive to:\n{out}{extra}", parent=root)
            _show_hive(out)
        except Exception as exc:
            messagebox.showerror("Patch Failed", str(exc), parent=root)

    ttk.Button(patch_box, text="Patch & Save As...", command=_patch).grid(row=2, column=3, sticky="e", pady=3)

    hive_btns = ttk.Frame(tab_reg)
    hive_btns.pack(fill="x", pady=(6, 0))
    ttk.Button(
        hive_btns,
        text="Open Hive...",
        command=lambda: _show_hive(
            filedialog.askopenfilename(
                parent=root,
                title="Select a regf hive",
                filetypes=[("Registry hive", "BCD SYSTEM SOFTWARE *"), ("All files", "*.*")],
            )
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(hive_btns, text="Verify", command=_show_hive).pack(side="left")

    # ------------------------------------------------------------------ #
    # Tab 3: USB image
    # ------------------------------------------------------------------ #
    tab_img = ttk.Frame(nb, padding=10)
    nb.add(tab_img, text="USB Image")

    src_var = tk.StringVar()
    img_out_var = tk.StringVar(value="winpe_usb.img")
    label_var = tk.StringVar(value="WINPE_USB")

    img_form = ttk.LabelFrame(tab_img, text="Staging folder → GPT + FAT32 UEFI image", padding=10)
    img_form.pack(fill="x", pady=(0, 8))
    img_form.columnconfigure(1, weight=1)

    ttk.Label(img_form, text="Source folder:").grid(row=0, column=0, sticky="w", padx=(0, 6), pady=3)
    src_row = ttk.Frame(img_form)
    src_row.grid(row=0, column=1, columnspan=3, sticky="ew", pady=3)
    ttk.Entry(src_row, textvariable=src_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
    ttk.Button(
        src_row,
        text="Browse...",
        command=lambda: src_var.set(filedialog.askdirectory(parent=root, title="Select staging folder") or src_var.get()),
    ).pack(side="left")

    ttk.Label(img_form, text="Output .img:").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(img_form, textvariable=img_out_var).grid(row=1, column=1, sticky="ew", padx=(0, 8), pady=3)
    ttk.Label(img_form, text="Label:").grid(row=1, column=2, sticky="w", padx=(0, 6), pady=3)
    ttk.Entry(img_form, textvariable=label_var, width=14).grid(row=1, column=3, sticky="w", pady=3)

    isum_frame = ttk.Frame(tab_img)
    isum_frame.pack(fill="x", pady=(0, 8))
    img_summary = tk.Text(isum_frame, height=6, wrap="word", state="disabled", font=("Consolas", 9))
    isum_vsb = ttk.Scrollbar(isum_frame, orient="vertical", command=img_summary.yview)
    img_summary.configure(yscrollcommand=isum_vsb.set)
    img_summary.pack(side="left", fill="both", expand=True)
    isum_vsb.pack(side="right", fill="y")

    img_tree_frame = ttk.Frame(tab_img)
    img_tree_frame.pack(fill="both", expand=True)
    img_tree = ttk.Treeview(img_tree_frame, columns=("size",), show="tree headings")
    img_tree.heading("#0", text="File in ESP")
    img_tree.heading("size", text="Size")
    img_tree.column("#0", width=520)
    img_tree.column("size", width=140, anchor="e")
    ivsb = ttk.Scrollbar(img_tree_frame, orient="vertical", command=img_tree.yview)
    img_tree.configure(yscrollcommand=ivsb.set)
    img_tree.pack(side="left", fill="both", expand=True)
    ivsb.pack(side="right", fill="y")

    def _show_fat(info: dict, note: str = "") -> None:
        for item in img_tree.get_children():
            img_tree.delete(item)
        img_summary.configure(state="normal")
        img_summary.delete("1.0", "end")
        img_summary.insert(
            "1.0",
            (note + "\n" if note else "")
            + f"ESP LBA {info['part_start_lba']}..{info['part_end_lba']} | "
            f"{len(info['files'])} file(s) | boot: {info['boot_file'] or 'none'} | "
            f"{info['total_bytes']:,} B [VERIFIED OK]",
        )
        img_summary.configure(state="disabled")
        for name, size in sorted(info["files"].items()):
            img_tree.insert("", "end", text=name, values=(f"{size:,} B",))

    def _build() -> None:
        src = src_var.get().strip()
        if not src:
            messagebox.showwarning("Missing Source", "Select a staging folder first.", parent=root)
            return
        try:
            files = _collect_dir(src)
            if not files:
                raise ValueError("The staging folder contains no files to package")
            out = img_out_var.get().strip() or "winpe_usb.img"
            raw = build_gpt_usb_image(files, output_path=out, label=label_var.get().strip() or "WINPE_USB")
            info = verify_gpt_usb_image(raw)
            _show_fat(info, note=f"Built {out} ({len(raw):,} B)")
            if not info["has_efi_boot"]:
                messagebox.showwarning(
                    "No boot application",
                    "No EFI/BOOT/BOOT*.EFI found. The image will not boot on UEFI firmware.",
                    parent=root,
                )
            status_var.set(f"Built {out}")
        except Exception as exc:
            messagebox.showerror("Build Failed", str(exc), parent=root)
            status_var.set("Image build failed")

    def _verify_img(path: str | None = None) -> None:
        if path == "":
            return
        target = (img_out_var.get() if path is None else path).strip()
        if not target or not os.path.isfile(target):
            messagebox.showwarning("Missing Image", "Choose an existing .img file.", parent=root)
            return
        try:
            with open(target, "rb") as fh:
                raw = fh.read()
            info = verify_gpt_usb_image(raw)
            _show_fat(info, note=f"Verified {target}")
            status_var.set(f"Verified {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("Verification Failed", str(exc), parent=root)

    img_btns = ttk.Frame(tab_img)
    img_btns.pack(fill="x", pady=(8, 0))
    ttk.Button(img_btns, text="Build Image", command=_build).pack(side="left", padx=(0, 8))
    ttk.Button(
        img_btns,
        text="Verify .img...",
        command=lambda: _verify_img(
            filedialog.askopenfilename(parent=root, title="Select .img", filetypes=[("Disk images", "*.img *.raw"), ("All files", "*.*")])
        ),
    ).pack(side="left")

    status_bar = ttk.Label(root, textvariable=status_var, relief="sunken", anchor="w", padding=(8, 3))
    status_bar.pack(fill="x", side="bottom")

    root.mainloop()


if __name__ == "__main__":  # pragma: no cover
    try:
        launch_gui()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
