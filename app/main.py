# -*- coding: utf-8 -*-
"""
ZTE PPPoE Decryptor — aplikasi GUI untuk memulihkan kredensial PPPoE
milik sendiri dari file config modem ZTE (hasil TFTP).

ATURAN PENGGUNAAN (wajib dibaca):
1. JANGAN menyebarkan aplikasi ini / hasilnya ke open source.
2. Hasil decrypt adalah 100% asli — aplikasi TIDAK menebak/mengarang.
   Jika gagal, aplikasi melaporkan gagal.

Design: minimal, clean (uupm.cc style).
Color palette (colorhunt.co/palette/f29191f7adadb1e5e6ccfbfa):
    #F29191  — soft red     (primary / accent)
    #F7ADAD  — lighter red  (secondary)
    #B1E5E6  — soft teal    (info / success)
    #CCFBFA  — light teal   (highlight)
"""

import os
import sys
import threading
import traceback
import tkinter as tk
from tkinter import filedialog, messagebox

import customtkinter as ctk

# ensure app package importable
if getattr(sys, "frozen", False):
    # PyInstaller onefile: import engine directly (bundled as top-level module)
    from engine import (  # noqa: F401
        BASE_DIR,
        decrypt_config_file,
        decrypt_pppoe_password,
    )
else:
    _APP_DIR = os.path.dirname(os.path.abspath(__file__))
    if _APP_DIR not in sys.path:
        sys.path.insert(0, os.path.dirname(_APP_DIR))
    from app.core.engine import (
        BASE_DIR,
        decrypt_config_file,
        decrypt_pppoe_password,
    )


# ---------------------------------------------------------------------------
# Color palette (colorhunt.co/palette/f29191f7adadb1e5e6ccfbfa)
# ---------------------------------------------------------------------------
C_PRIMARY = "#F29191"
C_SECONDARY = "#F7ADAD"
C_TEAL = "#B1E5E6"
C_TEAL_LIGHT = "#CCFBFA"

# Light / dark surfaces (customtkinter theme overrides)
LIGHT_BG = "#FDF6F6"       # very light warm white
LIGHT_CARD = "#FFFFFF"
LIGHT_TEXT = "#3D2B2B"
LIGHT_SUB = "#8A6F6F"
LIGHT_BORDER = "#EEDCDC"

DARK_BG = "#2B2222"
DARK_CARD = "#372C2C"
DARK_TEXT = "#F5EAEA"
DARK_SUB = "#C4A9A9"
DARK_BORDER = "#4A3A3A"

FONT_FAMILY = "Segoe UI"


class App(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("ZTE PPPoE Decryptor")
        self.geometry("860x640")
        self.minsize(760, 560)

        # theme: system | light | dark
        self._theme_mode = "System"
        ctk.set_appearance_mode("system")
        ctk.set_default_color_theme("blue")

        self._selected_file: str | None = None
        self._result = None
        self._busy = False

        self._build_style()
        self._build_ui()

    # ------------------------------------------------------------------
    # Theming
    # ------------------------------------------------------------------
    def _is_dark(self) -> bool:
        mode = self._theme_mode
        if mode == "System":
            return ctk.get_appearance_mode().lower() == "dark"
        return mode == "Dark"

    def _c(self, light, dark):
        return dark if self._is_dark() else light

    def _build_style(self):
        self.configure(fg_color=self._c(LIGHT_BG, DARK_BG))

    def apply_theme(self, mode: str):
        """mode: 'Light' | 'Dark' | 'System'"""
        self._theme_mode = mode
        ctk.set_appearance_mode(mode)
        self._build_style()
        self._refresh_colors()

    def _refresh_colors(self):
        # Called after theme change; widgets read colors dynamically
        self.configure(fg_color=self._c(LIGHT_BG, DARK_BG))
        self.header.configure(fg_color="transparent")
        self.title_lbl.configure(text_color=self._c(LIGHT_TEXT, DARK_TEXT))
        self.sub_lbl.configure(text_color=self._c(LIGHT_SUB, DARK_SUB))
        self.card.configure(fg_color=self._c(LIGHT_CARD, DARK_CARD))
        self.file_card.configure(
            fg_color=self._c(C_TEAL_LIGHT, DARK_BORDER),
            border_color=self._c(C_TEAL, C_PRIMARY),
        )
        self.file_lbl.configure(text_color=self._c(LIGHT_SUB, DARK_SUB))
        self.browse_btn.configure(fg_color=C_PRIMARY, hover_color=C_SECONDARY)
        self.decrypt_btn.configure(fg_color=C_PRIMARY, hover_color=C_SECONDARY)
        self.opt_frame.configure(fg_color="transparent")
        for lbl in self.opt_frame.winfo_children():
            if isinstance(lbl, ctk.CTkLabel):
                lbl.configure(text_color=self._c(LIGHT_SUB, DARK_SUB))
        self.out_tabs.configure(
            fg_color=self._c(LIGHT_CARD, DARK_CARD),
            segmented_button_selected_color=C_PRIMARY,
            segmented_button_selected_hover_color=C_SECONDARY,
        )
        self.cred_box.configure(
            fg_color=self._c(C_TEAL_LIGHT, DARK_BORDER),
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
        )
        self.xml_box.configure(
            fg_color=self._c(C_TEAL_LIGHT, DARK_BORDER),
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
        )
        self.status_lbl.configure(text_color=self._c(LIGHT_SUB, DARK_SUB))

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _build_ui(self):
        # ---------- header ----------
        self.header = ctk.CTkFrame(self, fg_color="transparent")
        self.header.pack(fill="x", padx=28, pady=(22, 6))

        left = ctk.CTkFrame(self.header, fg_color="transparent")
        left.pack(side="left")

        self.title_lbl = ctk.CTkLabel(
            left,
            text="ZTE PPPoE Decryptor",
            font=ctk.CTkFont(FONT_FAMILY, size=24, weight="bold"),
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
        )
        self.title_lbl.pack(anchor="w")

        self.sub_lbl = ctk.CTkLabel(
            left,
            text="Pulihkan kredensial PPPoE milik Anda — 100% asli, tanpa tebakan.",
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            text_color=self._c(LIGHT_SUB, DARK_SUB),
        )
        self.sub_lbl.pack(anchor="w", pady=(2, 0))

        # theme switcher
        self.theme_seg = ctk.CTkSegmentedButton(
            self.header,
            values=["Light", "Dark", "System"],
            command=self._on_theme_change,
            height=28,
            font=ctk.CTkFont(FONT_FAMILY, size=11),
            selected_color=C_PRIMARY,
            selected_hover_color=C_SECONDARY,
            unselected_color=self._c(LIGHT_BORDER, DARK_CARD),
            unselected_hover_color=self._c(C_SECONDARY, DARK_BORDER),
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
        )
        self.theme_seg.set("System")
        self.theme_seg.pack(side="right", padx=(8, 0))

        # ---------- main card ----------
        self.card = ctk.CTkFrame(
            self,
            fg_color=self._c(LIGHT_CARD, DARK_CARD),
            corner_radius=16,
        )
        self.card.pack(fill="both", expand=True, padx=28, pady=(6, 12))

        inner = ctk.CTkFrame(self.card, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=20, pady=18)

        # ---------- file input ----------
        self.file_card = ctk.CTkFrame(
            inner,
            fg_color=self._c(C_TEAL_LIGHT, DARK_BORDER),
            corner_radius=12,
            border_width=2,
            border_color=self._c(C_TEAL, C_PRIMARY),
        )
        self.file_card.pack(fill="x")

        frow = ctk.CTkFrame(self.file_card, fg_color="transparent")
        frow.pack(fill="x", padx=14, pady=12)

        self.file_lbl = ctk.CTkLabel(
            frow,
            text="Belum ada file dipilih — klik “Pilih File” untuk memuat config hasil TFTP",
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            text_color=self._c(LIGHT_SUB, DARK_SUB),
            anchor="w",
        )
        self.file_lbl.pack(side="left", fill="x", expand=True)

        self.browse_btn = ctk.CTkButton(
            frow,
            text="Pilih File",
            width=110,
            height=32,
            corner_radius=8,
            font=ctk.CTkFont(FONT_FAMILY, size=12, weight="bold"),
            fg_color=C_PRIMARY,
            hover_color=C_SECONDARY,
            text_color="#FFFFFF",
            command=self._browse,
        )
        self.browse_btn.pack(side="right", padx=(10, 0))

        # ---------- optional params ----------
        self.opt_frame = ctk.CTkFrame(inner, fg_color="transparent")
        self.opt_frame.pack(fill="x", pady=(12, 0))

        g = ctk.CTkFrame(self.opt_frame, fg_color="transparent")
        g.pack(fill="x")
        g.columnconfigure(1, weight=1)
        g.columnconfigure(3, weight=1)

        ctk.CTkLabel(
            g, text="Serial Number (opsional):",
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            text_color=self._c(LIGHT_SUB, DARK_SUB),
        ).grid(row=0, column=0, sticky="w", padx=(0, 6), pady=4)
        self.serial_entry = ctk.CTkEntry(
            g, height=30, corner_radius=8,
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            placeholder_text="mis. ZTEG9C3D1234",
        )
        self.serial_entry.grid(row=0, column=1, sticky="ew", padx=(0, 14))

        ctk.CTkLabel(
            g, text="MAC Address (opsional):",
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            text_color=self._c(LIGHT_SUB, DARK_SUB),
        ).grid(row=0, column=2, sticky="w", padx=(0, 6), pady=4)
        self.mac_entry = ctk.CTkEntry(
            g, height=30, corner_radius=8,
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            placeholder_text="mis. AA:BB:CC:DD:EE:FF",
        )
        self.mac_entry.grid(row=0, column=3, sticky="ew")

        # manual hex password decrypt row
        g2 = ctk.CTkFrame(self.opt_frame, fg_color="transparent")
        g2.pack(fill="x", pady=(8, 0))
        g2.columnconfigure(1, weight=1)

        ctk.CTkLabel(
            g2, text="Decrypt password manual (encrypasswd hex):",
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            text_color=self._c(LIGHT_SUB, DARK_SUB),
        ).grid(row=0, column=0, sticky="w", padx=(0, 6), pady=4)
        self.hex_entry = ctk.CTkEntry(
            g2, height=30, corner_radius=8,
            font=ctk.CTkFont(FONT_FAMILY, size=11),
            placeholder_text="tempel hex ciphertext di sini (kosongkan bila tidak perlu)",
        )
        self.hex_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))

        # ---------- action row ----------
        arow = ctk.CTkFrame(inner, fg_color="transparent")
        arow.pack(fill="x", pady=(14, 0))

        self.decrypt_btn = ctk.CTkButton(
            arow,
            text="Decrypt",
            width=150,
            height=38,
            corner_radius=10,
            font=ctk.CTkFont(FONT_FAMILY, size=14, weight="bold"),
            fg_color=C_PRIMARY,
            hover_color=C_SECONDARY,
            text_color="#FFFFFF",
            command=self._on_decrypt,
        )
        self.decrypt_btn.pack(side="left")

        self.copy_btn = ctk.CTkButton(
            arow,
            text="Copy Hasil",
            width=110,
            height=38,
            corner_radius=10,
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            fg_color=self._c(C_TEAL, C_TEAL),
            hover_color=self._c(C_TEAL_LIGHT, C_SECONDARY),
            text_color=self._c(LIGHT_TEXT, LIGHT_TEXT),
            command=self._copy_results,
        )
        self.copy_btn.pack(side="left", padx=(10, 0))
        self.copy_btn.configure(state="disabled")

        self.save_btn = ctk.CTkButton(
            arow,
            text="Simpan XML",
            width=110,
            height=38,
            corner_radius=10,
            font=ctk.CTkFont(FONT_FAMILY, size=12),
            fg_color=self._c(C_TEAL, C_TEAL),
            hover_color=self._c(C_TEAL_LIGHT, C_SECONDARY),
            text_color=self._c(LIGHT_TEXT, LIGHT_TEXT),
            command=self._save_xml,
        )
        self.save_btn.pack(side="left", padx=(10, 0))
        self.save_btn.configure(state="disabled")

        self.status_lbl = ctk.CTkLabel(
            arow,
            text="",
            font=ctk.CTkFont(FONT_FAMILY, size=11),
            text_color=self._c(LIGHT_SUB, DARK_SUB),
            anchor="w",
            justify="left",
        )
        self.status_lbl.pack(side="left", fill="x", expand=True, padx=(14, 0))

        # ---------- output tabs ----------
        self.out_tabs = ctk.CTkTabview(
            inner,
            fg_color=self._c(LIGHT_CARD, DARK_CARD),
            corner_radius=12,
            segmented_button_selected_color=C_PRIMARY,
            segmented_button_selected_hover_color=C_SECONDARY,
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
        )
        self.out_tabs.pack(fill="both", expand=True, pady=(14, 0))

        self.tab_cred = self.out_tabs.add("Kredensial PPPoE")
        self.tab_xml = self.out_tabs.add("XML Hasil Decrypt")
        self.tab_log = self.out_tabs.add("Log Proses")

        # credentials tab
        self.cred_box = ctk.CTkTextbox(
            self.tab_cred,
            fg_color=self._c(C_TEAL_LIGHT, DARK_BORDER),
            corner_radius=10,
            font=ctk.CTkFont("Consolas", size=12),
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
            wrap="word",
        )
        self.cred_box.pack(fill="both", expand=True, padx=6, pady=8)

        # xml tab
        self.xml_box = ctk.CTkTextbox(
            self.tab_xml,
            fg_color=self._c(C_TEAL_LIGHT, DARK_BORDER),
            corner_radius=10,
            font=ctk.CTkFont("Consolas", size=11),
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
            wrap="none",
        )
        self.xml_box.pack(fill="both", expand=True, padx=6, pady=8)

        # log tab
        self.log_box = ctk.CTkTextbox(
            self.tab_log,
            fg_color=self._c(C_TEAL_LIGHT, DARK_BORDER),
            corner_radius=10,
            font=ctk.CTkFont("Consolas", size=11),
            text_color=self._c(LIGHT_TEXT, DARK_TEXT),
            wrap="word",
        )
        self.log_box.pack(fill="both", expand=True, padx=6, pady=8)

        self._set_log("Selamat datang. Pilih file config hasil TFTP, lalu klik Decrypt.")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _set_log(self, text: str):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text.rstrip() + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _set_status(self, text: str):
        self.status_lbl.configure(text=text)

    def _browse(self):
        path = filedialog.askopenfilename(
            title="Pilih file config hasil TFTP (usr_config.xml / config.bin)",
            filetypes=[
                ("ZTE Config", "*.xml *.bin *.cfg *.conf *.dat"),
                ("Semua file", "*.*"),
            ],
        )
        if not path:
            return
        self._selected_file = path
        name = os.path.basename(path)
        size = os.path.getsize(path)
        self.file_lbl.configure(text=f"{name}   ({size:,} byte)")
        self._set_log(f"File dipilih: {path}")

    # ------------------------------------------------------------------
    # Decrypt action
    # ------------------------------------------------------------------
    def _on_decrypt(self):
        if self._busy:
            return
        manual_hex = self.hex_entry.get().strip()
        if manual_hex and not self._selected_file:
            # decrypt manual hex only (no config file)
            self._run_manual_hex(manual_hex)
            return
        if not self._selected_file:
            messagebox.showwarning("Belum ada file", "Silakan pilih file config terlebih dahulu.")
            return
        self._busy = True
        self.decrypt_btn.configure(state="disabled", text="Memproses…")
        self._set_status("Memproses…")
        self._set_log("=== Memulai decrypt ===")

        serial = self.serial_entry.get().strip() or None
        mac = self.mac_entry.get().strip() or None

        threading.Thread(target=self._worker, args=(serial, mac), daemon=True).start()

    def _worker(self, serial, mac):
        try:
            result = decrypt_config_file(
                self._selected_file,
                serial_number=serial,
                mac_address=mac,
            )
            self.after(0, lambda: self._on_done(result))
        except Exception:
            err = traceback.format_exc()
            self.after(0, lambda: self._on_error(err))

    def _on_done(self, result):
        self._busy = False
        self.decrypt_btn.configure(state="normal", text="Decrypt")
        self._result = result

        for s in result.steps:
            self._set_log(f"  • {s}")

        # manual hex decrypt (if any)
        manual_hex = self.hex_entry.get().strip()
        if manual_hex:
            try:
                pt = decrypt_pppoe_password(manual_hex)
                self._set_log(f"  • manual encrypasswd: {pt!r}")
            except Exception as e:
                self._set_log(f"  • manual encrypasswd GAGAL: {e}")

        if not result.ok:
            self._set_status("Gagal — lihat tab Log Proses.")
            self.cred_box.configure(state="normal")
            self.cred_box.delete("1.0", "end")
            self.cred_box.insert("1.0", result.message)
            self.cred_box.configure(state="disabled")
            self.xml_box.configure(state="normal")
            self.xml_box.delete("1.0", "end")
            self.xml_box.insert("1.0", "(tidak ada hasil)")
            self.xml_box.configure(state="disabled")
            self.copy_btn.configure(state="disabled")
            self.save_btn.configure(state="disabled")
            return

        self._set_status("Berhasil — hasil 100% asli dari file, tanpa modifikasi.")

        # credentials display
        lines = []
        if result.credentials:
            for i, c in enumerate(result.credentials, 1):
                lines.append(f"[{i}] Username : {c.username}")
                lines.append(f"    Password : {c.password}")
                if c.source:
                    lines.append(f"    Sumber   : {c.source}")
                lines.append("")
        else:
            lines.append("(tidak ditemukan field Username/Password di XML)")
        if result.encrypasswd:
            lines.append("== encrypasswd ter-decrypt (via passpppoe.so algorithm) ==")
            for hexval, pt in result.encrypasswd:
                lines.append(f"  {hexval}")
                lines.append(f"    → {pt}")
            lines.append("")
        self.cred_box.configure(state="normal")
        self.cred_box.delete("1.0", "end")
        self.cred_box.insert("1.0", "\n".join(lines).rstrip())
        self.cred_box.configure(state="disabled")

        # xml display
        self.xml_box.configure(state="normal")
        self.xml_box.delete("1.0", "end")
        self.xml_box.insert("1.0", result.xml)
        self.xml_box.configure(state="disabled")

        self.copy_btn.configure(state="normal")
        self.save_btn.configure(state="normal")

    def _on_error(self, err: str):
        self._busy = False
        self.decrypt_btn.configure(state="normal", text="Decrypt")
        self._set_status("Error — lihat tab Log Proses.")
        self._set_log(err)

    def _run_manual_hex(self, manual_hex: str):
        self._busy = True
        self.decrypt_btn.configure(state="disabled", text="Memproses…")
        self._set_status("Memproses manual hex…")

        def work():
            lines = []
            try:
                for chunk in [h.strip() for h in manual_hex.split(",") if h.strip()]:
                    try:
                        pt = decrypt_pppoe_password(chunk)
                        lines.append(f"[{chunk[:24]}…] → {pt}")
                    except Exception as e:
                        lines.append(f"[{chunk[:24]}…] → GAGAL: {e}")
            finally:
                self.after(0, lambda: self._manual_done(lines))

        threading.Thread(target=work, daemon=True).start()

    def _manual_done(self, lines):
        self._busy = False
        self.decrypt_btn.configure(state="normal", text="Decrypt")
        self._set_status("Decrypt manual selesai.")
        self.cred_box.configure(state="normal")
        self.cred_box.delete("1.0", "end")
        self.cred_box.insert("1.0", "\n".join(lines))
        self.cred_box.configure(state="disabled")
        self._set_log("\n".join(lines))
        self.copy_btn.configure(state="normal")
        self.out_tabs.set("Kredensial PPPoE")

    # ------------------------------------------------------------------
    # Copy / save
    # ------------------------------------------------------------------
    def _copy_results(self):
        text = self.cred_box.get("1.0", "end").rstrip()
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status("Hasil dikopi ke clipboard.")

    def _save_xml(self):
        if not self._result or not self._result.ok:
            return
        path = filedialog.asksaveasfilename(
            title="Simpan XML hasil decrypt",
            defaultextension=".xml",
            filetypes=[("XML", "*.xml"), ("Semua file", "*.*")],
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(self._result.xml)
        self._set_status(f"XML tersimpan: {path}")
        self._set_log(f"XML disimpan ke: {path}")

    # ------------------------------------------------------------------
    def _on_theme_change(self, value: str):
        self.apply_theme(value)


def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
