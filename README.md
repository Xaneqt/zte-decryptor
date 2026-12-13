# ZTE PPPoE Decryptor

Aplikasi desktop Windows (open source) untuk memulihkan **kredensial PPPoE milik sendiri** dari file konfigurasi modem/ONU ZTE (`usr_config.xml` / `config.bin`) secara **100% lokal (offline)** di PC.

> **Privasi terjaga:** Pengguna cukup memasukkan file config hasil TFTP ke aplikasi ini di PC sendiri — tidak ada data yang dikirim ke internet dan tidak perlu menyerahkan file config ke orang lain.

---

## Download Aplikasi (Windows)

Tidak perlu install Python — langsung unduh file siap pakai:

👉 **[Download ZTEDecryptor.exe (Latest Release)](https://github.com/Xaneqt/zte-decryptor/releases/latest)**

> **Catatan:** Windows SmartScreen atau antivirus kadang memberi peringatan pada file `.exe` open source yang belum ditandatangani sertifikat komersial. Anda juga bisa memeriksa kode sumbernya langsung di folder `app/` atau build sendiri dari source.

---

## Fitur Utama

- **Decrypt file config ZTE** (`usr_config.xml` / `config.bin`), termasuk dukungan key turunan **Serial Number** dan **MAC Address** (port algoritma `zte-config-utility`).
- **Decrypt password manual (`encrypasswd`)** — dukungan dekripsi password PPPoE (AES-256-ECB).
- **Ekstraksi kredensial otomatis** — menampilkan username & password PPPoE dalam format siap salin.
- **100% akurat & offline** — jika key tidak cocok, aplikasi melaporkan gagal (tidak menebak). Tidak ada koneksi internet atau penyimpanan log kredensial.
- **Tema Light / Dark / System** dengan tampilan minimalis.

---

## Cara Pakai

### 1. Ambil file `usr_config.xml` dari modem ZTE
Gunakan tool pihak ketiga seperti [zteOnu](https://github.com/douniwan5788/zteOnu) untuk mengaktifkan akses Telnet modem ZTE Anda, lalu salin `/userconfig/cfg/usr_config.xml` ke PC menggunakan TFTP.

### 2. Decrypt dengan `ZTEDecryptor.exe`
1. Jalankan **`ZTEDecryptor.exe`**.
2. Klik **Pilih File** → pilih file `usr_config.xml` (atau `config.bin`).
3. *(Opsional, disarankan)* Masukkan **Serial Number** dan **MAC Address** yang tertera pada stiker modem.
4. Klik **Decrypt**.
5. Username & password PPPoE akan muncul di tab **Kredensial PPPoE**. Klik **Copy Hasil** atau **Simpan XML** jika diperlukan.

---

## Menjalankan / Build dari Source

Prasyarat: **Python 3.10+** di Windows.

```bat
pip install customtkinter pycryptodome pyinstaller
```

Jalankan langsung:
```bat
python app\main.py
```

Build menjadi single-file `.exe`:
```bat
cd app
python -m PyInstaller ZTEDecryptor.spec --noconfirm --clean
:: Output: app\dist\ZTEDecryptor.exe
```

---

## Struktur Proyek

```text
.
├── app/
│   ├── main.py              # GUI aplikasi Windows (customtkinter)
│   ├── core/engine.py       # Mesin dekripsi config ZTE & encrypasswd
│   ├── engine.py            # Salinan flat untuk bundling PyInstaller
│   ├── ZTEDecryptor.spec    # Konfigurasi build PyInstaller
│   ├── test_engine.py       # Unit test dekripsi
│   └── test_e2e.py          # End-to-end test
├── decrypt_pppoe.py         # CLI decryptor password encrypasswd
├── recover_pppoe.py         # Skrip CLI bantu tarik & ekstrak config
└── test_toolkit.py          # Unit test skrip CLI
```

---

## Kredit & Referensi

- [mkst/zte-config-utility](https://github.com/mkst/zte-config-utility) — referensi format & dekripsi config ZTE
- [douniwan5788/zteOnu](https://github.com/douniwan5788/zteOnu) — tool bantu aktivasi Telnet ONU ZTE

## Disclaimer

Aplikasi ini dibuat **hanya untuk perangkat modem/ONU milik sendiri** agar pengguna dapat memulihkan kredensial PPPoE sendiri (misalnya untuk pindah ke router pribadi). Jangan gunakan pada perangkat atau jaringan milik orang lain.
