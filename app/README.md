# ZTE PPPoE Decryptor

Aplikasi Windows untuk memulihkan **kredensial PPPoE milik Anda sendiri** dari file
config modem/ONU ZTE (hasil TFTP), tanpa perlu membuka username/password di depan
orang lain.

> **Cara kerja aman:** Anda cukup memasukkan file config hasil TFTP ke aplikasi.
> Aplikasi yang mendekripsi secara lokal — tidak ada data yang dikirim ke internet.

---

## Prinsip & Etika Penggunaan

1. **Hasil decrypt 100% asli** — aplikasi hanya menampilkan hasil dekripsi yang
   benar-benar berhasil. Jika key tidak cocok, aplikasi melaporkan **GAGAL**,
   bukan menebak.
2. **100% lokal (offline)** — tidak mengirim data atau kredensial ke mana pun.
3. Gunakan hanya untuk **modem/ONU milik sendiri**.

---

## Cara Pakai

### 1. Ambil file config dari modem (sekali saja)

Ambil file konfigurasi modem menggunakan tool akses Telnet (mis. `zteOnu`) lalu tarik via TFTP:

- Set **Network Address** adapter → jalankan `zteOnu.exe` → telnet ke modem
- Dari shell modem, upload config ke PC via TFTP:
  ```
  cd /userconfig/cfg/
  tftp -p -l usr_config.xml -r usr_config.xml <IP_PC>
  ```

### 2. Decrypt dengan aplikasi

1. Buka `ZTEDecryptor.exe`
2. Klik **Pilih File** → pilih `usr_config.xml` (atau `config.bin`)
3. *(Opsional tapi disarankan)* isi **Serial Number** dan **MAC Address**
   modem (ada di stiker modem) — dibutuhkan untuk config yang dienkripsi
   dengan key turunan serial/MAC
4. Klik **Decrypt**
5. Hasil muncul di tab **Kredensial PPPoE** — username & password siap dipakai
   di router Anda

### 3. Fitur tambahan

| Fitur | Fungsi |
|---|---|
| **Decrypt password manual** | Tempel hex `encrypasswd` untuk decrypt password terpisah (algoritma `passpppoe.so`: AES-256-ECB) |
| **Copy Hasil** | Salin kredensial ke clipboard |
| **Simpan XML** | Simpan config hasil decrypt sebagai file XML |
| **Light / Dark / System** | Tema mengikuti pilihan atau otomatis ikut tema Windows |

---

## Build dari Source (opsional)

```bat
cd app
pip install customtkinter pycryptodome pyinstaller
python -m PyInstaller ZTEDecryptor.spec --noconfirm --clean
:: hasil: app\dist\ZTEDecryptor.exe
```

Untuk menjalankan tanpa build:
```bat
python app\main.py
```

---

## Struktur

```
app/
├── main.py              # GUI (customtkinter, desain minimal uupm.cc,
│                        # palette colorhunt #F29191 #F7ADAD #B1E5E6 #CCFBFA)
├── core/engine.py       # Mesin decrypt (port zcu 0.5.3 + passpppoe.so RE)
├── engine.py            # Salinan flat engine.py untuk bundling PyInstaller
├── test_engine.py       # Unit test (round-trip crypto)
├── test_e2e.py          # End-to-end test vs resource config asli
└── ZTEDecryptor.spec    # Konfigurasi build PyInstaller (onefile, windowed)
```

## Validasi

- Algoritma config decrypt = **port 1:1** dari `zcu` (zte-config-utility 0.5.3)
  — hasil diverifikasi identik byte-per-byte dengan `examples/auto.py`
- Algoritma password PPPoE = **reproduksi 1:1** `passpppoe.so`
  (AES-256-ECB, key = SHA256 seed ASCII, zero-padding) — round-trip terbukti
- 17 file resource config ZTE asli berhasil dibaca/didekripsi/decompressed

## Keamanan

- Aplikasi **tidak mengirim apa pun ke internet** — semua proses lokal
- Tidak menyimpan log kredensial; hasil hanya di memori sampai Anda copy/simpan
- Setelah selesai, hapus file config hasil decrypt dari PC
