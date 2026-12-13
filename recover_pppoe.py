#!/usr/bin/env python3
"""
recover_pppoe.py — Toolkit recover kredensial PPPoE dari ONU ZTE (milik sendiri).

Mengotomatisasi langkah A3-A6 di SKILL.md:
  1. (A3) login telnet ke ONU
  2. (A4) tarik usr_config.xml via TFTP  (backup otomatis dibuat dulu)
  3. (A5) decrypt memakai zte-config-utility
  4. (A6) ekstrak username & password PPPoE dari XML hasil decrypt

HANYA untuk perangkat milik sendiri. Baca AGENTS.md bagian 1 & 6 sebelum dipakai.

Prasyarat:
  - Python 3.x  (tanpa telnetlib — client telnet dipasang di file ini sendiri)
  - zteOnu      -> github.com/stich86/zteOnu   (untuk mendapat user/pass telnet)
  - zte-config-utility -> github.com/mkst/zte-config-utility
      install:  python -m pip install .
      lalu arahkan --zteutil ke folder hasil clone (harus berisi examples/auto.py)
  - TFTP server aktif di PC (mis. TFTPD64) menerima file ke folder kerja

Pemakaian:
  python recover_pppoe.py --help

Contoh:
  python recover_pppoe.py --ip 192.168.1.1 --user u --pass p \
      --serial "ZTEG1234567890" --mac "AA:BB:CC:DD:EE:FF" \
      --zteutil "C:\\tools\\zte-config-utility"

Catatan keamanan:
  - File hasil decrypt disimpan lokal, tidak pernah dikirim keluar.
  - Backup config asli (terenkripsi) selalu dibuat sebelum overwrite.
  - Jangan commit file hasil decrypt ke git (lihat .gitignore).
"""
import argparse
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import time

# ---------------------------------------------------------------------------
# Minimal Telnet client (socket-based; pengganti telnetlib yang sudah dihapus
# di Python 3.13+). Cukup untuk login prompt ONU ZTE standar.
# ---------------------------------------------------------------------------
IAC = 0xFF
DONT, DO, WONT, WILL, SB, SE = 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF0


class TinyTelnet:
    def __init__(self, host, port=23, timeout=15):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""

    def _send_raw(self, data: bytes):
        self.sock.sendall(data)

    def _process_iac(self, data: bytes) -> bytes:
        """Jawab negosiasi opsi: kita tolak semua (WONT/DONT)."""
        out = bytearray()
        i = 0
        n = len(data)
        while i < n:
            b = data[i]
            if b != IAC:
                out.append(b)
                i += 1
                continue
            if i + 1 >= n:
                break  # IAC di ujung, tunggu data lanjutan
            cmd = data[i + 1]
            if cmd == IAC:                    # IAC IAC -> literal 0xFF
                out.append(IAC)
                i += 2
            elif cmd in (DO, DONT):           # server minta kita aktifkan opsi
                self._send_raw(bytes([IAC, WONT, data[i + 2]]))
                i += 3
            elif cmd in (WILL, WONT):         # server menawarkan opsi
                self._send_raw(bytes([IAC, DONT, data[i + 2]]))
                i += 3
            elif cmd == SB:                   # subnegotiation: skip sampai IAC SE
                j = i + 2
                while j + 1 < n and not (data[j] == IAC and data[j + 1] == SE):
                    j += 1
                i = j + 2
            else:
                i += 2
        return bytes(out)

    def read_until(self, pattern: bytes, timeout=15) -> bool:
        """Baca sampai `pattern` (regex bytes) muncul atau timeout."""
        deadline = time.time() + timeout
        rx = re.compile(pattern, re.IGNORECASE)
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                break
            self.buf += self._process_iac(chunk)
            if rx.search(self.buf):
                return True
        return rx.search(self.buf) is not None

    def sendline(self, text: str):
        self._send_raw(text.encode() + b"\r\n")
        self.buf = b""

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def telnet_pull_config(ip, user, password, tftp_server_ip, out_path, timeout=15):
    """A3+A4: login telnet, push usr_config.xml via TFTP ke PC kita."""
    print(f"[*] telnet {ip} ...")
    tn = TinyTelnet(ip, timeout=timeout)
    try:
        if not tn.read_until(rb"login[: ]*", timeout):
            raise RuntimeError("tidak dapat prompt 'login' — cek koneksi/IP")
        tn.sendline(user)
        if not tn.read_until(rb"password[: ]*", timeout):
            raise RuntimeError("tidak dapat prompt 'password'")
        tn.sendline(password)
        if not tn.read_until(rb"[#$>]", timeout):
            raise RuntimeError("login telnet gagal (user/pass salah?)")
        print("[*] login telnet OK")

        tn.sendline("cd /userconfig/cfg/")
        time.sleep(1.0)
        tn.read_until(rb"[#$>]", timeout)
        tn.sendline(f"tftp -p -l usr_config.xml -r usr_config.xml {tftp_server_ip}")
        time.sleep(2.5)
        tn.read_until(rb"[#$>]", timeout + 5)
    finally:
        tn.close()

    if not os.path.exists(out_path):
        raise RuntimeError(
            f"TFTP gagal: {out_path} tidak diterima. "
            "Cek TFTP server sudah listen & firewall (UDP/69) dimatikan."
        )
    print(f"[*] config diterima -> {out_path}")


def decrypt_config(util_dir, enc_path, out_path, serial, mac):
    """A5: decrypt config memakai zte-config-utility/examples/auto.py.
    Catatan: flag sebenarnya --serial-number / --mac-address (bukan --serial/--mac)."""
    auto_py = os.path.join(util_dir, "examples", "auto.py")
    if not os.path.exists(auto_py):
        raise RuntimeError(
            f"tidak menemukan {auto_py}\n"
            "--zteutil harus menunjuk folder hasil clone zte-config-utility"
        )
    print(f"[*] decrypt memakai {auto_py}")
    r = subprocess.run(
        [sys.executable, auto_py, "--serial-number", serial, "--mac-address", mac,
         enc_path, out_path],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(
            "decrypt gagal (serial/MAC tidak cocok, atau payload type tidak "
            "didukung auto?). Output:\n" + f"{r.stdout}\n{r.stderr}"
        )
    print(f"[*] hasil decrypt -> {out_path}")


def extract_pppoe(xml_path):
    """A6: cari username & password PPPoE di XML yang sudah ter-decrypt."""
    text = open(xml_path, "r", encoding="utf-8", errors="replace").read()
    creds = []
    # pola 1: atribut username/password dalam tag koneksi WAN/PPPoE
    for m in re.finditer(r"<(?:\w+:)?(?:WAN|Internet|Connection|PPPoE)[^>]*>", text, re.I):
        seg = m.group(0)
        user = re.search(r'username="([^"]*)"', seg, re.I)
        passwd = re.search(r'password="([^"]*)"', seg, re.I)
        if user or passwd:
            creds.append((user.group(1) if user else None,
                          passwd.group(1) if passwd else None))
    # pola 2 (fallback): username & password di tag terpisah
    if not creds:
        users = re.findall(r'<(?:\w+:)?Username[^>]*>([^<]*)<', text, re.I)
        passes = re.findall(r'<(?:\w+:)?Password[^>]*>([^<]*)<', text, re.I)
        creds = list(zip(users, passes))
    return creds


def _ipv4(s: str):
    """Parse dotted-decimal IPv4, atau None jika bukan IPv4 valid."""
    try:
        return ipaddress.IPv4Address(s)
    except ValueError:
        return None


def guess_local_ip(remote_ip):
    """Tebal IP lokal antarmuka yang menuju remote_ip (Windows `route print`).

    Memakai longest-prefix match supaya tetap benoh baik saat ONU on-link
    (host route, Network Destination == remote_ip) maupun lewat default route
    (Network Destination == 0.0.0.0). Mengembalikan None bila tidak ada route.
    """
    try:
        r = subprocess.run(["route", "print", remote_ip],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        return None
    dest = _ipv4(remote_ip)
    if dest is None:
        return None
    best_prefix, best_iface = -1, None
    for line in r.stdout.splitlines():
        parts = line.split()
        # baris route IPv4: Network Destination Netmask Gateway Interface Metric
        if len(parts) != 5:
            continue
        net, mask, iface = _ipv4(parts[0]), _ipv4(parts[1]), _ipv4(parts[3])
        if net is None or mask is None or iface is None:
            continue  # lewati header, Interface List, dan tabel route IPv6
        m = int(mask)
        if (int(dest) & m) == (int(net) & m) and m.bit_count() > best_prefix:
            best_prefix, best_iface = m.bit_count(), parts[3]
    return best_iface


def main():
    ap = argparse.ArgumentParser(
        description="Recover kredensial PPPoE dari ONU ZTE milik sendiri."
    )
    ap.add_argument("--ip", required=True, help="IP ONU (mis. 192.168.1.1)")
    ap.add_argument("--user", required=True, help="user telnet dari zteOnu")
    ap.add_argument("--pass", dest="password", required=True,
                    help="password telnet dari zteOnu")
    ap.add_argument("--serial", required=True, help="serial number modem")
    ap.add_argument("--mac", required=True, help="MAC modem")
    ap.add_argument("--zteutil",
                    default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "tools", "zte-config-utility"),
                    help="folder zte-config-utility (default: tools/zte-config-utility)")
    ap.add_argument("--tftp-ip", default=None,
                    help="IP PC ini untuk TFTP (default: deteksi otomatis)")
    ap.add_argument("--workdir", default=".", help="folder kerja (default: .)")
    args = ap.parse_args()

    work = os.path.abspath(args.workdir)
    os.makedirs(work, exist_ok=True)
    tftp_ip = args.tftp_ip or guess_local_ip(args.ip)
    if not tftp_ip:
        raise SystemExit("tidak bisa menentukan IP PC -- set --tftp-ip secara manual")

    enc = os.path.join(work, "usr_config.xml")
    bak = os.path.join(work, "usr_config.xml.bak")
    dec = os.path.join(work, "usr_config_decrypted.xml")

    # A3+A4
    telnet_pull_config(args.ip, args.user, args.password, tftp_ip, enc)
    # backup config asli SEBELUM decrypt (AGENTS.md §6)
    shutil.copy2(enc, bak)
    print(f"[*] backup config terenkripsi -> {bak}")

    # A5
    decrypt_config(args.zteutil, enc, dec, args.serial, args.mac)

    # A6
    creds = extract_pppoe(dec)
    if not creds:
        print("[*] PERINGATAN: field PPPoE tidak ditemukan -- periksa XML manual")
        return
    print(f"[*] ditemukan {len(creds)} kandidat kredensial PPPoE:")
    for i, (u, p) in enumerate(creds, 1):
        print(f"    [{i}] username={u!r}  password={p!r}")
    print("[*] Catat kredensialnya, lalu HAPUS usr_config_decrypted.xml setelah dipakai.")


if __name__ == "__main__":
    main()
