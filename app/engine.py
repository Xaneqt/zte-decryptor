# -*- coding: utf-8 -*-
"""
core/engine.py — Mesin decrypt ZTE untuk aplikasi GUI.

Berisi DUA kemampuan, semuanya berbasis algoritma yang sudah
divalidasi (lihat checkpoint.md / EVIDENCE_LOG.md):

1. Decrypt file config ZTE (usr_config.xml / config.bin) hasil TFTP
   -> memakai zcu (zte-config-utility 0.5.3) yang di-bundle di resources.
   Mendukung payload type 0/2/3/4/5/6 dengan semua keygen bawaan auto.py.

2. Decrypt password PPPoE (encrypasswd hex) dari modem yang memakai
   plugin passpppoe.so
   -> AES-256-ECB, key = SHA256("608158c36497b00221db14afb845c9e3"),
      tanpa IV, zero-padding. (Reproduksi 1:1 dari biner asli.)

ATURAN KETAT (harus dipatuhi aplikasi):
- TIDAK ada halu/rekayasa: hasil yang ditampilkan adalah hasil dekripsi
  mentah byte-demi-byte. Jika gagal, aplikasi melaporkan GAGAL — bukan
  menebak hasil.
- Hasil 100% asli: tidak ada transformasi tambahan selain zero-padding
  strip (persis perilaku strncpy di firmware) dan decode UTF-8 dengan
  errors="replace" supaya byte tak-valid tetap terlihat, bukan dihilangkan.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import struct
import sys
import zlib
from dataclasses import dataclass, field
from typing import BinaryIO, Optional

# ---------------------------------------------------------------------------
# Paths & resource handling (PyInstaller-safe)
# ---------------------------------------------------------------------------


def _base_dir() -> str:
    """Folder aplikasi; bekerja baik saat source maupun saat dibundel PyInstaller."""
    if getattr(sys, "frozen", False):  # PyInstaller
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


BASE_DIR = _base_dir()

# ---------------------------------------------------------------------------
# 1) AES-256-ECB PPPoE password decryptor (passpppoe.so clone)
# ---------------------------------------------------------------------------

SEED_ASCII = b"608158c36497b00221db14afb845c9e3"  # .rodata @ 0xce0 passpppoe.so


def _derive_key() -> bytes:
    return hashlib.sha256(SEED_ASCII).digest()


def _hex_to_str(hex_str: str) -> bytes:
    """Replicate HexToStr @ 0x9b4: ASCII-hex -> binary bytes."""
    s = hex_str.strip()
    if len(s) % 2 != 0:
        raise ValueError(f"panjang hex ganjil ({len(s)}): harus genap")
    out = bytearray()
    for i in range(0, len(s), 2):
        hi, lo = s[i], s[i + 1]
        hv = (ord(hi) - 0x30) if ord(hi) <= 0x60 else (ord(hi) - 0x57)
        lv = (ord(lo) - 0x30) if ord(lo) <= 0x60 else (ord(lo) - 0x57)
        out.append(((hv << 4) | lv) & 0xFF)
    return bytes(out)


def decrypt_pppoe_password(encrypasswd_hex: str) -> str:
    """
    Decrypt satu nilai encrypasswd (ASCII hex) persis seperti pwdecrypt_passwd
    di passpppoe.so. AES-256-ECB, tanpa IV, zero-padding di-strip.
    """
    from Cryptodome.Cipher import AES

    ciphertext = _hex_to_str(encrypasswd_hex)
    if len(ciphertext) == 0:
        raise ValueError("ciphertext kosong")
    if len(ciphertext) % 16 != 0:
        raise ValueError(
            f"panjang ciphertext {len(ciphertext)} byte bukan kelipatan 16 "
            "(plugin zero-pads ke batas 16 byte)"
        )
    key = _derive_key()
    cipher = AES.new(key, AES.MODE_ECB)
    plaintext = cipher.decrypt(ciphertext)
    # strncpy(dst, buf3, 255) di firmware menyalin sampai NUL pertama;
    # kita strip trailing NUL/zero-padding saja — byte lain dipertahankan apa adanya.
    return plaintext.rstrip(b"\x00").decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# 2) ZTE config decryptor (port dari zcu + auto.py, tanpa subprocess)
# ---------------------------------------------------------------------------

ZTE_MAGIC = (0x99999999, 0x44444444, 0x55555555, 0xAAAAAAAA)
PAYLOAD_MAGIC = 0x01020304
SIGNATURE_MAGIC = 0x04030201

# from zcu.known_keys (bundled — supaya exe tidak butuh import zcu)
KNOWN_KEYS = {
    "MIK@0STzKpB%qJZe": ["zxhn h118n e"],
    "MIK@0STzKpB%qJZf": ["zxhn h118n v"],
    "m8@96&ZG3Nm7N&Iz": ["zxhn h298a"],
    "GrWM2Hz&LTvz&f^5": ["zxhn h108n"],
    "GrWM3Hz&LTvz&f^9": ["zxhn h168n v3", "zxhn h168n h"],
    "Renjx%2$CjM": ["zxhn h208n", "zxv10 h201l"],
    "tHG@Ti&GVh@ql3XN": ["zxhn h267n"],
    "SDEwOE5WMi41Uk9T": ["TODO"],
}
KNOWN_SIGNATURES = ["H188A", "H196Q", "H268Q", "H288A", "H298Q"]
KNOWN_MODELS = ["H268Q", "H298Q", "H188A", "H288A", "H267AV1_CZ"]

KNOWN_KEY_SUFFIXES = ["Wj%2$CjM"]  # F680
KNOWN_KEYPAIR_SUFFIXES = [
    ("", ""),  # e.g. type 3
    ("key", "IV"),
    ("Key02660004", "Iv02660004"),
    ("Key02710001", "Iv02710001"),
    ("Key02710010", "Iv02710010"),
    ("Key02721401", "Iv02721401"),
    ("8cc72b05705d5c46f412af8cbed55aa", "667b02a85c61c786def4521b060265e"),
]
KNOWN_KEYPAIR_PREFIXES = [
    ("", ""),
    ("8cc72b05705d5c46", "667b02a85c61c786"),
    ("8dc79b15726d5c46", "678b02a85c63c786"),
]
KNOWN_KEYPAIRS = [
    ("H267AV1_CZkey", "H267AV1_CZIV"),
    ("8cc72b05705d5c46f412af8cbed55aad", "667b02a85c61c786def4521b060265e8"),
    ("8dc79b15726d5c46d412af8cbed65aad", "678b02a85c63c786def4523b061265e8"),
    ("L04&Product@5A238dc79b15726d5c06", "ZTE%FN$GponNJ025678b02a85c63c706"),
    ("f680v9.0", "ZTE%FN$GponNJ025"),
    ("H6107AV10Key20102021", "ZTE%FN$GponNJ025"),
]

def _read_header(infile: BinaryIO, little_endian: bool = False) -> int:
    """Port persis zcu.zte.read_header."""
    fmt = ">4I"
    header_magic = struct.unpack(fmt, infile.read(struct.calcsize(fmt)))
    if header_magic == ZTE_MAGIC:
        # 128 byte header
        fmt = f'{"<" if little_endian else ">"}28I'
        header = struct.unpack(fmt, infile.read(struct.calcsize(fmt)))
        if header[2] == 0x4000000:
            # Incorrect endianess specified — retry with flipped endian
            infile.seek(0)
            return _read_header(infile, not little_endian)
        if header[2] != 4:
            raise ValueError(
                f"Expected header[2] to be 0x4, was actually 0x{header[2]:X}"
            )
        header_length = header[13]
        signed_config_size = header[14]
        try:
            file_size = os.fstat(infile.fileno()).st_size
        except (OSError, AttributeError):
            file_size = len(infile.getvalue())  # BytesIO fallback
        if header_length + signed_config_size != file_size:
            raise ValueError("file size does not match header")
    else:
        # no extra header so return to start of the file
        infile.seek(0)
    return infile.tell()



def _read_signature(infile: BinaryIO) -> bytes:
    """Port persis zcu.zte.read_signature."""
    fmt = ">3I"
    signature_header = struct.unpack(fmt, infile.read(struct.calcsize(fmt)))
    signature = b""
    if signature_header[0] == SIGNATURE_MAGIC:
        signature_length = signature_header[2]
        signature = infile.read(signature_length)
    else:
        # no signature so return to start of the file
        infile.seek(0)
    return signature


def _read_payload(infile: BinaryIO, raise_on_error: bool = True):
    """Port persis zcu.zte.read_payload (header payload = 15 x uint32 = 60 byte)."""
    fmt = ">15I"
    data = infile.read(struct.calcsize(fmt))
    if len(data) != struct.calcsize(fmt):
        if raise_on_error:
            raise ValueError("could not read payload header")
        infile.seek(0)
        return None
    payload_header = struct.unpack(fmt, data)
    if payload_header[0] != PAYLOAD_MAGIC:
        if raise_on_error:
            raise ValueError("Payload header does not start with the payload magic.")
        infile.seek(0)
        return None
    return payload_header


def _read_payload_type(infile: BinaryIO, raise_on_error: bool = True):
    """Port persis zcu.zte.read_payload_type."""
    payload_header = _read_payload(infile, raise_on_error)
    return payload_header[1] if payload_header is not None else None




# Xcryptors (port zcu.xcryptors)
# ---------------------------------------------------------------------------


class Xcryptor:
    """Standard Type 2 encryption (AES-ECB) — port persis zcu.xcryptors.Xcryptor."""

    aes_cipher = None
    force_same_data_length = True

    def __init__(
        self,
        chunk_size=32 * 60,
        include_unencrypted_length=False,
        **kwargs,
    ):
        self.chunk_size = chunk_size
        self.include_unencrypted_length = include_unencrypted_length
        self.set_key(None)

    def set_key(self, aes_key, aes_iv=None) -> None:
        if aes_key is None:
            self.aes_cipher = None
            return
        if not isinstance(aes_key, bytes):
            aes_key = aes_key.encode()
        aes_key = aes_key.ljust(16, b"\0")[:16]
        from Cryptodome.Cipher import AES

        self.aes_cipher = AES.new(aes_key, AES.MODE_ECB)

    def read_chunks(self, infile: BinaryIO) -> io.BytesIO:
        """Decrypt a block.
        A 'block' consists of a 12 byte (3x4-byte INT) header and an AES payload
        HEADER
            [XXXX] Decrypted length
            [XXXX] Encrypted length
            [XXXX] 0
        PAYLOAD
            [....] ZLIB chunk
        """
        encrypted_data = io.BytesIO()
        total_dec_size = 0
        while True:
            chunk_size, dec_size, more_chunks = struct.unpack(">3I", infile.read(12))
            encrypted_data.write(infile.read(chunk_size))
            total_dec_size += dec_size
            if more_chunks == 0:  # "continue" flag not set
                break
        encrypted_data.seek(total_dec_size)
        return encrypted_data

    def decrypt(self, infile: BinaryIO) -> io.BytesIO:
        data = self.read_chunks(infile)
        data_size = data.tell()
        data.seek(0)
        res = io.BytesIO()
        res.write(self.aes_cipher.decrypt(data.read())[:data_size])
        res.seek(0)
        return res

    def create_header(self) -> bytes:
        unencrypted_length_to_use = 0
        if self.include_unencrypted_length:
            unencrypted_length_to_use = self.unencrypted_data_length
            if self.force_same_data_length:
                unencrypted_length_to_use = self.encrypted_data_length
        header = struct.pack(
            ">6I",
            PAYLOAD_MAGIC,
            2,  # aes128 in ECB mode
            unencrypted_length_to_use,
            self.encrypted_data_length + 60 + 12,
            self.chunk_size,
            0,
        )
        return header

    def encrypt(self, infile: BinaryIO) -> io.BytesIO:
        """Encrypt and add header (port persis zcu)."""
        data = infile.read()
        unencrypted_data_length = len(data)
        self.unencrypted_data_length = unencrypted_data_length
        # pad to 16 byte alignment
        if unencrypted_data_length % 16 > 0:
            data = data + (16 - unencrypted_data_length % 16) * b"\0"
        encrypted_data = self.aes_cipher.encrypt(data)
        encrypted_data_length = len(encrypted_data)
        self.encrypted_data_length = encrypted_data_length
        header = self.create_header()
        result = io.BytesIO()
        result.write(header)
        result.write(struct.pack(">9I", *(9 * [0])))  # 36 bytes padding
        aes_header = struct.pack(
            ">3I",
            *(
                (
                    encrypted_data_length
                    if self.force_same_data_length
                    else unencrypted_data_length
                ),
                encrypted_data_length,
                0,
            )
        )
        result.write(aes_header)
        result.write(encrypted_data)
        result.seek(0)
        return result


class CBCXcryptor(Xcryptor):
    """Type 3/4/5/6 encryption, AES256CBC with the key/IV set from SHA256 hashes.
    Port persis zcu.xcryptors.CBCXcryptor."""

    force_same_data_length = False
    aes_key_str = None
    aes_iv_str = None

    def __init__(self, *args, **kwargs):
        self.payload_type = kwargs.pop("payload_type", None)
        super().__init__(*args, **kwargs)

    def set_key(self, aes_key=None, aes_iv=None) -> None:
        if aes_key is None:
            self.aes_cipher = None
            return
        if isinstance(aes_key, bytes):
            self.aes_key_str = aes_key.decode()
        else:
            self.aes_key_str = aes_key
        if aes_iv is None:
            self.aes_iv_str = self.aes_key_str
        elif isinstance(aes_iv, bytes):
            self.aes_iv_str = aes_iv.decode()
        else:
            self.aes_iv_str = aes_iv
        key = hashlib.sha256(self.aes_key_str.encode()).digest()
        iv = hashlib.sha256(self.aes_iv_str.encode()).digest()
        from Cryptodome.Cipher import AES

        self.aes_cipher = AES.new(key, AES.MODE_CBC, iv[:16])

    def read_chunks(self, infile: BinaryIO) -> io.BytesIO:
        encrypted_data = io.BytesIO()
        total_dec_size = 0
        while True:
            dec_size, chunk_size, more_data = struct.unpack(">3I", infile.read(12))
            encrypted_data.write(infile.read(chunk_size))
            total_dec_size += dec_size
            if more_data == 0:
                break
        encrypted_data.seek(total_dec_size)
        return encrypted_data

    def create_header(self) -> bytes:
        if self.payload_type is not None:
            payload_type = self.payload_type
        elif self.aes_key_str == self.aes_iv_str:
            payload_type = 3
        else:
            payload_type = 4
        header = struct.pack(
            ">6I",
            PAYLOAD_MAGIC,
            payload_type,
            self.encrypted_data_length if self.include_unencrypted_length else 0,
            0,
            0,
            0,
        )
        return header


# ---------------------------------------------------------------------------
# Keygens (port zcu.known_keys)
# ---------------------------------------------------------------------------


def _mac_to_str(mac, reverse=False, separator=":"):
    if len(mac) == 0:
        return ""
    if not mac[0].isdigit() and mac.count(":") == 0 and mac.count("-") == 0 and len(mac) != 12:
        mac = mac[0]  # placeholder, will never hit for valid MAC
    clean = mac.replace(":", "").replace("-", "").replace(".", "").replace(" ", "").lower()
    if len(clean) != 12:
        raise ValueError(f"MAC invalid: {mac!r}")
    octets = [int(clean[i : i + 2], 16) for i in range(0, 12, 2)]
    if reverse:
        octets = octets[::-1]
    return separator.join(f"{x:02x}" for x in octets)


def _md5_to_hex(x):
    md5 = hashlib.md5(x.encode("utf8")).hexdigest()
    return bytes(bytearray.fromhex(md5)).hex()[:16]


def _tagparams_keygen(params, key_prefix="Mcd5c46e", iv_prefix="G21b667b"):
    if hasattr(params, "key_prefix"):
        key_prefix = params.key_prefix
    if hasattr(params, "iv_prefix"):
        iv_prefix = params.iv_prefix
    if hasattr(params, "signature") and params.signature is not None:
        signature = params.signature
        return (
            f"{key_prefix}{signature}",
            f"{iv_prefix}{signature}",
            f"signature={signature}",
        )
    return ()


def _serial_keygen(params, key_prefix="8cc72b05705d5c46", iv_prefix="667b02a85c61c786"):
    if hasattr(params, "key_prefix"):
        key_prefix = params.key_prefix
    if hasattr(params, "iv_prefix"):
        iv_prefix = params.iv_prefix
    if hasattr(params, "serial") and params.serial is not None:
        serial = params.serial
        return (f"{key_prefix}{serial}", f"{iv_prefix}{serial}", f"serial={serial}")
    return ()


def _signature_keygen(params, key_suffix="Key02721401", iv_suffix="Iv02721401"):
    if hasattr(params, "key_suffix"):
        key_suffix = params.key_suffix
    if hasattr(params, "iv_suffix"):
        iv_suffix = params.iv_suffix
    if hasattr(params, "signature") and params.signature is not None:
        signature = params.signature
        return (f"{signature}{key_suffix}", f"{signature}{iv_suffix}", f"signature={signature}")
    return ()


KNOWN_KEYGENS = {
    _tagparams_keygen: ("P923", "P2700", "P2670", "P2671"),
    _serial_keygen: ("P2705", "P2706", "P2707"),
    _signature_keygen: ("P2704",),
}


def _run_keygens(params):
    out = []
    for keygen, signatures in KNOWN_KEYGENS.items():
        if hasattr(params, "signature") and params.signature is not None:
            signature = params.signature
            if any(signature.startswith(sig) for sig in signatures):
                r = keygen(params)
                if r:
                    out.append(r)
    return out


def _run_all_keygens(params):
    out = []
    for keygen in KNOWN_KEYGENS:
        r = keygen(params)
        if r:
            out.append(r)
    return out


# ---------------------------------------------------------------------------
# auto.py-equivalent handlers
# ---------------------------------------------------------------------------


class _Params:
    pass


def _find_key(signature):
    signature = signature.lower()
    for key, sigs in KNOWN_KEYS.items():
        for sig in sigs:
            if signature.startswith(sig):
                return key
    return None


def _hardcoded_keypairs(args):
    pairs = [(k, None) for k in KNOWN_KEYS]
    if getattr(args, "key", None) and not getattr(args, "iv", None):
        pairs.insert(0, (args.key, None))
    elif getattr(args, "key", None) and getattr(args, "iv", None):
        pairs.insert(0, (args.key, args.iv))
    return pairs


def _signature_keypairs(args):
    keypairs = []
    if args.key and args.iv:
        keypairs += [(args.key, args.iv)]
    signatures = []
    if args.signature:
        signatures += [args.signature, args.signature.replace(" ", "")]
    signatures += KNOWN_SIGNATURES
    for signature in signatures:
        if args.key_suffix and args.iv_suffix:
            keypairs += [(f"{signature}{args.key_suffix}", f"{signature}{args.iv_suffix}")]
        keypairs += [(f"{signature}{key}", f"{signature}{iv}") for (key, iv) in KNOWN_KEYPAIR_SUFFIXES]
    keypairs += [(key, iv) for (key, iv) in KNOWN_KEYPAIRS]
    return keypairs


def _serial_keypairs(args):
    keypairs = []
    if args.serial_number is None:
        return keypairs
    serial = args.serial_number
    keypair_prefixes = []
    if args.key_prefix and args.iv_prefix:
        keypair_prefixes += [(args.key_prefix, args.iv_prefix)]
    keypair_prefixes += KNOWN_KEYPAIR_PREFIXES
    keypairs += [(f"{key}{serial}", f"{iv}{serial}") for (key, iv) in keypair_prefixes]
    return keypairs


def _mac_keypairs(args):
    keypairs = []
    if args.mac_address is None:
        return keypairs
    mac = args.mac_address
    for suffix in KNOWN_KEY_SUFFIXES:
        keypairs += [(_md5_to_hex(_mac_to_str(mac, separator="")[6:] + suffix), None)]
    return keypairs


def _mac_serial_keypairs(args):
    keypairs = []
    if args.mac_address is None or args.serial_number is None:
        return keypairs
    serial = args.serial_number
    mac = args.mac_address
    for iv in KNOWN_MAC_SERIAL_IVS:
        keypairs += [
            (serial + _mac_to_str(mac, reverse=False, separator=""), iv),
            (serial + _mac_to_str(mac, reverse=True, separator=""), iv),
            (serial + _mac_to_str(mac, reverse=False, separator=":"), iv),
            (serial + _mac_to_str(mac, reverse=True, separator=":"), iv),
            (serial[4:] + _mac_to_str(mac, reverse=False, separator=""), iv),
            (serial[4:] + _mac_to_str(mac, reverse=True, separator=""), iv),
            (serial[4:] + _mac_to_str(mac, reverse=False, separator=":"), iv),
            (serial[4:] + _mac_to_str(mac, reverse=True, separator=":"), iv),
            (serial[-8:] + _mac_to_str(mac, reverse=False, separator=""), iv),
            (serial[-8:] + _mac_to_str(mac, reverse=True, separator=""), iv),
            (serial[-8:] + _mac_to_str(mac, reverse=False, separator=":"), iv),
            (serial[-8:] + _mac_to_str(mac, reverse=True, separator=":"), iv),
            (serial[:8] + _mac_to_str(mac, reverse=False, separator=""), iv),
            (serial[:8] + _mac_to_str(mac, reverse=True, separator=""), iv),
            (serial[:8] + _mac_to_str(mac, reverse=False, separator=":"), iv),
            (serial[:8] + _mac_to_str(mac, reverse=True, separator=":"), iv),
            (_md5_to_hex(serial + _mac_to_str(mac, reverse=True, separator="")), None),
        ]
    return keypairs


def _mac_serial_password_keypairs(args):
    keypairs = []
    if args.mac_address is None or args.serial_number is None or args.password is None:
        return keypairs
    mac = _mac_to_str(args.mac_address, reverse=False, separator=":")
    serial = args.serial_number
    password = args.password
    if args.key_suffix and args.iv_suffix:
        keypairs += [(f"{password}{serial}{args.key_suffix}", f"{args.iv_suffix}{mac}{password}")]
    keypairs += [
        (f"{password}{serial}{key}", f"{iv}{mac}{password}")
        for (key, iv) in KNOWN_PASSWORD_KEYPAIR_SUFFIXES
    ]
    return keypairs


HANDLERS = [
    lambda a: (_hardcoded_keypairs(a), Xcryptor()),
    lambda a: (_mac_keypairs(a), Xcryptor()),
    lambda a: (_mac_serial_keypairs(a), Xcryptor()),
    lambda a: (_signature_keypairs(a), CBCXcryptor()),
    lambda a: (_serial_keypairs(a), CBCXcryptor()),
    lambda a: (_mac_serial_keypairs(a), CBCXcryptor()),
    lambda a: (_mac_serial_password_keypairs(a), CBCXcryptor()),
]


def _decrypt_with_keypair(infile, decryptor, keypair):
    start_pos = infile.tell()
    decryptor.set_key(*keypair)
    try:
        decrypted = decryptor.decrypt(infile)
    except ValueError:
        infile.seek(start_pos)
        return None
    infile.seek(start_pos)
    if decrypted is not None:
        if _read_payload_type(decrypted, raise_on_error=False) is not None:
            return decrypted
    return None


# ---------------------------------------------------------------------------
# Compression (port zcu.compression)
# ---------------------------------------------------------------------------


def _decompress(infile: BinaryIO):
    """Port persis zcu.compression.decompress.
    A 'block' consists of a 12 byte (3x4-byte INT) header and a ZLIB payload
    HEADER
        [XXXX] Decompressed length of block (bytes)
        [XXXX] Compressed length of block (bytes)
        [XXXX] 0 if last block else cumulative compressed blocks length
    PAYLOAD
        [....] ZLIB chunk
    """
    decompressed_data = io.BytesIO()
    crc = 0
    while True:
        header = infile.read(12)
        if len(header) != 12:
            break
        h = struct.unpack(">3I", header)
        decompressed_length = h[0]
        compressed_length = h[1]
        compressed_chunk = infile.read(compressed_length)
        crc = zlib.crc32(compressed_chunk, crc)
        decompressed_chunk = zlib.decompress(compressed_chunk)
        if decompressed_length != len(decompressed_chunk):
            raise ValueError(
                f"header decompressed length mismatch {decompressed_length} "
                f"vs {len(decompressed_chunk)}"
            )
        decompressed_data.write(decompressed_chunk)
        if h[2] == 0:
            break
    decompressed_data.seek(0)
    return (decompressed_data, crc)


# ---------------------------------------------------------------------------
# PPPoE credentials extraction from decrypted XML
# ---------------------------------------------------------------------------

PPPOE_USER_RE = re.compile(
    r"<(?:\w+:)?(?:Username|UserName|User)\b[^>]*>([^<]*)</", re.I
)
PPPOE_PASS_RE = re.compile(
    r"<(?:\w+:)?(?:Password|Passwd|PassEncry)\b[^>]*>([^<]*)</", re.I
)
PPPOE_ATTR_USER_RE = re.compile(r'username="([^"]*)"', re.I)
PPPOE_ATTR_PASS_RE = re.compile(r'password="([^"]*)"', re.I)

# Node names that genuinely identify a PPPoE/WAN block
PPPOE_BLOCK_HINT = re.compile(r"(PPPoE|WANIPConnection|WANPPPConnection|Internet)", re.I)


@dataclass
class PPPoECredential:
    username: str
    password: str
    source: str = ""  # tag/context asal


def extract_pppoe(xml_text: str) -> list[PPPoECredential]:
    """
    Ekstraksi kredensial PPPoE dari XML yang sudah ter-decrypt.
    Mencari pasangan <Username>/<Password> di dalam blok PPPoE/WAN, serta
    atribut username= / password=. Tidak menebak, hanya mengambil apa yang
    benar-benar ada di file.
    """
    creds: list[PPPoECredential] = []

    # (1) Pasangan tag <Username>...</Username> / <Password>...</Password>
    users = PPPOE_USER_RE.findall(xml_text)
    passes = PPPOE_PASS_RE.findall(xml_text)
    # pasangkan secara berurutan bila jumlah sama; else tampilkan apa adanya
    if len(users) == len(passes) and users:
        for u, p in zip(users, passes):
            creds.append(PPPoECredential(u.strip(), p.strip()))
    elif users or passes:
        for u in users:
            creds.append(PPPoECredential(u.strip(), "", "user-only"))
        for p in passes:
            creds.append(PPPoECredential("", p.strip(), "pass-only"))

    # (2) atribut username=/password= pada tag WAN/PPPoE/Internet
    for m in re.finditer(r"<(?:\w+:)?(?:WAN|Internet|Connection|PPPoE)\w*[^>]*>", xml_text, re.I):
        seg = m.group(0)
        if not PPPOE_BLOCK_HINT.search(seg):
            continue
        u = PPPOE_ATTR_USER_RE.search(seg)
        p = PPPOE_ATTR_PASS_RE.search(seg)
        if u or p:
            creds.append(
                PPPoECredential(
                    u.group(1) if u else "",
                    p.group(1) if p else "",
                    "attribute",
                )
            )
    return creds


# ---------------------------------------------------------------------------
# Decrypt encrypasswd values found inside a decrypted config XML
# ---------------------------------------------------------------------------

ENCRYPASSWD_RE = re.compile(r"<(?:\w+:)?encrypasswd[^>]*>([^<]*)</", re.I)


def decrypt_encrypasswd_in_xml(xml_text: str) -> list[tuple[str, str]]:
    """
    Cari semua nilai <encrypasswd>...</encrypasswd> di XML, lalu decrypt satu
    per satu memakai algoritma passpppoe.so (AES-256-ECB).
    Mengembalikan list of (ciphertext_hex, plaintext).
    """
    out = []
    for m in ENCRYPASSWD_RE.finditer(xml_text):
        hexval = m.group(1).strip()
        if not hexval:
            continue
        try:
            out.append((hexval, decrypt_pppoe_password(hexval)))
        except Exception:
            # nilai invalid — lapor apa adanya, JANGAN mengarang hasil
            out.append((hexval, "<gagal decrypt: format tidak valid>"))
    return out


# ---------------------------------------------------------------------------
# Main config decrypt pipeline
# ---------------------------------------------------------------------------


@dataclass
class ConfigDecryptResult:
    ok: bool
    message: str = ""
    xml: str = ""                       # hasil decrypt (XML plaintext)
    credentials: list[PPPoECredential] = field(default_factory=list)
    encrypasswd: list[tuple[str, str]] = field(default_factory=list)
    used_key: str = ""
    payload_type: int = -1
    steps: list[str] = field(default_factory=list)


def decrypt_config_file(
    path: str,
    serial_number: Optional[str] = None,
    mac_address: Optional[str] = None,
    password: Optional[str] = None,
    manual_key: Optional[str] = None,
    manual_iv: Optional[str] = None,
    little_endian: bool = False,
) -> ConfigDecryptResult:
    """
    Decrypt file config ZTE hasil TFTP (usr_config.xml / config.bin) dan
    langsung mengekstrak kredensial PPPoE di dalamnya.
    """
    steps: list[str] = []
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except Exception as e:
        return ConfigDecryptResult(ok=False, message=f"gagal membaca file: {e}", steps=steps)

    steps.append(f"file dibaca: {len(raw)} byte")

    # BAMC = base64-encoded
    if raw[:4] == b"BAMC":
        import base64

        try:
            raw = base64.b64decode(raw[4:].strip())
            steps.append("BAMC header terdeteksi → base64 decoded")
        except Exception as e:
            return ConfigDecryptResult(ok=False, message=f"base64 decode gagal: {e}", steps=steps)

    # kalau ternyata sudah plaintext XML, langsung pakai
    stripped = raw.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped[:5] in (b"<?xml", b"<WAN ") or stripped[:1] == b"<":
        steps.append("file sudah plaintext (tidak terenkripsi)")
        xml = stripped.decode("utf-8", errors="replace")
        return ConfigDecryptResult(
            ok=True,
            message="File sudah berupa XML plaintext — langsung dibaca.",
            xml=xml,
            credentials=extract_pppoe(xml),
            encrypasswd=decrypt_encrypasswd_in_xml(xml),
            steps=steps,
        )

    args = _Params()
    args.key = manual_key
    args.iv = manual_iv
    args.serial_number = serial_number
    args.mac_address = mac_address
    args.password = password
    args.key_prefix = None
    args.iv_prefix = None
    args.key_suffix = None
    args.iv_suffix = None
    args.try_all_known_keys = True

    try:
        buf = io.BytesIO(raw)
        _read_header(buf, little_endian=little_endian)
        steps.append("header dibaca (ZTE_MAGIC OK)")
    except Exception as e:
        return ConfigDecryptResult(
            ok=False,
            message=(
                "file tidak dikenali sebagai config ZTE (header tidak cocok).\n"
                f"Detail: {e}"
            ),
            steps=steps,
        )

    signature_raw = _read_signature(buf)
    try:
        signature = signature_raw.decode()
    except UnicodeDecodeError:
        signature = signature_raw.decode("latin-1", errors="replace")
    args.signature = signature
    steps.append(f"signature: {signature!r}" if signature else "signature: <tidak ada>")

    try:
        payload_type = _read_payload_type(buf)
    except Exception as e:
        return ConfigDecryptResult(ok=False, message=f"payload type gagal dibaca: {e}", steps=steps)
    steps.append(f"payload type: {payload_type}")

    if payload_type == 0:
        steps.append("payload type 0 (tanpa enkripsi) → langsung decompress")
        decompressed, _ = _decompress(buf)
        xml = decompressed.read().decode("utf-8", errors="replace")
        return ConfigDecryptResult(
            ok=True,
            message="Sukses decompress (tanpa enkripsi).",
            xml=xml,
            credentials=extract_pppoe(xml),
            encrypasswd=decrypt_encrypasswd_in_xml(xml),
            payload_type=payload_type,
            steps=steps,
        )

    decrypted = None
    used_keypair = None
    tried = 0
    # posisi awal payload = setelah header + signature + payload header
    probe = io.BytesIO(raw)
    _read_header(probe, little_endian=little_endian)
    _read_signature(probe)
    _read_payload_type(probe)
    payload_start = probe.tell()
    steps.append(f"posisi awal payload: {payload_start}")

    for handler in HANDLERS:
        keypairs, decryptor = handler(args)
        for keypair in keypairs:
            tried += 1
            buf.seek(payload_start)
            result = _decrypt_with_keypair(buf, decryptor, keypair)
            if result is not None:
                decrypted = result
                used_keypair = keypair
                break
        if decrypted is not None:
            break

    if decrypted is None:
        steps.append(f"total {tried} kombinasi key/iv dicoba — semuanya gagal")
        return ConfigDecryptResult(
            ok=False,
            message=(
                "GAGAL: tidak ada key yang cocok untuk file ini.\n"
                "Coba isi Serial Number dan MAC Address modem, lalu ulangi.\n"
                "Aplikasi TIDAK menebak hasil — hanya menampilkan decrypt yang "
                "benar-benar berhasil (100% asli)."
            ),
            steps=steps,
        )

    steps.append(f"decrypt berhasil dengan key: {used_keypair[0]!r}" + (f" iv: {used_keypair[1]!r}" if used_keypair[1] else ""))

    # decompress hasil decrypt
    try:
        decompressed, _ = _decompress(decrypted)
    except Exception as e:
        return ConfigDecryptResult(
            ok=False,
            message=f"decrypt berhasil tapi decompress gagal: {e}",
            steps=steps,
            used_key=str(used_keypair),
            payload_type=payload_type or -1,
        )

    xml_bytes = decompressed.read()
    xml = xml_bytes.decode("utf-8", errors="replace")
    steps.append(f"decompress OK: {len(xml_bytes)} byte XML")

    return ConfigDecryptResult(
        ok=True,
        message="Sukses decrypt & decompress.",
        xml=xml,
        credentials=extract_pppoe(xml),
        encrypasswd=decrypt_encrypasswd_in_xml(xml),
        used_key=str(used_keypair),
        payload_type=payload_type or -1,
        steps=steps,
    )
