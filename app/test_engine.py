# -*- coding: utf-8 -*-
"""Test engine: round-trip AES-256-ECB, config header parse, XML extract."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.engine import (
    decrypt_pppoe_password,
    _derive_key,
    extract_pppoe,
    decrypt_encrypasswd_in_xml,
    Xcryptor,
    CBCXcryptor,
)

import hashlib
from io import BytesIO

ok = True

# --- 1. AES-256-ECB pppoe round-trip -------------------------------------
key = _derive_key()
assert key == hashlib.sha256(b"608158c36497b00221db14afb845c9e3").digest()

from Cryptodome.Cipher import AES

plaintext = b"sandi-rahasia-123"
padded = plaintext + b"\x00" * ((16 - len(plaintext) % 16) % 16)
ct = AES.new(key, AES.MODE_ECB).encrypt(padded)
got = decrypt_pppoe_password(ct.hex())
print(f"[1] pppoe round-trip: {got!r}")
ok &= got == plaintext.decode()

# --- 2. multi-block round-trip --------------------------------------------
plaintext2 = b"user@example.isp|another-password|test"
padded2 = plaintext2 + b"\x00" * ((16 - len(plaintext2) % 16) % 16)
ct2 = AES.new(key, AES.MODE_ECB).encrypt(padded2)
got2 = decrypt_pppoe_password(ct2.hex())
print(f"[2] multi-block round-trip: {got2!r}")
ok &= got2 == plaintext2.decode()

# --- 3. Xcryptor ECB round-trip (config.bin format) -----------------------
xml_data = b'<?xml version="1.0"?><config><Username>testuser</Username><Password>testpass</Password></config>'

def build_type2(data, aes_key: bytes):
    cipher = AES.new(aes_key, AES.MODE_ECB)
    enc = cipher.encrypt(data)
    import struct
    inner = struct.pack(">3I", len(enc), len(enc), 0) + enc
    return inner

aes_key = b"0123456789abcdef"
payload = build_type2(xml_data, aes_key)

xc = Xcryptor()
xc.set_key(aes_key)
# decrypt reads chunks starting at infile position
buf = BytesIO(payload)
try:
    dec = xc.decrypt(buf)
    got_xml = dec.read()
    print(f"[3] Xcryptor ECB round-trip: match={got_xml == xml_data} ({len(got_xml)} vs {len(xml_data)})")
    ok &= got_xml == xml_data
except Exception as e:
    print(f"[3] Xcryptor round-trip error: {e}")
    ok = False

# --- 4. CBCXcryptor round-trip (config.bin format type 4) ------------------
from hashlib import sha256

def build_type4(data, key_str, iv_str):
    k = sha256(key_str.encode()).digest()
    iv = sha256(iv_str.encode()).digest()[:16]
    from Cryptodome.Cipher import AES as _AES
    cipher = _AES.new(k, _AES.MODE_CBC, iv)
    pad = (16 - len(data) % 16) % 16
    padded = data + b"\x00" * pad
    enc = cipher.encrypt(padded)
    import struct
    inner = struct.pack(">3I", len(data), len(enc), 0) + enc
    return inner

xml_data2 = b'<?xml version="1.0"?><WAN><Username>aaa</Username><Password>bbb</Password></WAN>'
key_str = "8cc72b05705d5c46SERSERIAL"
iv_str = "667b02a85c61c786SERSERIAL"
payload2 = build_type4(xml_data2, key_str, iv_str)

cbc = CBCXcryptor()
cbc.set_key(key_str, iv_str)
buf2 = BytesIO(payload2)
try:
    dec2 = cbc.decrypt(buf2)
    got_xml2 = dec2.read()
    print(f"[4] CBCXcryptor round-trip: match={got_xml2 == xml_data2} ({len(got_xml2)} vs {len(xml_data2)})")
    ok &= got_xml2 == xml_data2
except Exception as e:
    print(f"[4] CBCXcryptor round-trip error: {e}")
    ok = False

# --- 5. extract_pppoe -------------------------------------------------------
sample_xml = '''<?xml version="1.0"?>
<WAN>
  <WANPPPConnection instance="1">
    <Username>myuser@isp</Username>
    <Password>mypass123</Password>
  </WANPPPConnection>
</WAN>'''
creds = extract_pppoe(sample_xml)
print(f"[5] extract_pppoe: {creds}")
ok &= len(creds) == 1 and creds[0].username == "myuser@isp" and creds[0].password == "mypass123"

# --- 6. decrypt_encrypasswd_in_xml ------------------------------------------
test_secret = "mypassword"
padded6 = test_secret.encode() + b"\x00" * ((16 - len(test_secret) % 16) % 16)
ct6 = AES.new(key, AES.MODE_ECB).encrypt(padded6)
xml6 = f"<InternetGatewayDevice><encrypasswd>{ct6.hex()}</encrypasswd></InternetGatewayDevice>"
results = decrypt_encrypasswd_in_xml(xml6)
print(f"[6] decrypt_encrypasswd_in_xml: {results}")
ok &= len(results) == 1 and results[0][1] == test_secret

print()
print("ALL OK" if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
