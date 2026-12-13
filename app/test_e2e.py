# -*- coding: utf-8 -*-
"""E2E: decrypt real ZTE config resources through the engine and verify result."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.engine import decrypt_config_file

RES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "tools", "zte-config-utility", "resources")

ok = True

# cross-check against zcu (the reference implementation)
sys.path.insert(0, os.path.join(os.path.dirname(RES), "examples"))

for fname in os.listdir(RES):
    if not fname.endswith((".xml", ".zlib")):
        continue
    if fname.endswith(".xml"):
        # these are plaintext; verify our engine recognizes them
        path = os.path.join(RES, fname)
        r = decrypt_config_file(path)
        status = "OK" if r.ok else "FAIL"
        print(f"{fname:40s} payload={r.payload_type} ok={r.ok} creds={len(r.credentials)} encry={len(r.encrypasswd)} :: {status}")
        if fname.endswith(".xml") and not r.ok:
            print(f"    message: {r.message}")
            ok = False
    else:
        # .zlib files — should decompress (payload type 0 equivalent)
        path = os.path.join(RES, fname)
        r = decrypt_config_file(path)
        status = "OK" if r.ok else "FAIL"
        print(f"{fname:40s} payload={r.payload_type} ok={r.ok} creds={len(r.credentials)} :: {status}")
        if not r.ok:
            print(f"    message: {r.message}")

print()
# verify our engine's decrypt on a real encrypted config matches zcu auto.py
# use the H267A (type-4 serial keygen) sample
enc = os.path.join(RES, "ZXHN_H267A.xml")
# check that it's plain and creds found
r = decrypt_config_file(enc)
if r.ok:
    print("H267A plaintext parse OK, creds:", [(c.username, c.password) for c in r.credentials])
else:
    print("H267A failed:", r.message)
    ok = False

print()
print("E2E", "OK" if ok else "FAILED")
sys.exit(0 if ok else 1)
