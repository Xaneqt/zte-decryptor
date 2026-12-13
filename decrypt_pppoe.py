#!/usr/bin/env python3
"""
PPPoE Password Decryptor for passpppoe.so  (CORRECTED — evidence-based)

Reverse-engineered from pwdecrypt_passwd @ 0xa60 in passpppoe.so (ELF32 ARM):
    1. encrypasswd  : global char[195] holding the ASCII-hex ciphertext string
    2. encrypasswdlen : global int holding the length (in hex chars) of that string
    3. HexToStr(encrypasswd, encrypasswdlen, bin_buf)
         -> decodes hex pairs to bytes:  c <= '0x60' ? c-0x30 : c-0x57
            output length = encrypasswdlen / 2  (loop count = len*2, 2 chars per byte)
    4. key32 = SHA256( "608158c36497b00221db14afb845c9e3" (ASCII, strlen=32) )
    5. AES_set_decrypt_key(key32, 256, &aes_key)     -> AES-256
    6. n = round_up_to_16(encrypasswdlen/2)           (zero-padding to block size)
    7. for each 16-byte block:  AES_decrypt(ct+i, pt+i, &aes_key)   -> ECB, no IV
    8. strncpy(dest, pt, 255)

So: AES-256-ECB, key = SHA256(ASCII constant), no IV, zero padding.

Usage:
    python decrypt_pppoe.py <hex_string> [hex_string ...]
    python decrypt_pppoe.py --selftest
"""
import hashlib
import sys

# .rodata @ 0xce0: "608158c36497b00221db14afb845c9e3" (ASCII, NUL-terminated)
SEED_ASCII = b"608158c36497b00221db14afb845c9e3"


def derive_key() -> bytes:
    """SHA256 over the ASCII seed string -> 32-byte AES-256 key."""
    return hashlib.sha256(SEED_ASCII).digest()


def hex_to_str(hex_str: str) -> bytes:
    """Replicate HexToStr @ 0x9b4: ASCII-hex -> binary bytes."""
    s = hex_str.strip()
    if len(s) % 2 != 0:
        raise ValueError(f"hex string length must be even (got {len(s)})")
    out = bytearray()
    for i in range(0, len(s), 2):
        hi = s[i]
        lo = s[i + 1]
        hv = (ord(hi) - 0x30) if ord(hi) <= 0x60 else (ord(hi) - 0x57)
        lv = (ord(lo) - 0x30) if ord(lo) <= 0x60 else (ord(lo) - 0x57)
        out.append(((hv << 4) | lv) & 0xFF)
    return bytes(out)


def decrypt_pppoe_password(encrypasswd_hex: str) -> str:
    """
    Decrypt an encrypasswd value (ASCII hex string) the way the plugin does.
    Returns the recovered plaintext as a string (trailing NULs/zero padding stripped).
    """
    ciphertext = hex_to_str(encrypasswd_hex)
    if len(ciphertext) % 16 != 0:
        raise ValueError(
            f"ciphertext length {len(ciphertext)} is not a multiple of 16 "
            "(the plugin zero-pads to a 16-byte boundary)"
        )
    key = derive_key()

    from Crypto.Cipher import AES

    cipher = AES.new(key, AES.MODE_ECB)
    plaintext = cipher.decrypt(ciphertext)
    # plugin zero-pads; strip trailing NULs
    return plaintext.rstrip(b"\x00").decode("utf-8", errors="replace")


def selftest():
    """Round-trip test against a known plaintext (validates algorithm reproduction)."""
    from Crypto.Cipher import AES

    key = derive_key()
    plaintext = b"12345678"          # typical PPPoE password
    padded = plaintext + b"\x00" * ((16 - len(plaintext) % 16) % 16)
    ct = AES.new(key, AES.MODE_ECB).encrypt(padded)
    hexct = ct.hex()
    recovered = decrypt_pppoe_password(hexct)
    ok = recovered == plaintext.decode()
    print(f"seed (ASCII)      : {SEED_ASCII.decode()}")
    print(f"SHA256 seed -> key: {key.hex()}")
    print(f"plaintext         : {plaintext.decode()}")
    print(f"padded            : {padded!r}")
    print(f"ciphertext (hex)  : {hexct}")
    print(f"recovered         : {recovered}")
    print(f"match             : {ok}")
    return ok


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    if args[0] in ("--selftest", "-t"):
        sys.exit(0 if selftest() else 1)
    for hexval in args:
        try:
            pt = decrypt_pppoe_password(hexval)
            print(f"ciphertext: {hexval}")
            print(f"  -> {pt!r}")
        except ValueError as e:
            print(f"ciphertext: {hexval}\n  ERROR: {e}")


if __name__ == "__main__":
    main()
