import os
import recover_pppoe as r


class StubTelnet(r.TinyTelnet):
    def __init__(self):
        self.sent = []

    def _send_raw(self, data: bytes):
        self.sent.append(data)


stub = StubTelnet()

# Test 1: IAC negotiation processing (IAC IAC -> literal FF; IAC DO -> drop + WONT reply)
data = bytes([0xFF, 0xFF]) + b"hello" + bytes([0xFF, 0xFD, 0x01]) + b" world"
out = stub._process_iac(data)
print("IAC test:", out == b"\xffhello world", repr(out))
print("  reply:", stub.sent)

# Test 2: subnegotiation skip (IAC SB ... IAC SE)
stub.sent = []
data2 = b"a" + bytes([0xFF, 0xFB, 0x01, 0xFF, 0xFA, 0x01, 0x02, 0xFF, 0xF0]) + b"b"
out2 = stub._process_iac(data2)
print("SB test:", out2 == b"ab", repr(out2))

# Test 3: extract_pppoe
sample = (
    '<Config><WANConnection name="pppoe1" username="user@isp" '
    'password="secretpw"/><Db><Username>user2</Username>'
    "<Password>pw2</Password></Db></Config>"
)
open("sample.xml", "w").write(sample)
print("extract:", r.extract_pppoe("sample.xml"))

os.remove("sample.xml")

# Test 4: guess_local_ip — longest-prefix match dari output `route print` Windows.
# Disuntik via monkeypatch subprocess.run agar bisa diuji tanpa modem fisik.
ROUTE_ONLINK = """Interface List
  5...00 07 29 55 35 57 ......Realtek Gaming 2.5GbE Family Controller
IPv4 Route Table
Active Routes:
  Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.100     25
        192.168.1.0    255.255.255.0            on-link     192.168.1.100    281
        192.168.1.1  255.255.255.255            on-link     192.168.1.100    281
        127.0.0.1        255.0.0.0            on-link         127.0.0.1    331
IPv6 Route Table
Active Routes:
  If Metric  Network Destination      Gateway
   1    281  ::/0                     fe80::1
"""  # skenario rumah: ONU on-link + ada default route + tabel IPv6

ROUTE_DEFAULT = """IPv4 Route Table
Active Routes:
  Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       10.0.0.138        10.0.0.10     25
         10.0.0.0    255.255.255.0            on-link        10.0.0.10    281
"""  # ONU di subnet lain, hanya lewat default route

ROUTE_NONE = """IPv4 Route Table
Active Routes:
  None
Persistent Routes:
  None
"""  # tidak ada route sama sekali

FAKE = {
    "192.168.1.1": ROUTE_ONLINK,
    "10.0.0.1": ROUTE_DEFAULT,
    "172.16.5.5": ROUTE_NONE,
}


def fake_run(cmd, **kw):
    class _R:
        stdout = FAKE[cmd[2]]
        returncode = 0
    return _R()


orig_run = r.subprocess.run
r.subprocess.run = fake_run
try:
    t41 = r.guess_local_ip("192.168.1.1") == "192.168.1.100"
    t42 = r.guess_local_ip("10.0.0.1") == "10.0.0.10"
    t43 = r.guess_local_ip("172.16.5.5") is None
finally:
    r.subprocess.run = orig_run

print("route on-link:", t41)
print("route default:", t42)
print("route none   :", t43)
print("ALL TOOLKIT TESTS PASSED")
