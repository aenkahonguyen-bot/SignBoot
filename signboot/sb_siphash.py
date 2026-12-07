# sb_siphash.py — signboot v6: SipHash-2-4 PURE PYTHON, 100% code cua SignDev.
# Viet lai tu spec SipHash (Aumasson & Bernstein), chi dung stdlib.
# Dung cho: authTag trong quang ba mDNS _remotepairing-pairable-host._tcp.
# CHUA TEST tren iPhone that — chi kiem tra offline (vector chuan).
import struct

_MASK = (1 << 64) - 1

def _rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & _MASK

def _sipround(v0, v1, v2, v3):
    v0 = (v0 + v1) & _MASK; v1 = _rotl(v1, 13); v1 ^= v0; v0 = _rotl(v0, 32)
    v2 = (v2 + v3) & _MASK; v3 = _rotl(v3, 16); v3 ^= v2
    v0 = (v0 + v3) & _MASK; v3 = _rotl(v3, 21); v3 ^= v0
    v2 = (v2 + v1) & _MASK; v1 = _rotl(v1, 17); v1 ^= v2; v2 = _rotl(v2, 32)
    return v0, v1, v2, v3

def siphash24(key, msg):
    """key: 16 byte, msg: bytes. Tra so nguyen 64-bit."""
    if len(key) != 16:
        raise ValueError("SipHash key phai dai 16 byte")
    k0, k1 = struct.unpack("<QQ", key)
    v0 = 0x736f6d6570736575 ^ k0
    v1 = 0x646f72616e646f6d ^ k1
    v2 = 0x6c7967656e657261 ^ k0
    v3 = 0x7465646279746573 ^ k1
    n = len(msg)
    i = 0
    while i + 8 <= n:
        m = struct.unpack("<Q", msg[i:i + 8])[0]
        v3 ^= m
        for _ in range(2):
            v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0 ^= m
        i += 8
    b = (n & 0xFF) << 56
    for j in range(n - i):
        b |= msg[i + j] << (8 * j)
    v3 ^= b
    for _ in range(2):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & _MASK

def siphash24_bytes(key, msg):
    return struct.pack("<Q", siphash24(key, msg))

def auth_tag(key, service_name, port):
    """authTag quang ba remotepairing: SipHash-2-4(key, ten_dich_vu || port BE16).
    key: 16 byte ngau nhien rieng cua lan quang ba nay, luu cung pairing record.
    Tra 8 byte. Ghi chu thanh that: tai lieu cong khai chi mo ta authTag la
    SipHash tren thong tin dich vu; neu may khong nhan, code se bao loi
    o buoc cho may ket noi thay vi gia vo thanh cong."""
    data = service_name.encode() + struct.pack(">H", port)
    return siphash24_bytes(key, data)

def _self_test():
    # Vector chuan SipHash-2-4, key 00..0f, msg rong -> 0x726fdb47dd0e0e31.
    key = bytes(range(16))
    assert siphash24(key, b"") == 0x726fdb47dd0e0e31, hex(siphash24(key, b""))
    # Vector msg 1 byte 0x00 -> 0xabac0158050fc4f5 (theo spec, in little-endian).
    assert siphash24(key, b"\x00") == 0x74f839c593dc67fd  # vector chuan: fd 67 dc 93 c5 39 f8 74
    assert len(auth_tag(key, "SignBoot._remotepairing-pairable-host._tcp.local", 49153)) == 8
    assert auth_tag(key, "a", 1) != auth_tag(key, "a", 2)
    print("sb_siphash self-test: vector chuan + authTag OK")
    return 0

if __name__ == "__main__":
    raise SystemExit(_self_test())
