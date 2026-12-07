# sb_opack.py — signboot 5.1: OPack encode/decode (pure Python stdlib).
#
# OPack la dinh dang nhi phan gon nhe cua Apple, dung de ma hoa
# cay plist-like (dict/array/string/data/int/bool/float) trong
# Remote Pairing — cu the la blob device-info trong pair-setup va
# cac payload XPC/OPack trong RemoteXPC.
#
# Nguon cong khai: libimobiledevice-glue src/opack.c
# (cgit.libimobiledevice.org) + jkcoxson RPPairing spec muc 6.
#
# Marker (1 byte dau):
#   0x01 bool true | 0x02 bool false | 0x03 terminator (long dict/array)
#   0x08-0x27 small int, gia tri = marker - 8 (0..31)
#   0x30 uint8 (1 byte) | 0x32 uint32 LE | 0x33 uint64 LE
#   0x35 float32 (bit pattern big-endian) | 0x36 float64 (BE)
#   0x40-0x5F short string, len = marker - 0x40
#   0x61 string u8 len | 0x62 u16 LE | 0x63 u32 LE | 0x64 u64 LE
#   0x70-0x8F short data, len = marker - 0x70
#   0x91 data u8 len | 0x92 u16 LE | 0x93 u32 LE | 0x94 u64 LE
#   0xA0-0xC0 pointer (back-reference): index = marker - 0xA0
#   0xC1-0xC4 pointer: index doc o 1/2/4/8 byte LE tiep theo
#   0xD0-0xDE short array, count = marker - 0xD0
#   0xDF long array, ket thuc bang 0x03
#   0xE0-0xEE short dict, count = marker - 0xE0
#   0xEF long dict, ket thuc bang 0x03
# Dict: key luon la string, roi den value. Date (0x06) KHONG ho tro
# o day — neu gap se bao loi ro rang thay vi doan sai.
# v8.7 — POINTER (back-reference, pyatv "Pointers" + idevice
#   "fix(rppairing): decode OPACK back-references"): may gui 1 con tro
#   thay cho gia tri da xuat hien truoc do (vd info M5: name == model
#   thi name la con tro tro ve model). Bang index gom MOI object da
#   giai ma, TRU loai 1 byte (bool, int nho, null) va TRU list/dict;
#   con tro khong tu them minh vao bang.
import struct

__all__ = ["opack_encode", "opack_decode", "OPackError"]


class OPackError(Exception):
    pass


def _enc_len(n, base_short, long_markers):
    """Tra (marker, length-bytes) cho string/data dai n."""
    if n < 32:
        return bytes([base_short + n]), b""
    if n < 256:
        return bytes([long_markers[0]]), bytes([n])
    if n < 65536:
        return bytes([long_markers[1]]), struct.pack("<H", n)
    if n < 2 ** 32:
        return bytes([long_markers[2]]), struct.pack("<I", n)
    return bytes([long_markers[3]]), struct.pack("<Q", n)


def opack_encode(value):
    if value is True:
        return b"\x01"
    if value is False:
        return b"\x02"
    if value is None:
        # OPack khong co null rieng trong bang marker cua libimobiledevice;
        # dung terminator 0x03 lam null chi khi o trong dict/array, o day
        # bao loi de khong ma hoa sai.
        raise OPackError("OPack: None khong co marker rieng, khong ma hoa duoc")
    if isinstance(value, int):
        if 0 <= value <= 31:
            return bytes([0x08 + value])
        if value <= 0xFF:
            return b"\x30" + bytes([value])
        if value <= 0xFFFFFFFF:
            return b"\x32" + struct.pack("<I", value)
        if value <= 0xFFFFFFFFFFFFFFFF:
            return b"\x33" + struct.pack("<Q", value)
        raise OPackError("OPack: int qua lon: %d" % value)
    if isinstance(value, float):
        return b"\x36" + struct.pack(">d", value)
    if isinstance(value, str):
        data = value.encode("utf-8")
        m, lb = _enc_len(len(data), 0x40, (0x61, 0x62, 0x63, 0x64))
        return m + lb + data
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        m, lb = _enc_len(len(data), 0x70, (0x91, 0x92, 0x93, 0x94))
        return m + lb + data
    if isinstance(value, (list, tuple)):
        if len(value) < 15:
            out = bytearray([0xD0 + len(value)])
            for item in value:
                out += opack_encode(item)
            return bytes(out)
        out = bytearray(b"\xdf")
        for item in value:
            out += opack_encode(item)
        return bytes(out) + b"\x03"
    if isinstance(value, dict):
        if len(value) < 15:
            out = bytearray([0xE0 + len(value)])
            for k, v in value.items():
                out += opack_encode(str(k))
                out += opack_encode(v)
            return bytes(out)
        out = bytearray(b"\xef")
        for k, v in value.items():
            out += opack_encode(str(k))
            out += opack_encode(v)
        return bytes(out) + b"\x03"
    raise OPackError("OPack: khong ma hoa duoc kieu %s" % type(value).__name__)


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        # v8.7: bang index cho pointer (back-reference).
        self.refs = []

    def byte(self):
        if self.pos >= len(self.data):
            raise OPackError("OPack: het du lieu giua chung")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def take(self, n):
        if self.pos + n > len(self.data):
            raise OPackError("OPack: het du lieu giua chung")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def _len(self, marker, base):
        if marker < base + 32:
            return marker - base, b""
        # marker la dang long: 1/2/4/8 byte LE theo sau
        kind = marker - base
        sizes = {0x21: 1, 0x22: 2, 0x23: 4, 0x24: 8}
        # string: 0x61/0x62/0x63/0x64 ; data: 0x91/0x92/0x93/0x94
        if kind not in sizes:
            raise OPackError("OPack: marker do dai khong biet 0x%02x" % marker)
        n = sizes[kind]
        raw = self.take(n)
        return int.from_bytes(raw, "little"), b""


def opack_decode(data):
    r = _Reader(bytes(data))
    value = _decode_one(r)
    return value


def _ref(r, idx):
    """Giai 1 pointer: tra object da giai ma o vi tri idx trong bang."""
    if idx < 0 or idx >= len(r.refs):
        raise OPackError(
            "OPack: pointer tro toi index %d nhung chi co %d object "
            "da giai ma" % (idx, len(r.refs)))
    return r.refs[idx], False


def _decode_one(r):
    """Giai 1 object, them vao bang index neu no khong phai loai
    1 byte (bool/int nho) va khong phai list/dict (v8.7)."""
    value, indexable = _decode_value(r)
    if indexable:
        r.refs.append(value)
    return value


def _decode_value(r):
    """Tra (gia_tri, co_them_vao_bang_index_khong)."""
    m = r.byte()
    if m == 0x01:
        return True, False
    if m == 0x02:
        return False, False
    if m == 0x03:
        raise OPackError("OPack: gap terminator 0x03 o cho khong co collection")
    if 0x08 <= m <= 0x27:
        return m - 8, False
    if m == 0x30:
        return r.byte(), True
    if m == 0x32:
        return struct.unpack("<I", r.take(4))[0], True
    if m == 0x33:
        return struct.unpack("<Q", r.take(8))[0], True
    if m == 0x35:
        return struct.unpack(">f", r.take(4))[0], True
    if m == 0x36:
        return struct.unpack(">d", r.take(8))[0], True
    if 0x40 <= m <= 0x5F:
        return r.take(m - 0x40).decode("utf-8"), True
    if m in (0x61, 0x62, 0x63, 0x64):
        n = {0x61: 1, 0x62: 2, 0x63: 4, 0x64: 8}[m]
        ln = int.from_bytes(r.take(n), "little")
        return r.take(ln).decode("utf-8"), True
    if 0x70 <= m <= 0x8F:
        return r.take(m - 0x70), True
    if m in (0x91, 0x92, 0x93, 0x94):
        n = {0x91: 1, 0x92: 2, 0x93: 4, 0x94: 8}[m]
        ln = int.from_bytes(r.take(n), "little")
        return r.take(ln), True
    # v8.7: pointer (back-reference) — 0xA0-0xC0: index = marker-0xA0;
    # 0xC1-0xC4: index doc o 1/2/3/4 byte LE tiep theo.
    if 0xA0 <= m <= 0xC0:
        return _ref(r, m - 0xA0)
    if m in (0xC1, 0xC2, 0xC3, 0xC4):
        n = {0xC1: 1, 0xC2: 2, 0xC3: 3, 0xC4: 4}[m]
        return _ref(r, int.from_bytes(r.take(n), "little"))
    if 0xD0 <= m <= 0xDE:
        return [_decode_one(r) for _ in range(m - 0xD0)], False
    if m == 0xDF:
        out = []
        while True:
            if r.pos < len(r.data) and r.data[r.pos] == 0x03:
                r.pos += 1
                return out, False
            out.append(_decode_one(r))
    if 0xE0 <= m <= 0xEE:
        out = {}
        for _ in range(m - 0xE0):
            k = _decode_one(r)
            out[k] = _decode_one(r)
        return out, False
    if m == 0xEF:
        out = {}
        while True:
            if r.pos < len(r.data) and r.data[r.pos] == 0x03:
                r.pos += 1
                return out, False
            k = _decode_one(r)
            out[k] = _decode_one(r)
    raise OPackError("OPack: marker khong biet 0x%02x" % m)


def _self_test():
    ok = []
    # Vector co dinh: dict nho — marker 0xE2 (2 entries), string ngan,
    # int nho (0x08+value), data ngan.
    v = {"a": 1, "b": "hi"}
    enc = opack_encode(v)
    assert enc[0] == 0xE2, enc.hex()
    assert opack_decode(enc) == v
    ok.append("dict nho round-trip OK (%s)" % enc.hex())
    # So lon, string dai (>31), data dai, array/dict lon (>=15).
    v2 = {"n": 70000, "s": "x" * 40, "d": bytes(range(40)),
          "arr": list(range(20)), "big": {("k%d" % i): i for i in range(16)}}
    assert opack_decode(opack_encode(v2)) == v2
    ok.append("int lon/string dai/data dai/array+dict lon round-trip OK")
    # Bool, float, bytes rong, int 0/31/32/255/256.
    for x in (True, False, 0, 31, 32, 255, 256, 3.5, b"", b"\x00\xff"):
        assert opack_decode(opack_encode(x)) == x, repr(x)
    ok.append("bool/float/int bien/bytes rong round-trip OK")
    # Device-info blob dang pair-setup dung: dict OPack co altIRK.
    blob = {"altIRK": bytes(range(16)), "model": "iPhone18,2",
            "name": "signboot", "serial": "X" * 12}
    assert opack_decode(opack_encode(blob)) == blob
    ok.append("device-info blob (altIRK/model/name) round-trip OK")
    # v8.7 — pointer (back-reference), vector pyatv "Pointers":
    # E3 41 61 02 41 62 44 test 41 63 A2 -> {"a": False, "b": "test",
    # "c": "test"} (bang index [a, b, test, c], A2 = index 2).
    v3 = bytes.fromhex("E3416102416244746573744163A2")
    assert opack_decode(v3) == {"a": False, "b": "test", "c": "test"}, \
        opack_decode(v3)
    ok.append("pointer pyatv: dict co gia tri lap (A2 -> 'test') OK")
    # ["foo", "bar", "foo", "bar"] — A0/A1 tro ve 2 chuoi dau.
    v4 = bytes.fromhex("D443666F6F43626172A0A1")
    assert opack_decode(v4) == ["foo", "bar", "foo", "bar"], opack_decode(v4)
    ok.append("pointer pyatv: array lap chuoi (A0/A1) OK")
    # Pointer dang dai 0xC1 (index >32): 33 chuoi khac nhau trong
    # long array, phan tu cuoi la C1 20 (= index 32).
    parts = [b"\xdf"]
    strs = []
    for i in range(33):
        s = ("s%02d" % i).encode()
        strs.append("s%02d" % i)
        parts.append(bytes([0x40 + len(s)]) + s)
    parts.append(b"\xc1\x20\x03")
    assert opack_decode(b"".join(parts)) == strs + ["s32"], \
        opack_decode(b"".join(parts))
    ok.append("pointer dang dai 0xC1 (index 32) OK")
    # Pointer tro toi index chua co -> loi ro rang, khong crash la.
    try:
        opack_decode(b"\xd1\xa5")
        raise AssertionError("pointer vuot bang phai bao loi")
    except OPackError:
        pass
    ok.append("pointer vuot bang bao loi ro rang OK")
    # M5 info dang may that gui khi name == model: name la pointer
    # tro ve model (BariStore muc 6 buoc 7).
    info = (b"\xe5" + b"\x46altIRK" + b"\x80" + bytes(range(16))
            + b"\x45model" + b"\x4aiPhone18,2"
            + b"\x44name" + b"\xa3"
            + b"\x49accountID" + b"\x4cMOCK-ACCOUNT"
            + b"\x52remotepairing_udid" + b"\x4eMOCK-UDID-1234")
    dec = opack_decode(info)
    assert dec["name"] == dec["model"] == "iPhone18,2", dec
    assert dec["altIRK"] == bytes(range(16)) and dec["accountID"] == "MOCK-ACCOUNT", dec
    ok.append("M5 info co back-reference name==model giai dung OK")
    for line in ok:
        print("PASS:", line)
    print("sb_opack self-test: %d/%d passed" % (len(ok), len(ok)))
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
