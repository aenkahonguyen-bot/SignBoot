# sb_ed25519.py — signboot v6: Ed25519 PURE PYTHON, 100% code cua SignDev.
# Viet lai tu RFC 8032, khong copy code tu bat ky du an nao, khong dung
# openssl, khong dung thu vien ngoai. Chi dung hashlib (SHA-512) cua stdlib.
# Dung cho: ky M3 Pair-Verify, ky M6 Pair-Setup, kiem tra chu ky M2/M5.
# CHUA TEST tren iPhone that — chi kiem tra offline (vector RFC 8032).
import hashlib

_B = 2 ** 255 - 19
_D = -121665 * pow(121666, _B - 2, _B) % _B
_I = pow(2, (_B - 1) // 4, _B)
_L = 2 ** 252 + 27742317777372353535851937790883648493

def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _B - 2, _B) % _B
    x = pow(xx, (_B + 3) // 8, _B)
    if (x * x - xx) % _B != 0:
        x = x * _I % _B
    if x % 2 != 0:
        x = _B - x
    return x

_BASE_Y = 4 * pow(5, _B - 2, _B) % _B
_BASE_X = _xrecover(_BASE_Y)
_BASE = (_BASE_X, _BASE_Y)

def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    den = pow(1 + _D * x1 * x2 * y1 * y2, _B - 2, _B)
    x3 = (x1 * y2 + x2 * y1) * den % _B
    den2 = pow(1 - _D * x1 * x2 * y1 * y2, _B - 2, _B)
    y3 = (y1 * y2 + x1 * x2) * den2 % _B
    return (x3, y3)

def _scalarmult(p, e):
    q = (0, 1)
    while e > 0:
        if e & 1:
            q = _edwards(q, p)
        p = _edwards(p, p)
        e >>= 1
    return q

def _encode_point(p):
    x, y = p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

def _decode_point(data):
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != (data[31] >> 7):
        x = _B - x
    return (x, y)

def _hint(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little")

def keypair_from_seed(seed):
    """seed: 32 byte ngau nhien. Tra (seed, public_key_32)."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed phai dai 32 byte")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return seed, _encode_point(_scalarmult(_BASE, a))

def public_from_seed(seed):
    return keypair_from_seed(seed)[1]

def sign(seed, msg):
    """Ky Ed25519, tra chu ky 64 byte. seed: 32 byte."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    prefix = h[32:]
    r = _hint(prefix + msg) % _L
    r_enc = _encode_point(_scalarmult(_BASE, r))
    pub = _encode_point(_scalarmult(_BASE, a))
    s = (_hint(r_enc + pub + msg) * a + r) % _L
    return r_enc + s.to_bytes(32, "little")

def verify(pub, msg, sig):
    """Tra True neu chu ky dung, False neu sai. Khong nem loi."""
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        r_enc, s_bytes = sig[:32], sig[32:]
        s = int.from_bytes(s_bytes, "little")
        if s >= _L:
            return False
        a_point = _decode_point(pub)
        h = _hint(r_enc + pub + msg) % _L
        # Kiem tra: S*B == R + H(R,A,M)*A
        left = _scalarmult(_BASE, s)
        right = _edwards(_decode_point(r_enc), _scalarmult(a_point, h))
        return left == right
    except Exception:
        return False

def _self_test():
    # Vector RFC 8032 test 1 (seed rong).
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub_want = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    assert public_from_seed(seed) == pub_want, "Ed25519 public key sai"
    msg = b""
    sig_want = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert sign(seed, msg) == sig_want, "Ed25519 sign sai"
    assert verify(pub_want, msg, sig_want)
    assert not verify(pub_want, b"x", sig_want)
    # Round-trip ngau nhien.
    import secrets
    s2 = secrets.token_bytes(32)
    p2 = public_from_seed(s2)
    m2 = b"signboot-pair-setup"
    assert verify(p2, m2, sign(s2, m2))
    print("sb_ed25519 self-test: RFC 8032 vector + round-trip OK")
    return 0

if __name__ == "__main__":
    raise SystemExit(_self_test())
