"""sb_srp.py — SignBoot 12.0: SRP-6a (RFC 5054).

Pair-Setup (HAP, phia server): nhom 3072-bit, SHA-512, username
mac dinh "Pair-Setup". GSA (Apple ID, phia client): nhom 2048-bit,
SHA-256. Toan bo so hoc bang pow() cua Python, stdlib only.
"""

import hashlib
import secrets

USERNAME = "Pair-Setup"

# Nhom SRP 3072-bit (RFC 5054) — 768 ky tu hex, 3072 bit.
_N3072_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
N3072 = int(_N3072_HEX, 16)
G3072 = 5

# Nhom SRP 2048-bit (RFC 5054) — 512 ky tu hex, 2048 bit.
_N2048_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
N2048 = int(_N2048_HEX, 16)
G2048 = 2


def _min_bytes(v):
    return v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")


def _pad_bytes(v, length):
    return v.to_bytes(length, "big")


def _sha512(data):
    return hashlib.sha512(data).digest()


def _sha256(data):
    return hashlib.sha256(data).digest()


# ---------- Pair-Setup: phia server (host) ----------
def pair_setup_start(pin, username=USERNAME, k_form="g384"):
    """Tao salt + verifier cho 1 lan Pair-Setup.
    Tra dict {salt(16B), v, b(32B), B(384B), k, k_form, username}.
    x = SHA512(salt || SHA512("username:PIN")); k = SHA512(N_384 || g),
    g pad 384 byte neu k_form='g384', 1 byte neu 'g1'. Thu lai b cho
    toi khi B dai dung 384 byte."""
    pin = str(pin).strip()
    salt = secrets.token_bytes(16)
    inner = _sha512(("%s:%s" % (username, pin)).encode("utf-8"))
    x = int.from_bytes(_sha512(salt + inner), "big")
    v = pow(G3072, x, N3072)
    if k_form == "g384":
        g_bytes = _pad_bytes(G3072, 384)
    elif k_form == "g1":
        g_bytes = _pad_bytes(G3072, 1)
    else:
        raise ValueError("SRP k_form phai la 'g384' hoac 'g1'")
    k = int.from_bytes(_sha512(_pad_bytes(N3072, 384) + g_bytes), "big")
    while True:
        b_bytes = secrets.token_bytes(32)
        b = int.from_bytes(b_bytes, "big")
        if b < 2:
            continue
        B = (k * v + pow(G3072, b, N3072)) % N3072
        if B.bit_length() > 8 * 383:
            return {"salt": salt, "v": v, "b": b_bytes,
                    "B": _pad_bytes(B, 384), "k": k,
                    "k_form": k_form, "username": username}


def pair_setup_verify(ctx, A_bytes, M_client):
    """Kiem tra proof M3 cua may. Tra (K, M_server) neu khop,
    raise ValueError('M3 proof mismatch') neu khong.
    u = SHA512(A_384 || B_384); S = (A * v^u)^b mod N;
    K = SHA512(S dang byte toi thieu)."""
    A = int.from_bytes(bytes(A_bytes), "big")
    if A % N3072 == 0:
        raise ValueError("SRP: A cua may = 0 mod N — tu choi")
    B = int.from_bytes(bytes(ctx["B"]), "big")
    v = ctx["v"]
    b = int.from_bytes(bytes(ctx["b"]), "big")
    salt = bytes(ctx["salt"])
    username = ctx.get("username", USERNAME)
    u = int.from_bytes(_sha512(_pad_bytes(A, 384) + _pad_bytes(B, 384)),
                       "big")
    S = pow((A * pow(v, u, N3072)) % N3072, b, N3072)
    K = _sha512(_min_bytes(S))
    h_n = _sha512(_pad_bytes(N3072, 384))
    h_g = _sha512(_pad_bytes(G3072, 1))
    h_xor = bytes(a ^ c for a, c in zip(h_n, h_g))
    h_u = _sha512(username.encode("utf-8"))
    m_expected = _sha512(h_xor + h_u + salt + _min_bytes(A)
                         + _min_bytes(B) + K)
    if m_expected != bytes(M_client):
        raise ValueError("M3 proof mismatch")
    m_server = _sha512(_pad_bytes(A, 384) + m_expected + K)
    return K, m_server


# ---------- GSA: phia client (Apple ID) ----------
def gsa_compute(user, password, salt, B_bytes, a_bytes):
    """Tinh M1 cho GSA SRP-6a (2048-bit, SHA-256) voi a cho truoc.
    Tra (A_bytes(256B), M1, K). a phai la a da dung o buoc init."""
    user = str(user)
    salt = bytes(salt)
    B = int.from_bytes(bytes(B_bytes), "big")
    a = int.from_bytes(bytes(a_bytes), "big")
    A = pow(G2048, a, N2048)
    A_bytes = _pad_bytes(A, 256)
    B_bytes = _pad_bytes(B, 256)
    k = int.from_bytes(
        _sha256(_pad_bytes(N2048, 256) + _pad_bytes(G2048, 256)), "big")
    x = int.from_bytes(
        _sha256(salt + _sha256(("%s:%s" % (user, password)).encode("utf-8"))),
        "big")
    u = int.from_bytes(_sha256(A_bytes + B_bytes), "big")
    S = pow((B - k * pow(G2048, x, N2048)) % N2048, a + u * x, N2048)
    K = _sha256(_pad_bytes(S, 256))
    h_n = _sha256(_pad_bytes(N2048, 256))
    h_g = _sha256(_pad_bytes(G2048, 256))
    h_xor = bytes(p ^ q for p, q in zip(h_n, h_g))
    M1 = _sha256(h_xor + _sha256(user.encode("utf-8")) + salt
                 + A_bytes + B_bytes + K)
    return A_bytes, M1, K


def _self_test():
    assert N3072.bit_length() == 3072 and len(_N3072_HEX) == 768
    assert N2048.bit_length() == 2048 and len(_N2048_HEX) == 512
    # Pair-Setup: client (a co dinh) va server dong y K + proof.
    ctx = pair_setup_start("123456")
    assert len(ctx["salt"]) == 16 and len(ctx["B"]) == 384
    assert len(ctx["b"]) == 32 and ctx["k_form"] == "g384"
    salt, v, k = ctx["salt"], ctx["v"], ctx["k"]
    a = int.from_bytes(bytes.fromhex("11" * 32), "big")
    A = pow(G3072, a, N3072)
    A_bytes = _pad_bytes(A, 384)
    B = int.from_bytes(ctx["B"], "big")
    x = int.from_bytes(_sha512(salt + _sha512(b"Pair-Setup:123456")), "big")
    u = int.from_bytes(_sha512(A_bytes + ctx["B"]), "big")
    S = pow((B - k * pow(G3072, x, N3072)) % N3072, a + u * x, N3072)
    K_client = _sha512(_min_bytes(S))
    h_n = _sha512(_pad_bytes(N3072, 384))
    h_g = _sha512(_pad_bytes(G3072, 1))
    h_xor = bytes(p ^ q for p, q in zip(h_n, h_g))
    m_client = _sha512(h_xor + _sha512(b"Pair-Setup") + salt
                       + _min_bytes(A) + _min_bytes(B) + K_client)
    K, m_server = pair_setup_verify(ctx, A_bytes, m_client)
    assert K == K_client
    assert m_server == _sha512(A_bytes + m_client + K)
    try:
        pair_setup_verify(ctx, A_bytes, b"\x00" * 64)
        raise AssertionError("M3 sai phai bao loi")
    except ValueError as e:
        assert str(e) == "M3 proof mismatch"
    try:
        pair_setup_verify(ctx, b"\x00" * 384, m_client)
        raise AssertionError("A = 0 phai bi tu choi")
    except ValueError:
        pass
    print("PASS: Pair-Setup client/server dong y K + proof, M3 sai bi tu choi")
    # GSA 2048-bit: client (a, b co dinh) va server dong y K + M1.
    user, password = "test@vd.vn", "MatKhau123"
    salt2 = bytes(range(16))
    a2 = int.from_bytes(bytes.fromhex("22" * 32), "big")
    x2 = int.from_bytes(
        _sha256(salt2 + _sha256(b"test@vd.vn:MatKhau123")), "big")
    v2 = pow(G2048, x2, N2048)
    b2 = int.from_bytes(bytes.fromhex("33" * 32), "big")
    k2 = int.from_bytes(
        _sha256(_pad_bytes(N2048, 256) + _pad_bytes(G2048, 256)), "big")
    B2 = (k2 * v2 + pow(G2048, b2, N2048)) % N2048
    A2_bytes, M1, K2 = gsa_compute(user, password, salt2,
                                  _pad_bytes(B2, 256),
                                  _pad_bytes(a2, 256))
    A2 = int.from_bytes(A2_bytes, "big")
    u2 = int.from_bytes(_sha256(A2_bytes + _pad_bytes(B2, 256)), "big")
    S2 = pow((A2 * pow(v2, u2, N2048)) % N2048, b2, N2048)
    assert K2 == _sha256(_pad_bytes(S2, 256))
    h_n2 = _sha256(_pad_bytes(N2048, 256))
    h_g2 = _sha256(_pad_bytes(G2048, 256))
    h_xor2 = bytes(p ^ q for p, q in zip(h_n2, h_g2))
    assert M1 == _sha256(h_xor2 + _sha256(user.encode("utf-8")) + salt2
                         + A2_bytes + _pad_bytes(B2, 256) + K2)
    print("PASS: GSA client/server dong y K + M1")
    print("sb_srp self-test: 2/2 passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
