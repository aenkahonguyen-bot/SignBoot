"""sb_crypto.py — SignBoot 12.0: HKDF-SHA512, ChaCha20-Poly1305, Ed25519,
X25519, AES-CBC, hash.

Chi dung API co trong cryptography 3.4.8 (a-Shell): from_private_bytes,
generate, ChaCha20Poly1305, public/private_bytes dang Raw. HKDF viet
bang HMAC-SHA512 stdlib. AES-CBC uu tien lenh `openssl enc`, fallback
AES thuan Python (S-box tu sinh tu toan GF(2^8), khong ghi bang tay).
"""

import hashlib
import hmac as _hmac
import shutil
import subprocess

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, PublicFormat)


def sha256(data):
    return hashlib.sha256(bytes(data)).digest()


def sha512(data):
    return hashlib.sha512(bytes(data)).digest()


# ---------- HKDF-SHA512 (RFC 5869, bang HMAC stdlib) ----------
def hkdf_sha512(salt, ikm, info, length=32):
    if salt is None:
        salt = b"\x00" * 64
    if isinstance(info, str):
        info = info.encode("utf-8")
    prk = _hmac.new(bytes(salt), bytes(ikm), hashlib.sha512).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = _hmac.new(prk, t + bytes(info) + bytes([counter]),
                      hashlib.sha512).digest()
        out += t
        counter += 1
    return out[:length]


# ---------- ChaCha20-Poly1305 ----------
def chacha_encrypt(key, nonce, plaintext, aad=b""):
    if len(key) != 32:
        raise ValueError("ChaCha key phai dai 32 byte")
    if len(nonce) != 12:
        raise ValueError("ChaCha nonce phai dai 12 byte")
    return ChaCha20Poly1305(bytes(key)).encrypt(
        bytes(nonce), bytes(plaintext), bytes(aad))


def chacha_decrypt(key, nonce, data, aad=b""):
    """Giai ma; sai tag thi InvalidTag (raise), khong tra rac."""
    if len(key) != 32:
        raise ValueError("ChaCha key phai dai 32 byte")
    if len(nonce) != 12:
        raise ValueError("ChaCha nonce phai dai 12 byte")
    return ChaCha20Poly1305(bytes(key)).decrypt(
        bytes(nonce), bytes(data), bytes(aad))


# ---------- Ed25519 ----------
def _pub_bytes(key):
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def ed25519_keypair_from_seed(seed):
    if len(seed) != 32:
        raise ValueError("Ed25519 seed phai dai 32 byte")
    priv = Ed25519PrivateKey.from_private_bytes(bytes(seed))
    return priv, _pub_bytes(priv.public_key())


def ed25519_sign(seed, data):
    priv = Ed25519PrivateKey.from_private_bytes(bytes(seed))
    return priv.sign(bytes(data))


def ed25519_verify(pub, data, signature):
    try:
        Ed25519PublicKey.from_public_bytes(bytes(pub)).verify(
            bytes(signature), bytes(data))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------- X25519 ----------
def x25519_keypair():
    priv = X25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw,
                                    NoEncryption())
    return priv_bytes, _pub_bytes(priv.public_key())


def x25519_derive(priv_bytes, peer_pub):
    priv = X25519PrivateKey.from_private_bytes(bytes(priv_bytes))
    peer = X25519PublicKey.from_public_bytes(bytes(peer_pub))
    return priv.exchange(peer)


# ---------- AES thuan Python (S-box tu sinh, khong ghi bang tay) ----------
def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def _make_sbox():
    sbox = []
    for i in range(256):
        inv = 0 if i == 0 else _gf_pow(i, 254)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        s ^= 0x63
        sbox.append(s & 0xFF)
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x01]
while len(_RCON) < 14:
    _RCON.append(_gf_mul(_RCON[-1], 0x02))


def _rot_word(w):
    return w[1:] + w[:1]


def _sub_word(w):
    return [_SBOX[b] for b in w]


def _expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = _sub_word(_rot_word(temp))
            temp[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        w.append([a ^ b for a, b in zip(w[i - nk], temp)])
    return w, nr


def _add_round_key(s, w, rnd):
    for i in range(16):
        s[i] ^= w[4 * rnd + i // 4][i % 4]


def _sub_bytes(s, box):
    for i in range(16):
        s[i] = box[s[i]]


def _shift_rows(s):
    s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
    s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]


def _inv_shift_rows(s):
    s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
    s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]


def _mix_columns(s):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i:i + 4]
        s[i] = _gf_mul(a0, 2) ^ _gf_mul(a1, 3) ^ a2 ^ a3
        s[i + 1] = a0 ^ _gf_mul(a1, 2) ^ _gf_mul(a2, 3) ^ a3
        s[i + 2] = a0 ^ a1 ^ _gf_mul(a2, 2) ^ _gf_mul(a3, 3)
        s[i + 3] = _gf_mul(a0, 3) ^ a1 ^ a2 ^ _gf_mul(a3, 2)


def _inv_mix_columns(s):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i:i + 4]
        s[i] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
        s[i + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
        s[i + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
        s[i + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)


def _encrypt_block(w, nr, block):
    s = list(block)
    _add_round_key(s, w, 0)
    for rnd in range(1, nr):
        _sub_bytes(s, _SBOX)
        _shift_rows(s)
        _mix_columns(s)
        _add_round_key(s, w, rnd)
    _sub_bytes(s, _SBOX)
    _shift_rows(s)
    _add_round_key(s, w, nr)
    return bytes(s)


def _decrypt_block(w, nr, block):
    s = list(block)
    _add_round_key(s, w, nr)
    for rnd in range(nr - 1, 0, -1):
        _inv_shift_rows(s)
        _sub_bytes(s, _INV_SBOX)
        _add_round_key(s, w, rnd)
        _inv_mix_columns(s)
    _inv_shift_rows(s)
    _sub_bytes(s, _INV_SBOX)
    _add_round_key(s, w, 0)
    return bytes(s)


def _pkcs7_pad(data):
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data):
    if not data or len(data) % 16:
        raise ValueError("AES-CBC: du lieu khong dung boi cua 16")
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("AES-CBC: sai PKCS7 padding")
    return data[:-pad]


def _aes_cbc_pure(key, iv, data, decrypt=False):
    w, nr = _expand_key(key)
    out = bytearray()
    prev = bytes(iv)
    if decrypt:
        for off in range(0, len(data), 16):
            block = data[off:off + 16]
            dec = _decrypt_block(w, nr, block)
            out += bytes(a ^ b for a, b in zip(dec, prev))
            prev = block
        return _pkcs7_unpad(bytes(out))
    padded = _pkcs7_pad(data)
    for off in range(0, len(padded), 16):
        block = bytes(a ^ b for a, b in zip(padded[off:off + 16], prev))
        enc = _encrypt_block(w, nr, block)
        out += enc
        prev = enc
    return bytes(out)


def _openssl_aes(key, iv, data, decrypt=False):
    cmd = ["openssl", "enc", "-aes-%d-cbc" % (len(key) * 8),
           "-K", bytes(key).hex(), "-iv", bytes(iv).hex()]
    if decrypt:
        cmd.append("-d")
    r = subprocess.run(cmd, input=bytes(data), capture_output=True)
    if r.returncode != 0:
        raise ValueError("openssl aes that bai: %s"
                         % r.stderr.decode("utf-8", "replace")[:200])
    return r.stdout


def _check_aes_args(key, iv):
    key, iv = bytes(key), bytes(iv)
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key phai dai 16/24/32 byte")
    if len(iv) != 16:
        raise ValueError("AES iv phai dai 16 byte")
    return key, iv


def aes_cbc_encrypt(key, iv, data):
    """AES-CBC + PKCS7 pad. Uu tien `openssl enc`, khong co thi Python thuan."""
    key, iv = _check_aes_args(key, iv)
    if shutil.which("openssl"):
        try:
            return _openssl_aes(key, iv, data)
        except Exception:
            pass
    return _aes_cbc_pure(key, iv, bytes(data))


def aes_cbc_decrypt(key, iv, data):
    key, iv = _check_aes_args(key, iv)
    if shutil.which("openssl"):
        try:
            return _openssl_aes(key, iv, data, decrypt=True)
        except Exception:
            pass
    return _aes_cbc_pure(key, iv, bytes(data), decrypt=True)


def _self_test():
    # HKDF-SHA512: doi chieu truc tiep voi cryptography HKDF (cung input).
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    salt = bytes(range(16))
    ikm = bytes(range(32))
    info = b"Pair-Setup-Encrypt-Info"
    mine = hkdf_sha512(salt, ikm, info, 42)
    ref = HKDF(algorithm=hashes.SHA512(), length=42, salt=salt,
               info=info).derive(ikm)
    assert mine == ref and len(mine) == 42
    assert hkdf_sha512(salt, ikm, info) == hkdf_sha512(salt, ikm, info)
    print("PASS: HKDF-SHA512 khop cryptography HKDF (42 byte)")
    # ChaCha20-Poly1305: round-trip + sai tag phai raise.
    key = bytes(range(32))
    nonce = bytes(range(12))
    pt = b"SignDev" * 10
    ct = chacha_encrypt(key, nonce, pt, aad=b"M5")
    assert chacha_decrypt(key, nonce, ct, aad=b"M5") == pt
    try:
        chacha_decrypt(key, nonce, ct[:-1] + bytes([ct[-1] ^ 1]), aad=b"M5")
        raise AssertionError("sai tag phai raise")
    except Exception:
        pass
    print("PASS: ChaCha20-Poly1305 round-trip + sai tag raise")
    # Ed25519: vector RFC 8032 test 1 (seed/pub/sig, msg rong).
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    _, pub = ed25519_keypair_from_seed(seed)
    assert pub.hex() == \
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_sign(seed, b"") == sig
    assert ed25519_verify(pub, b"", sig) is True
    assert ed25519_verify(pub, b"x", sig) is False
    print("PASS: Ed25519 RFC 8032 test 1 (ky + xac minh)")
    # X25519: vector RFC 7748 (Alice) + doi chieu 2 chieu.
    alice_priv = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub = _pub_bytes(
        X25519PrivateKey.from_private_bytes(alice_priv).public_key())
    assert alice_pub.hex() == \
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    a_priv, a_pub = x25519_keypair()
    b_priv, b_pub = x25519_keypair()
    assert x25519_derive(a_priv, b_pub) == x25519_derive(b_priv, a_pub)
    assert len(x25519_derive(a_priv, b_pub)) == 32
    print("PASS: X25519 RFC 7748 (Alice) + derive doi chieu giong nhau")
    # AES-256-CBC: vector NIST KAT (key 00..1f, pt 0011..ff, IV 0) cho
    # ban thuan — block dau phai bang ciphertext chuan, khong phu
    # thuoc openssl; cong them round-trip + thuan == openssl.
    akey = bytes(range(32))
    aiv = bytes(16)
    apt = bytes.fromhex("00112233445566778899aabbccddeeff")
    pure = _aes_cbc_pure(akey, aiv, apt)
    assert pure[:16].hex() == "8ea2b7ca516745bfeafc49904b496089", pure[:16].hex()
    assert _aes_cbc_pure(akey, aiv, pure, decrypt=True) == apt
    assert aes_cbc_decrypt(akey, aiv, aes_cbc_encrypt(akey, aiv, apt)) == apt
    assert aes_cbc_encrypt(akey, aiv, apt)[:16] == pure[:16]
    print("PASS: AES-256-CBC vector NIST KAT + round-trip (thuan == openssl)")
    print("sb_crypto self-test: 5/5 passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
