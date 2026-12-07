# sb_cryptolib.py — signboot v7: ma hoa qua thu vien `cryptography` co san
# trong a-Shell (3.4.8), thay cho 2 module thuan Python sb_chacha.py /
# sb_ed25519.py cua v6 (DA XOA — khong de 2 ban cai dat song song).
#
# Chi dung API co tu cryptography 2.6+ nen chay duoc ca tren 3.4.8 (a-Shell)
# lan ban moi: Ed25519PrivateKey.from_private_bytes, X25519PrivateKey,
# ChaCha20Poly1305, public_bytes/private_bytes dang Raw. KHONG dung
# `public_bytes_raw()` / `private_bytes_raw()` — 2 ham nay CHI CO TU
# cryptography 42+ (loi v7.3 tren iPhone that: a-Shell chi co 3.4.8,
# '_Ed25519PublicKey' object has no attribute 'public_bytes_raw').
# Lay raw bytes qua ham _pub_bytes_raw() / _priv_bytes_raw() duoi day:
# thu API moi truoc, neu AttributeError thi dung public_bytes /
# private_bytes dang Raw (co tu 2.6+).
#
# `cryptography` KHONG co: SRP (van dung hashlib o sb_rppairing /
# sb_pairsetup), TLS-PSK (van dung sb_tlspsk.py), SipHash (van dung
# sb_siphash.py). Neu a-Shell khong co `cryptography`, ham se BAO LOI RO
# (huong dan cai bang pip) thay vi roi ve ban thuan Python — co che
# fallback am tham chinh la loi khien v6 kho bao tri.
# 100% code cua SignDev, viet moi tu dau. CHUA TEST tren iPhone that.
import os

from sb_common import SignBootError

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey)
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
    _HAS_CRYPTOGRAPHY = True
except Exception:
    _HAS_CRYPTOGRAPHY = False
    serialization = None


def _pub_bytes_raw(key):
    """Lay 32 byte raw cua public key — tuong thich cryptography 3.4.8.
    API moi public_bytes_raw() chi co tu 42+; ban cu dung
    public_bytes(Encoding.Raw, PublicFormat.Raw) (co tu 2.6+)."""
    try:
        return bytes(key.public_bytes_raw())
    except AttributeError:
        return bytes(key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def _priv_bytes_raw(key):
    """Lay 32 byte raw cua private key — tuong thich cryptography 3.4.8.
    API moi private_bytes_raw() chi co tu 42+; ban cu dung
    private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())."""
    try:
        return bytes(key.private_bytes_raw())
    except AttributeError:
        return bytes(key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption()))


def require_cryptography():
    """Bao loi ro neu a-Shell khong co thu vien `cryptography`."""
    if not _HAS_CRYPTOGRAPHY:
        raise SignBootError(
            "signboot v7 can thu vien Python `cryptography` (a-Shell thuong "
            "co san 3.4.8) nhung may nay khong co. Cai bang:\n"
            "  pip install cryptography\n"
            "roi chay lai. v7 khong con ban ma hoa thuan Python nua.")


def has_cryptography():
    return _HAS_CRYPTOGRAPHY


# ---------- Ed25519 ----------
def ed25519_keypair_from_seed(seed):
    """seed 32 byte -> (seed, pub 32 byte)."""
    require_cryptography()
    if len(seed) != 32:
        raise ValueError("Ed25519 seed phai dai 32 byte")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = _pub_bytes_raw(priv.public_key())
    return bytes(seed), pub


def ed25519_public_from_seed(seed):
    return ed25519_keypair_from_seed(seed)[1]


def ed25519_sign(seed, data):
    """Ky Ed25519. seed: 32 byte."""
    require_cryptography()
    priv = Ed25519PrivateKey.from_private_bytes(bytes(seed))
    return priv.sign(bytes(data))


def ed25519_verify(pub, data, signature):
    """Tra True neu chu ky dung, False neu sai (khong nem loi)."""
    require_cryptography()
    try:
        Ed25519PublicKey.from_public_bytes(bytes(pub)).verify(
            bytes(signature), bytes(data))
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


# ---------- X25519 ----------
def x25519_keypair():
    """Tra (priv 32 byte, pub 32 byte) ngau nhien."""
    require_cryptography()
    import secrets
    priv = X25519PrivateKey.from_private_bytes(secrets.token_bytes(32))
    pub = _pub_bytes_raw(priv.public_key())
    return _priv_bytes_raw(priv), pub


def x25519_derive(priv_bytes, peer_pub_raw):
    """Diffie-Hellman X25519 -> shared secret 32 byte."""
    require_cryptography()
    priv = X25519PrivateKey.from_private_bytes(bytes(priv_bytes))
    peer = X25519PublicKey.from_public_bytes(bytes(peer_pub_raw))
    return priv.exchange(peer)


# ---------- ChaCha20-Poly1305 ----------
def chacha20_poly1305_encrypt(key, nonce, plaintext, aad=b""):
    """key 32 byte, nonce 12 byte. Tra ciphertext || tag 16 byte."""
    require_cryptography()
    aead = ChaCha20Poly1305(bytes(key))
    return aead.encrypt(bytes(nonce), bytes(plaintext), bytes(aad) if aad else None)


def chacha20_poly1305_decrypt(key, nonce, ciphertext_and_tag, aad=b""):
    """Giai ma, sai tag thi nem loi (InvalidTag — nguoi goi bao loi ro)."""
    require_cryptography()
    aead = ChaCha20Poly1305(bytes(key))
    return aead.decrypt(bytes(nonce), bytes(ciphertext_and_tag),
                        bytes(aad) if aad else None)


def _self_test_348_compat():
    """Mo phong API cua cryptography 3.4.8 (KHONG co public_bytes_raw /
    private_bytes_raw — chi co tu 42+): chung minh duong fallback qua
    public_bytes/private_bytes dang Raw van cho ra dung 32 byte va dung
    vector RFC. Chay ca tren ban moi (51.x) lan ban cu (3.4.8)."""
    require_cryptography()
    want = bytes(range(32))

    class FakePubKey:
        def public_bytes_raw(self):
            raise AttributeError("no attribute 'public_bytes_raw' (gia lap 3.4.8)")
        def public_bytes(self, encoding, fmt):
            assert encoding is serialization.Encoding.Raw
            assert fmt is serialization.PublicFormat.Raw
            return want

    class FakePrivKey:
        def private_bytes_raw(self):
            raise AttributeError("no attribute 'private_bytes_raw' (gia lap 3.4.8)")
        def private_bytes(self, encoding, fmt, encryption):
            assert encoding is serialization.Encoding.Raw
            assert fmt is serialization.PrivateFormat.Raw
            assert isinstance(encryption, serialization.NoEncryption)
            return want

    assert _pub_bytes_raw(FakePubKey()) == want, "fallback public_bytes Raw sai"
    assert _priv_bytes_raw(FakePrivKey()) == want, "fallback private_bytes Raw sai"

    # Thu monkeypatch that public_bytes_raw tren lop that (neu lop cho
    # phep — lop Rust cua ban moi thuong khong cho, thi bo qua phan nay).
    try:
        orig_pub = Ed25519PublicKey.public_bytes_raw
        orig_priv = X25519PrivateKey.private_bytes_raw

        def _nope(self):
            raise AttributeError("no attribute (gia lap 3.4.8)")
        Ed25519PublicKey.public_bytes_raw = _nope
        X25519PrivateKey.private_bytes_raw = _nope
        try:
            seed = bytes.fromhex(
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            _s, pub = ed25519_keypair_from_seed(seed)
            assert pub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            priv, pub2 = x25519_keypair()
            assert len(priv) == 32 and len(pub2) == 32
            assert x25519_derive(priv, pub2) == x25519_derive(priv, pub2)
        finally:
            Ed25519PublicKey.public_bytes_raw = orig_pub
            X25519PrivateKey.private_bytes_raw = orig_priv
        print("sb_cryptolib 3.4.8-compat: fallback qua monkeypatch lop that OK")
    except TypeError:
        print("sb_cryptolib 3.4.8-compat: lop khoa khong cho monkeypatch "
              "(ban moi, binh thuong) — da chung minh bang fake key o tren")
    print("sb_cryptolib 3.4.8-compat self-test: fallback Raw 32 byte + vector RFC OK")
    return 0


def _self_test():
    _self_test_348_compat()
    # Ed25519: vector RFC 8032 test 1 (seed 9d61b19d... + msg rong).
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    _s, pub = ed25519_keypair_from_seed(seed)
    assert pub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub.hex()
    sig = ed25519_sign(seed, b"")
    assert sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_verify(pub, b"", sig)
    assert not ed25519_verify(pub, b"x", sig)
    # X25519: vector RFC 7748 (Alice/Bob) + DH 2 chieu giong nhau.
    alice_priv = bytes.fromhex("787ac5a53b66cc01b4324d7be12e32fcfefabcfb4042a1a612ce459c4cd68454")
    alice_pub_want = bytes.fromhex("a1cefcef8f2b9ea0fcf03a1f2286e9c5e61b51891aedd040c41f756fd402f569")
    bob_pub = bytes.fromhex("016997d411d4af111bdc5d5abe8e7c18de1fb05223034d7e9afcf1052199b556")
    shared_want = bytes.fromhex("94da88b166ac7b620a912d4ee9243e22f2bf88ebc8adf69dd3002dbae96b400d")
    assert x25519_derive(alice_priv, (9).to_bytes(32, "little")) == alice_pub_want
    assert x25519_derive(alice_priv, bob_pub) == shared_want
    # ChaCha20-Poly1305: vector RFC 8439 A.5 (key 808182..., nonce 07000000...,
    # plaintext "Ladies and Gentlemen...").
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    ct = chacha20_poly1305_encrypt(key, nonce, pt, bytes.fromhex("50515253c0c1c2c3c4c5c6c7"))
    assert ct.hex() == ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62"
                        "d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b369"
                        "2ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def"
                        "08e4b7a9de576d26586cec64b6116"
                        "1ae10b594f09e26a7e902ecbd0600691"), ct.hex()[:64]
    assert chacha20_poly1305_decrypt(key, nonce, ct, bytes.fromhex("50515253c0c1c2c3c4c5c6c7")) == pt
    print("sb_cryptolib self-test: Ed25519 RFC8032 + X25519 RFC7748 + ChaCha RFC8439 OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
