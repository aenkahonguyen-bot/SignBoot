"""ChaCha20-Poly1305 AEAD (RFC 8439), pure Python stdlib only.

For signboot v5: TLS-PSK / CDTunnel payload protection. No external
dependencies, no `cryptography` library.

Exposes:
    chacha20_poly1305_encrypt(key, nonce, plaintext, aad=b"")
        -> bytes: ciphertext || 16-byte tag
    chacha20_poly1305_decrypt(key, nonce, ciphertext_and_tag, aad=b"")
        -> bytes: plaintext (raises ValueError on bad tag)
    chacha20_block(key, counter, nonce) -> 64-byte keystream block
    chacha20_xor(key, nonce, data, counter=1) -> bytes
    poly1305_mac(msg, key) -> 16-byte tag
"""
import struct
from hmac import compare_digest

_MASK = 0xFFFFFFFF


def _rotl32(v, n):
    return ((v << n) & _MASK) | (v >> (32 - n))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & _MASK; s[d] ^= s[a]; s[d] = _rotl32(s[d], 16)
    s[c] = (s[c] + s[d]) & _MASK; s[b] ^= s[c]; s[b] = _rotl32(s[b], 12)
    s[a] = (s[a] + s[b]) & _MASK; s[d] ^= s[a]; s[d] = _rotl32(s[d], 8)
    s[c] = (s[c] + s[d]) & _MASK; s[b] ^= s[c]; s[b] = _rotl32(s[b], 7)


def chacha20_block(key, counter, nonce):
    """One 64-byte ChaCha20 block (RFC 8439 section 2.3)."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    const = b"expand 32-byte k"
    state = list(struct.unpack("<4I", const))
    state += list(struct.unpack("<8I", key))
    state += [counter & _MASK]
    state += list(struct.unpack("<3I", nonce))
    working = state[:]
    for _ in range(10):  # 20 rounds = 10 double rounds
        _qr(working, 0, 4, 8, 12)
        _qr(working, 1, 5, 9, 13)
        _qr(working, 2, 6, 10, 14)
        _qr(working, 3, 7, 11, 15)
        _qr(working, 0, 5, 10, 15)
        _qr(working, 1, 6, 11, 12)
        _qr(working, 2, 7, 8, 13)
        _qr(working, 3, 4, 9, 14)
    out = [(w + s) & _MASK for w, s in zip(working, state)]
    return struct.pack("<16I", *out)


def chacha20_xor(key, nonce, data, counter=1):
    """ChaCha20 stream XOR (RFC 8439 section 2.4)."""
    out = bytearray()
    ctr = counter
    for off in range(0, len(data), 64):
        block = chacha20_block(key, ctr, nonce)
        ctr = (ctr + 1) & _MASK
        chunk = data[off:off + 64]
        out += bytes(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


# --- Poly1305 (RFC 8439 section 2.5) ---
_P = (1 << 130) - 5


def poly1305_mac(msg, key):
    """Poly1305 one-time MAC; key is 32 bytes (r || s)."""
    if len(key) != 32:
        raise ValueError("poly1305 key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for off in range(0, len(msg), 16):
        block = msg[off:off + 16]
        n = int.from_bytes(block, "little") + (1 << (8 * len(block)))
        acc = ((acc + n) * r) % _P
    acc = (acc + s) % (1 << 128)
    return acc.to_bytes(16, "little")


def _pad16(data):
    return b"\x00" * ((-len(data)) % 16)


def chacha20_poly1305_encrypt(key, nonce, plaintext, aad=b""):
    """AEAD encrypt (RFC 8439 section 2.8). Returns ciphertext || tag."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    otk = chacha20_block(key, 0, nonce)[:32]  # Poly1305 one-time key
    ciphertext = chacha20_xor(key, nonce, plaintext, counter=1)
    mac_data = (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
                + struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ciphertext)))
    tag = poly1305_mac(mac_data, otk)
    return ciphertext + tag


def chacha20_poly1305_decrypt(key, nonce, ciphertext_and_tag, aad=b""):
    """AEAD decrypt (RFC 8439 section 2.8). Raises ValueError on bad tag."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    if len(ciphertext_and_tag) < 16:
        raise ValueError("ciphertext too short (missing tag)")
    ciphertext, tag = ciphertext_and_tag[:-16], ciphertext_and_tag[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
                + struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ciphertext)))
    expected = poly1305_mac(mac_data, otk)
    if not compare_digest(expected, tag):
        raise ValueError("authentication failed: bad Poly1305 tag")
    return chacha20_xor(key, nonce, ciphertext, counter=1)


if __name__ == "__main__":
    # RFC 8439 Appendix A.5 test vector.
    key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = (b"Ladies and Gentlemen of the class of '99: If I could offer "
                 b"you only one tip for the future, sunscreen would be it.")
    exp_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63d"
        "bea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692d"
        "dbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4"
        "def08e4b7a9de576d26586cec64b6116")
    exp_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

    out = chacha20_poly1305_encrypt(key, nonce, plaintext, aad)
    assert out[:-16] == exp_ct, "A.5 ciphertext mismatch"
    assert out[-16:] == exp_tag, "A.5 tag mismatch"
    assert chacha20_poly1305_decrypt(key, nonce, out, aad) == plaintext, \
        "A.5 round-trip mismatch"
    # Bad-tag rejection.
    try:
        chacha20_poly1305_decrypt(key, nonce, out[:-1] + b"\x00", aad)
    except ValueError:
        pass
    else:
        raise AssertionError("bad tag was not rejected")
    # Empty plaintext / empty AAD round-trip.
    assert chacha20_poly1305_decrypt(
        key, nonce, chacha20_poly1305_encrypt(key, nonce, b"", b""), b"") == b""
    print("RFC 8439 A.5 self-test: PASS")
