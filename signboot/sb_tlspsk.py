"""sb_tlspsk -- minimal TLS 1.2 PSK client (signboot v5 part).

Cipher suite: TLS_PSK_WITH_AES_256_CBC_SHA384 (0x00AF), RFC 4279 / RFC 5246.
Pure Python stdlib only. AES-256-CBC goes through the `openssl` CLI when it
is available (checked at import); otherwise a compact pure-Python AES-256
implementation in this same module is used. HMAC-SHA384 / PRF via hashlib.

Usage:
    layer = tls_psk_connect(sock, psk, psk_identity, server_name="example.com")
    layer.send(b"GET / HTTP/1.0\r\n\r\n")
    data = layer.recv()

Every step that cannot be done reliably raises SignBootError naming the
exact step. There is no fake success: if the handshake cannot complete,
tls_psk_connect raises instead of returning a stream.

NOT tested against a real iOS RSD / lockdownd peer yet. The handshake logic
follows the RFCs, but a real server may reject the ClientHello (e.g. it may
require extensions this minimal client does not send) -- that failure will
surface as a SignBootError from the step that sees it.
"""

import hashlib
import hmac
import os
import shutil
import struct
import subprocess

__all__ = ["SignBootError", "tls_psk_connect", "TLSRecordLayer", "prf_sha384"]


class SignBootError(Exception):
    """Raised by any step of the TLS-PSK handshake/record layer that fails."""


# ---------------------------------------------------------------- constants
TLS_VERSION = b"\x03\x03"          # TLS 1.2
PSK_SUITE = 0x00AF                 # TLS_PSK_WITH_AES_256_CBC_SHA384
MAC_LEN = 48                       # HMAC-SHA384
ENC_KEY_LEN = 32                   # AES-256
IV_LEN = 16
VERIFY_DATA_LEN = 12
MASTER_SECRET_LEN = 48

_RT_CHANGE_CIPHER_SPEC = 20
_RT_ALERT = 21
_RT_HANDSHAKE = 22
_RT_APP_DATA = 23

_HS_HELLO_REQUEST = 0
_HS_CLIENT_HELLO = 1
_HS_SERVER_HELLO = 2
_HS_CERTIFICATE = 11
_HS_SERVER_KEY_EXCHANGE = 12
_HS_CERTIFICATE_REQUEST = 13
_HS_SERVER_HELLO_DONE = 14
_HS_CLIENT_KEY_EXCHANGE = 16
_HS_FINISHED = 20


# ------------------------------------------------------------------- PRF
def _p_hash(secret, seed, length):
    """P_hash with HMAC-SHA384 (RFC 5246 section 5)."""
    out = b""
    a = hmac.new(secret, seed, hashlib.sha384).digest()
    while len(out) < length:
        out += hmac.new(secret, a + seed, hashlib.sha384).digest()
        a = hmac.new(secret, a, hashlib.sha384).digest()
    return out[:length]


def prf_sha384(secret, label, seed, length):
    """TLS PRF (SHA-384 only, TLS 1.2) -> `length` bytes."""
    if length <= 0:
        raise SignBootError("PRF: requested length must be > 0")
    return _p_hash(secret, label + seed, length)


# ------------------------------------------------- AES-256 (openssl CLI)
_OPENSSL = shutil.which("openssl")


def _openssl_cbc(key, iv, data, decrypt=False):
    """AES-256-CBC via `openssl enc`; returns bytes or None on any failure."""
    if _OPENSSL is None or len(data) % 16 != 0:
        return None
    cmd = [_OPENSSL, "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex(),
           "-nopad"]
    if decrypt:
        cmd.append("-d")
    try:
        proc = subprocess.run(cmd, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=15)
    except Exception:
        return None
    if proc.returncode != 0 or len(proc.stdout) != len(data):
        return None
    return proc.stdout


# ------------------------------------------- AES-256 (pure-Python fallback)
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


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _make_sboxes():
    sbox = [0] * 256
    inv = [0] * 256
    for i in range(256):
        inv_i = 0 if i == 0 else _gf_pow(i, 254)
        s = inv_i ^ _rotl8(inv_i, 1) ^ _rotl8(inv_i, 2) ^ _rotl8(inv_i, 3) \
            ^ _rotl8(inv_i, 4) ^ 0x63
        sbox[i] = s
        inv[s] = i
    return sbox, inv


_SBOX, _INV_SBOX = _make_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C,
         0xD8, 0xAB, 0x4D]


def _expand_key(key):
    if len(key) != 32:
        raise SignBootError("AES-256: key must be 32 bytes")
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 8 - 1], _SBOX[t[2]],
                 _SBOX[t[3]], _SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return w


def _add_rk(state, w, rnd):
    for c in range(4):
        for r in range(4):
            state[r + 4 * c] ^= w[rnd * 4 + c][r]


def _sub(state, box):
    for i in range(16):
        state[i] = box[state[i]]


def _shift_rows(state, inv=False):
    old = list(state)
    for r in range(4):
        for c in range(4):
            src = (c + (-r if inv else r)) % 4
            state[r + 4 * c] = old[r + 4 * src]


def _mix_col(state, inv=False):
    for c in range(4):
        a = state[4 * c:4 * c + 4]
        if not inv:
            state[4 * c + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
            state[4 * c + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
            state[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
            state[4 * c + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
        else:
            state[4 * c + 0] = _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) \
                ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9)
            state[4 * c + 1] = _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) \
                ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13)
            state[4 * c + 2] = _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) \
                ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11)
            state[4 * c + 3] = _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) \
                ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14)


def _aes256_block(key, block, decrypt=False):
    if len(block) != 16:
        raise SignBootError("AES-256: block must be 16 bytes")
    w = _expand_key(key)
    state = [block[4 * c + r] for c in range(4) for r in range(4)]
    # state is column-major: state[r + 4*c]; build it directly:
    state = [0] * 16
    for c in range(4):
        for r in range(4):
            state[r + 4 * c] = block[4 * c + r]
    if not decrypt:
        _add_rk(state, w, 0)
        for rnd in range(1, 14):
            _sub(state, _SBOX)
            _shift_rows(state)
            _mix_col(state)
            _add_rk(state, w, rnd)
        _sub(state, _SBOX)
        _shift_rows(state)
        _add_rk(state, w, 14)
    else:
        _add_rk(state, w, 14)
        for rnd in range(13, 0, -1):
            _shift_rows(state, inv=True)
            _sub(state, _INV_SBOX)
            _add_rk(state, w, rnd)
            _mix_col(state, inv=True)
        _shift_rows(state, inv=True)
        _sub(state, _INV_SBOX)
        _add_rk(state, w, 0)
    out = bytearray(16)
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = state[r + 4 * c]
    return bytes(out)


def _aes_cbc_encrypt(key, iv, data):
    if len(data) % 16 != 0:
        raise SignBootError("AES-CBC encrypt: data length not a multiple of 16")
    out = _openssl_cbc(key, iv, data, decrypt=False)
    if out is not None:
        return out
    res = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _aes256_block(key, block)
        res += prev
    return bytes(res)


def _aes_cbc_decrypt(key, iv, data):
    if len(data) % 16 != 0:
        raise SignBootError("AES-CBC decrypt: data length not a multiple of 16")
    out = _openssl_cbc(key, iv, data, decrypt=True)
    if out is not None:
        return out
    res = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        res += bytes(a ^ b for a, b in zip(_aes256_block(key, block, True), prev))
        prev = block
    return bytes(res)


# ------------------------------------------------------------ record layer
def _hs_msg(msg_type, body):
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


class TLSRecordLayer:
    """TLS 1.2 record layer; after tls_psk_connect() use send()/recv()."""

    def __init__(self, sock):
        self.sock = sock
        self._send_seq = 0
        self._recv_seq = 0
        self._send_encrypted = False
        self._recv_encrypted = False
        self._write_mac = self._write_key = None
        self._read_mac = self._read_key = None
        self._hs_buf = bytearray()   # buffered handshake bytes
        self._app_buf = bytearray()  # buffered application data
        self._closed = False

    # -- low-level socket -------------------------------------------------
    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except TimeoutError:
                # v8.1: het thoi gian phai DUOC NHAN DIEN la het thoi
                # gian (de CDTunnel thu lai SYN) — khong boc no thanh
                # SignBootError chung chung.
                raise
            except OSError as exc:
                raise SignBootError(
                    "record layer: socket recv failed: %s" % exc) from exc
            if not chunk:
                raise SignBootError(
                    "record layer: connection closed by peer "
                    "(wanted %d more bytes)" % (n - len(buf)))
            buf += chunk
        return bytes(buf)

    def _send_all(self, data):
        try:
            self.sock.sendall(data)
        except OSError as exc:
            raise SignBootError("record layer: socket send failed: %s" % exc) \
                from exc

    # -- record encrypt / decrypt -----------------------------------------
    def _mac(self, key, seq, rtype, fragment):
        hdr = struct.pack(">QBH", seq, rtype, len(fragment))[:8] \
            + bytes([rtype]) + TLS_VERSION + struct.pack(">H", len(fragment))
        # seq(8) + type(1) + version(2) + length(2) + fragment
        return hmac.new(key, struct.pack(">Q", seq) + bytes([rtype])
                        + TLS_VERSION + struct.pack(">H", len(fragment))
                        + fragment, hashlib.sha384).digest()

    def _encrypt_record(self, rtype, fragment):
        if not self._send_encrypted:
            return bytes([rtype]) + TLS_VERSION \
                + struct.pack(">H", len(fragment)) + fragment
        mac = self._mac(self._write_mac, self._send_seq, rtype, fragment)
        plain = fragment + mac
        pad_len = 15 - (len(plain) % 16)
        plain += bytes([pad_len]) * (pad_len + 1)
        explicit_iv = os.urandom(IV_LEN)
        cipher = _aes_cbc_encrypt(self._write_key, explicit_iv, plain)
        payload = explicit_iv + cipher
        self._send_seq += 1
        return bytes([rtype]) + TLS_VERSION \
            + struct.pack(">H", len(payload)) + payload

    def _decrypt_record(self, rtype, payload):
        if not self._recv_encrypted:
            return payload
        if len(payload) < IV_LEN + 16 or (len(payload) - IV_LEN) % 16 != 0:
            raise SignBootError(
                "record layer: encrypted record has bad length %d"
                % len(payload))
        plain = _aes_cbc_decrypt(self._read_key, payload[:IV_LEN],
                                 payload[IV_LEN:])
        if len(plain) < MAC_LEN + 1:
            raise SignBootError("record layer: decrypted record too short")
        pad_len = plain[-1]
        if pad_len + 1 > len(plain) - MAC_LEN or pad_len > 255:
            raise SignBootError("record layer: bad CBC padding")
        if plain[-(pad_len + 1):] != bytes([pad_len]) * (pad_len + 1):
            raise SignBootError("record layer: bad CBC padding bytes")
        body = plain[:-(pad_len + 1)]
        fragment, recv_mac = body[:-MAC_LEN], body[-MAC_LEN:]
        expect = self._mac(self._read_mac, self._recv_seq, rtype, fragment)
        if not hmac.compare_digest(expect, recv_mac):
            raise SignBootError("record layer: HMAC-SHA384 verification failed")
        self._recv_seq += 1
        return fragment

    def _read_record(self):
        hdr = self._recv_exact(5)
        rtype, ver, length = hdr[0], hdr[1:3], struct.unpack(">H", hdr[3:5])[0]
        # v8.1: chap nhan ca 0x0301/0x0302 o header record (mot so
        # server gui version cu o record dau tien du van noi TLS 1.2);
        # chi bao loi neu khong phai 0x0301-0x0303.
        if ver not in (b"\x03\x01", b"\x03\x02", TLS_VERSION):
            raise SignBootError(
                "record layer: unexpected record version %s" % ver.hex())
        if length > 18432:
            raise SignBootError(
                "record layer: record length %d exceeds limit" % length)
        payload = self._recv_exact(length)
        return rtype, self._decrypt_record(rtype, payload)

    # -- handshake helpers --------------------------------------------------
    def _send_handshake(self, msg_type, body):
        self._send_all(self._encrypt_record(_RT_HANDSHAKE,
                                            _hs_msg(msg_type, body)))

    def read_handshake_msg(self):
        """Return (msg_type, body) for the next handshake message."""
        while True:
            if len(self._hs_buf) >= 4:
                body_len = int.from_bytes(self._hs_buf[1:4], "big")
                if len(self._hs_buf) >= 4 + body_len:
                    mtype = self._hs_buf[0]
                    body = bytes(self._hs_buf[4:4 + body_len])
                    del self._hs_buf[:4 + body_len]
                    return mtype, body
            rtype, payload = self._read_record()
            if rtype == _RT_ALERT:
                raise SignBootError(
                    "handshake: server sent alert %s" % payload.hex())
            if rtype != _RT_HANDSHAKE:
                raise SignBootError(
                    "handshake: expected handshake record, got type %d"
                    % rtype)
            self._hs_buf += payload

    def _install_keys(self, write_mac, write_key, read_mac, read_key):
        self._write_mac, self._write_key = write_mac, write_key
        self._read_mac, self._read_key = read_mac, read_key

    # -- application data ---------------------------------------------------
    def send(self, data):
        """Send application data (bytes)."""
        if self._closed:
            raise SignBootError("send: connection already closed")
        if not isinstance(data, (bytes, bytearray)):
            raise SignBootError("send: data must be bytes")
        data = bytes(data)
        for i in range(0, len(data) or 1, 16384):
            chunk = data[i:i + 16384]
            self._send_all(self._encrypt_record(_RT_APP_DATA, chunk))
            if not data:
                break

    def recv(self):
        """Return the next chunk of application data (b'' on close_notify)."""
        if self._app_buf:
            out = bytes(self._app_buf)
            self._app_buf.clear()
            return out
        while True:
            rtype, payload = self._read_record()
            if rtype == _RT_APP_DATA:
                return payload
            if rtype == _RT_ALERT:
                if len(payload) >= 2 and payload[0] == 1 \
                        and payload[1] == 0:  # warning, close_notify
                    self._closed = True
                    return b""
                raise SignBootError(
                    "recv: server sent fatal alert %s" % payload.hex())
            if rtype == _RT_HANDSHAKE:
                # Post-handshake HelloRequest / renegotiation: not supported.
                raise SignBootError(
                    "recv: unexpected post-handshake handshake record")
            raise SignBootError("recv: unexpected record type %d" % rtype)


# ------------------------------------------------------- ClientHello build
def build_client_hello(client_random, server_name=None):
    """Return (handshake_message_bytes, body) for the ClientHello."""
    if len(client_random) != 32:
        raise SignBootError("ClientHello: client_random must be 32 bytes")
    body = bytearray()
    body += TLS_VERSION
    body += client_random
    body += b"\x00"                                  # session id length 0
    body += struct.pack(">H", 2) + struct.pack(">H", PSK_SUITE)
    body += b"\x01\x00"                              # compression: null only
    exts = bytearray()
    if server_name:
        name = server_name.encode("idna") if isinstance(server_name, str) \
            else server_name
        host = b"\x00" + struct.pack(">H", len(name)) + name
        sni = struct.pack(">H", len(host)) + host
        exts += struct.pack(">HH", 0, len(sni)) + sni
    body += struct.pack(">H", len(exts)) + exts
    return _hs_msg(_HS_CLIENT_HELLO, bytes(body)), bytes(body)


def parse_server_hello(body):
    """Parse a ServerHello body -> dict; raises SignBootError on mismatch."""
    if len(body) < 38:
        raise SignBootError("ServerHello: body too short (%d bytes)"
                            % len(body))
    if body[0:2] != TLS_VERSION:
        raise SignBootError("ServerHello: server chose version %s, not TLS 1.2"
                            % body[0:2].hex())
    server_random = body[2:34]
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 3 > len(body):
        raise SignBootError("ServerHello: truncated after session id")
    suite = struct.unpack(">H", body[pos:pos + 2])[0]
    if suite != PSK_SUITE:
        raise SignBootError(
            "ServerHello: server chose cipher suite 0x%04x, not "
            "TLS_PSK_WITH_AES_256_CBC_SHA384 (0x00af)" % suite)
    if body[pos + 2] != 0:
        raise SignBootError("ServerHello: server chose non-null compression")
    return {"server_random": server_random, "cipher_suite": suite}


# ------------------------------------------------------------- key schedule
def derive_psk_keys(psk, client_random, server_random):
    """RFC 4279 section 2 premaster + RFC 5246 key expansion (SHA-384).

    Returns dict with master_secret and the six key-block pieces.

    v8.1 — SUA LOI NANG (premasters sai): RFC 4279 muc 2 quy dinh
    premaster = len(other_secret) || other_secret || len(psk) || psk,
    trong do other_secret (khi chi dung PSK, khong DH) LA CHUOI 0 DAI
    BANG PSK (32 byte), khong phai chuoi rong. Code cu gui len=0 +
    0 byte + len(psk) + psk (36 byte thay vi 68 byte) nen master
    secret tinh sai — server RSD se bao Finished verify_data khong
    khop va dong handshake. Go crypto/tls (ma phia server dung) tinh
    dung theo RFC nen chi co phia nay sai.
    """
    if not psk:
        raise SignBootError("key schedule: PSK must not be empty")
    premaster = (struct.pack(">H", len(psk)) + b"\x00" * len(psk)
                 + struct.pack(">H", len(psk)) + psk)
    master = prf_sha384(premaster, b"master secret",
                        client_random + server_random, MASTER_SECRET_LEN)
    key_block = prf_sha384(master, b"key expansion",
                           server_random + client_random,
                           2 * MAC_LEN + 2 * ENC_KEY_LEN + 2 * IV_LEN)
    off = 0
    keys = {"master_secret": master}
    for name, size in (("client_mac_key", MAC_LEN),
                       ("server_mac_key", MAC_LEN),
                       ("client_enc_key", ENC_KEY_LEN),
                       ("server_enc_key", ENC_KEY_LEN),
                       ("client_iv", IV_LEN),
                       ("server_iv", IV_LEN)):
        keys[name] = key_block[off:off + size]
        off += size
    return keys


def _finished_verify_data(master, transcript, label):
    digest = hashlib.sha384(transcript).digest()
    return prf_sha384(master, label, digest, VERIFY_DATA_LEN)


# ------------------------------------------------------------------- connect
def tls_psk_connect(sock, psk, psk_identity, server_name=None):
    """TLS 1.2 PSK handshake over an already-connected socket.

    psk: bytes, psk_identity: str/bytes. Returns a TLSRecordLayer whose
    send()/recv() carry application data. Raises SignBootError (naming the
    exact step) if the handshake cannot complete -- never a fake stream.
    """
    if isinstance(psk_identity, str):
        psk_identity = psk_identity.encode()
    if not psk_identity:
        raise SignBootError("ClientKeyExchange: PSK identity must not be empty")
    layer = TLSRecordLayer(sock)
    transcript = bytearray()

    # 1. ClientHello
    client_random = os.urandom(32)
    hello_msg, _ = build_client_hello(client_random, server_name)
    transcript += hello_msg
    layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, hello_msg))

    # 2. ServerHello ... ServerHelloDone (Certificate tolerated / skipped)
    server_random = None
    while True:
        mtype, body = layer.read_handshake_msg()
        transcript += _hs_msg(mtype, body)
        if mtype == _HS_SERVER_HELLO:
            server_random = parse_server_hello(body)["server_random"]
        elif mtype in (_HS_CERTIFICATE, _HS_SERVER_KEY_EXCHANGE):
            continue  # PSK servers may send none; tolerate if they do
        elif mtype == _HS_SERVER_HELLO_DONE:
            break
        elif mtype == _HS_HELLO_REQUEST:
            raise SignBootError(
                "handshake: server sent HelloRequest instead of ServerHello")
        else:
            raise SignBootError(
                "handshake: unexpected handshake message type %d" % mtype)
    if server_random is None:
        raise SignBootError("handshake: no ServerHello received before "
                            "ServerHelloDone")

    # 3. Key schedule (RFC 4279 section 2 premaster, SHA-384 PRF)
    keys = derive_psk_keys(psk, client_random, server_random)
    layer._install_keys(keys["client_mac_key"], keys["client_enc_key"],
                        keys["server_mac_key"], keys["server_enc_key"])

    # 4. ClientKeyExchange with the PSK identity
    cke_body = struct.pack(">H", len(psk_identity)) + psk_identity
    cke_msg = _hs_msg(_HS_CLIENT_KEY_EXCHANGE, cke_body)
    transcript += cke_msg
    layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, cke_msg))

    # 5. ChangeCipherSpec, then Finished (encrypted)
    layer._send_all(bytes([_RT_CHANGE_CIPHER_SPEC]) + TLS_VERSION
                    + struct.pack(">H", 1) + b"\x01")
    layer._send_encrypted = True
    fin = _finished_verify_data(keys["master_secret"], bytes(transcript),
                                b"client finished")
    fin_msg = _hs_msg(_HS_FINISHED, fin)
    transcript += fin_msg
    layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, fin_msg))

    # 6. Server ChangeCipherSpec
    rtype, payload = layer._read_record()
    if rtype != _RT_CHANGE_CIPHER_SPEC or payload != b"\x01":
        raise SignBootError(
            "handshake: expected server ChangeCipherSpec, got record "
            "type %d payload %s" % (rtype, payload.hex()))
    layer._recv_encrypted = True

    # 7. Server Finished -- verify
    mtype, body = layer.read_handshake_msg()
    if mtype != _HS_FINISHED:
        raise SignBootError(
            "handshake: expected server Finished, got handshake type %d"
            % mtype)
    expect = _finished_verify_data(keys["master_secret"], bytes(transcript),
                                   b"server finished")
    if not hmac.compare_digest(expect, body):
        raise SignBootError("handshake: server Finished verify_data mismatch")
    return layer


# ---------------------------------------------------------------- self-test
def _self_test():
    import socket as _socket
    ok = []

    # AES-256 known vector (FIPS-197): key 00..1f, pt 0011..ff.
    key = bytes(range(32))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    want = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    got = _aes256_block(key, pt)
    assert got == want, "pure-Python AES-256 block mismatch: %s" % got.hex()
    assert _aes256_block(key, got, decrypt=True) == pt
    ok.append("AES-256 pure-Python block vector OK")
    cbc = _aes_cbc_encrypt(key, bytes(16), pt * 2)
    assert _aes_cbc_decrypt(key, bytes(16), cbc) == pt * 2
    ok.append("AES-256-CBC round-trip OK (openssl=%s)"
              % ("yes" if _OPENSSL else "no"))

    # PRF: deterministic, correct lengths.
    prf = prf_sha384(b"secret", b"label", b"seed", 48)
    assert len(prf) == 48 and prf == prf_sha384(b"secret", b"label", b"seed", 48)
    assert len(prf_sha384(b"s", b"l", b"seed", 192)) == 192
    ok.append("PRF-SHA384 length/determinism OK")

    # ClientHello build -> parse round-trip.
    rnd = bytes(range(32))
    msg, _ = build_client_hello(rnd, server_name="localhost")
    assert msg[0] == _HS_CLIENT_HELLO
    body_len = int.from_bytes(msg[1:4], "big")
    assert body_len == len(msg) - 4
    assert msg[6:38] == rnd and msg[41:43] == struct.pack(">H", PSK_SUITE)
    assert b"localhost" in msg
    ok.append("ClientHello build/parse round-trip OK")

    # Key schedule lengths + premaster shape.
    keys = derive_psk_keys(b"test-psk", bytes(32), bytes([1]) * 32)
    assert len(keys["master_secret"]) == 48
    assert len(keys["client_mac_key"]) == 48
    assert len(keys["client_enc_key"]) == 32
    assert len(keys["client_iv"]) == 16
    ok.append("PSK key schedule lengths OK")

    # v8.1 — premaster RFC 4279 muc 2: len(psk)||0*len(psk)||len(psk)||psk.
    # Tinh master secret doc lap tu premaster dung chuan roi so voi
    # derive_psk_keys (code cu dung other_secret rong -> sai master).
    psk32 = b"test-psk-32-bytes-long-0123456789"
    pre = (struct.pack(">H", len(psk32)) + b"\x00" * len(psk32)
           + struct.pack(">H", len(psk32)) + psk32)
    assert len(pre) == 2 * len(psk32) + 4, len(pre)
    want_master = prf_sha384(pre, b"master secret",
                             bytes(32) + bytes([1]) * 32, 48)
    keys2 = derive_psk_keys(psk32, bytes(32), bytes([1]) * 32)
    assert keys2["master_secret"] == want_master, \
        "premasters sai — phai la len||0*len||len||psk (RFC 4279 muc 2)"
    ok.append("PSK premaster RFC 4279 (other_secret = 0*len(psk)) OK")

    # v8.1 — record version 0x0301 o header van duoc chap nhan.
    a2, b2 = _socket.socketpair()
    try:
        la2 = TLSRecordLayer(a2)
        b2.sendall(bytes([_RT_APP_DATA]) + b"\x03\x01"
                  + struct.pack(">H", 5) + b"v301!")
        assert la2.recv() == b"v301!"
    finally:
        a2.close()
        b2.close()
    ok.append("record version 0x0301 tolerated OK")

    # Record layer app-data round-trip over a local socketpair, keys set
    # manually (handshake itself is NOT exercised here -- no peer exists).
    a, b = _socket.socketpair()
    try:
        la, lb = TLSRecordLayer(a), TLSRecordLayer(b)
        la._install_keys(b"C" * 48, b"K" * 32, b"S" * 48, b"J" * 32)
        lb._install_keys(b"S" * 48, b"J" * 32, b"C" * 48, b"K" * 32)
        la._send_encrypted = la._recv_encrypted = True
        lb._send_encrypted = lb._recv_encrypted = True
        la.send(b"hello tls-psk")
        assert lb.recv() == b"hello tls-psk"
        lb.send(b"ack")
        assert la.recv() == b"ack"
    finally:
        a.close()
        b.close()
    ok.append("record layer AES-CBC+HMAC-SHA384 round-trip OK (socketpair)")

    for line in ok:
        print("PASS:", line)
    print("sb_tlspsk self-test: %d/%d passed" % (len(ok), len(ok)))
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
