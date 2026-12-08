"""sb_tlspsk -- minimal TLS 1.2 PSK client (SignBoot v12, fresh rewrite).

Speaks RFC 4279 PSK over an already-connected TCP socket, the way the
RemotePairing listener expects it: offer suites 0x00AF (AES-256-CBC /
SHA384, preferred) and 0x008C (AES-128-CBC / SHA), no extensions, empty
PSK identity (an unknown identity makes the peer answer with alert
115, unknown_psk_identity). Key schedule: premaster = len || zeros ||
len || psk (other_secret is a zero string as long as the PSK, not an
empty string), master secret and key block via the TLS 1.2 PRF
(P_hash / HMAC). Records are MAC-then-encrypt with a random explicit
IV per record and a 64-bit sequence number in the HMAC.

Usage:
    layer = tls_psk_connect(sock, psk)   # identity defaults to b""
    layer.send(b"...")
    data = layer.recv()

Any step that cannot be completed raises SignBootError naming the
step; this module never returns a half-handshaken stream.
"""

import hashlib
import hmac
import os
import struct

try:
    from .sb_common import SignBootError
except ImportError:  # direct script run: python3 sb_tlspsk.py
    from sb_common import SignBootError

try:
    from .sb_crypto import aes_cbc_decrypt, aes_cbc_encrypt
except ImportError:  # direct script run
    from sb_crypto import aes_cbc_decrypt, aes_cbc_encrypt

__all__ = [
    "SignBootError", "SUITES", "build_client_hello", "parse_server_hello",
    "derive_psk_keys", "TLSRecordLayer", "tls_psk_connect",
]

TLS_VERSION = b"\x03\x03"  # TLS 1.2
# suite -> (AES key bytes, MAC hash, PRF hash)
SUITES = {0x00AF: (32, "sha384", "sha384"), 0x008C: (16, "sha1", "sha256")}
IV_LEN = 16
VERIFY_DATA_LEN = 12
MASTER_SECRET_LEN = 48
MAX_RECORD_LEN = 18432  # 2^14 + 2048, RFC 5246 section 6.2.1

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
def _p_hash(hash_name, secret, seed, length):
    """P_hash: HMAC-<hash_name> expansion (RFC 5246 section 5)."""
    out = bytearray()
    a = hmac.new(secret, seed, hash_name).digest()
    while len(out) < length:
        out += hmac.new(secret, a + seed, hash_name).digest()
        a = hmac.new(secret, a, hash_name).digest()
    return bytes(out[:length])


def _prf(hash_name, secret, label, seed, length):
    """TLS PRF = P_hash(secret, label + seed)."""
    if length <= 0:
        raise SignBootError("PRF: requested length must be > 0")
    return _p_hash(hash_name, secret, label + seed, length)


def _hs_msg(msg_type, body):
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


# ------------------------------------------------------- ClientHello build
def build_client_hello(client_random):
    """Build a ClientHello handshake message (type + 3-byte len + body).

    TLS 1.2, 32-byte random, session-id length 0, cipher suites
    [0x00AF, 0x008C], compression methods [null] only, no extensions
    at all — not even a 2-byte zero extensions-length field
    (siboot tls_psk.py hello).
    """
    if len(client_random) != 32:
        raise SignBootError("ClientHello: client_random must be 32 bytes")
    body = bytearray()
    body += TLS_VERSION
    body += client_random
    body += b"\x00"  # session id length 0
    body += struct.pack(">H", 4) + struct.pack(">HH", 0x00AF, 0x008C)
    body += b"\x01\x00"  # compression: null only
    return _hs_msg(_HS_CLIENT_HELLO, bytes(body))


def parse_server_hello(body):
    """Parse a ServerHello body -> {"server_random", "cipher_suite"}."""
    if len(body) < 38:
        raise SignBootError("ServerHello: body too short (%d bytes)"
                            % len(body))
    if body[0:2] != TLS_VERSION:
        raise SignBootError("ServerHello: server chose version %s, "
                            "not TLS 1.2" % body[0:2].hex())
    server_random = body[2:34]
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 3 > len(body):
        raise SignBootError("ServerHello: truncated after session id")
    suite = struct.unpack(">H", body[pos:pos + 2])[0]
    if suite not in SUITES:
        raise SignBootError("ServerHello: server chose cipher suite "
                            "0x%04x, not 0x00af or 0x008c" % suite)
    if body[pos + 2] != 0:
        raise SignBootError("ServerHello: server chose non-null compression")
    return {"server_random": server_random, "cipher_suite": suite}


# ------------------------------------------------------------- key schedule
def derive_psk_keys(psk, client_random, server_random, suite=0x00AF):
    """RFC 4279 section 2 premaster + RFC 5246 key expansion.

    premaster = BE16(len) || zeros(len) || BE16(len) || psk, where the
    other_secret is a zero string as long as the PSK (not empty).
    master = PRF(prf_hash, premaster, "master secret",
                 client_random + server_random, 48).
    key block = PRF(master, "key expansion",
                    server_random + client_random,
                    2*mac_len + 2*key_len + 2*16)
    laid out as client MAC key, server MAC key, client enc key,
    server enc key, client IV, server IV.
    """
    if suite not in SUITES:
        raise SignBootError("key schedule: unknown suite 0x%04x" % suite)
    if not psk:
        raise SignBootError("key schedule: PSK must not be empty")
    key_len, mac_hash, prf_hash = SUITES[suite]
    mac_len = len(hashlib.new(mac_hash).digest())
    premaster = (struct.pack(">H", len(psk)) + b"\x00" * len(psk)
                 + struct.pack(">H", len(psk)) + psk)
    master = _prf(prf_hash, premaster, b"master secret",
                  client_random + server_random, MASTER_SECRET_LEN)
    block = _prf(prf_hash, master, b"key expansion",
                 server_random + client_random,
                 2 * mac_len + 2 * key_len + 2 * IV_LEN)
    keys = {"master_secret": master, "suite": suite,
            "mac_hash": mac_hash, "prf_hash": prf_hash,
            "mac_len": mac_len, "key_len": key_len}
    off = 0
    for name, size in (("client_mac_key", mac_len),
                       ("server_mac_key", mac_len),
                       ("client_enc_key", key_len),
                       ("server_enc_key", key_len),
                       ("client_iv", IV_LEN),
                       ("server_iv", IV_LEN)):
        keys[name] = block[off:off + size]
        off += size
    return keys


def _finished_verify_data(master, transcript, label, prf_hash):
    digest = hashlib.new(prf_hash, transcript).digest()
    return _prf(prf_hash, master, label, digest, VERIFY_DATA_LEN)


# ------------------------------------------------------------ record layer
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
        self._mac_hash = "sha384"
        self._mac_len = 48
        self._hs_buf = bytearray()
        self._app_buf = bytearray()  # app data read ahead of a sized recv
        self._closed = False

    # -- timeout passthrough (lets CDTunnel drive retries) --------------
    def settimeout(self, t):
        if hasattr(self.sock, "settimeout"):
            return self.sock.settimeout(t)

    def gettimeout(self):
        if hasattr(self.sock, "gettimeout"):
            return self.sock.gettimeout()
        return None

    # -- low-level socket -------------------------------------------------
    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except TimeoutError:
                raise  # callers treat a timeout as "try again"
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
            raise SignBootError(
                "record layer: socket send failed: %s" % exc) from exc

    # -- record encrypt / decrypt -----------------------------------------
    def _mac(self, key, seq, rtype, fragment):
        # seq(8) + type(1) + version(2) + length(2) + fragment
        return hmac.new(key, struct.pack(">Q", seq) + bytes([rtype])
                        + TLS_VERSION + struct.pack(">H", len(fragment))
                        + fragment, self._mac_hash).digest()

    def _encrypt_record(self, rtype, fragment):
        if not self._send_encrypted:
            return (bytes([rtype]) + TLS_VERSION
                    + struct.pack(">H", len(fragment)) + fragment)
        mac = self._mac(self._write_mac, self._send_seq, rtype, fragment)
        plain = fragment + mac
        pad_len = 15 - (len(plain) % 16)
        plain += bytes([pad_len]) * (pad_len + 1)
        explicit_iv = os.urandom(IV_LEN)
        payload = explicit_iv + aes_cbc_encrypt(self._write_key, explicit_iv,
                                                plain)
        self._send_seq += 1
        return (bytes([rtype]) + TLS_VERSION
                + struct.pack(">H", len(payload)) + payload)

    def _decrypt_record(self, rtype, payload):
        if not self._recv_encrypted:
            return payload
        if len(payload) < IV_LEN + 16 or (len(payload) - IV_LEN) % 16 != 0:
            raise SignBootError(
                "record layer: encrypted record has bad length %d"
                % len(payload))
        plain = aes_cbc_decrypt(self._read_key, payload[:IV_LEN],
                                payload[IV_LEN:])
        if len(plain) < self._mac_len + 1:
            raise SignBootError("record layer: decrypted record too short")
        pad_len = plain[-1]
        if pad_len + 1 > len(plain) - self._mac_len:
            raise SignBootError("record layer: bad CBC padding")
        if plain[-(pad_len + 1):] != bytes([pad_len]) * (pad_len + 1):
            raise SignBootError("record layer: bad CBC padding bytes")
        body = plain[:-(pad_len + 1)]
        fragment, recv_mac = body[:-self._mac_len], body[-self._mac_len:]
        expect = self._mac(self._read_mac, self._recv_seq, rtype, fragment)
        if not hmac.compare_digest(expect, recv_mac):
            raise SignBootError("record layer: HMAC verification failed")
        self._recv_seq += 1
        return fragment

    def _read_record(self):
        hdr = self._recv_exact(5)
        rtype, ver = hdr[0], hdr[1:3]
        length = struct.unpack(">H", hdr[3:5])[0]
        # Some peers send 0x0301/0x0302 in the record header while
        # still negotiating TLS 1.2; only reject other versions.
        if ver not in (b"\x03\x01", b"\x03\x02", TLS_VERSION):
            raise SignBootError(
                "record layer: unexpected record version %s" % ver.hex())
        if length > MAX_RECORD_LEN:
            raise SignBootError(
                "record layer: record length %d exceeds limit" % length)
        # ChangeCipherSpec is never encrypted, even after the peer's
        # Finished — read it raw so a stray extra CCS cannot break
        # the handshake (siboot tls_psk.py skips CCS records).
        if rtype == _RT_CHANGE_CIPHER_SPEC:
            return rtype, self._recv_exact(length)
        return rtype, self._decrypt_record(rtype, self._recv_exact(length))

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
            if rtype == _RT_CHANGE_CIPHER_SPEC:
                continue  # CCS thua / CCS cua server: bo qua
            if rtype != _RT_HANDSHAKE:
                raise SignBootError(
                    "handshake: expected handshake record, got type %d"
                    % rtype)
            self._hs_buf += payload

    def _install_keys(self, write_mac, write_key, read_mac, read_key,
                      mac_hash="sha384", mac_len=48):
        self._write_mac, self._write_key = write_mac, write_key
        self._read_mac, self._read_key = read_mac, read_key
        self._mac_hash = mac_hash
        self._mac_len = mac_len

    # -- application data ---------------------------------------------------
    def send(self, data):
        """Send application data (bytes), split into <=16 KiB records."""
        if self._closed:
            raise SignBootError("send: connection already closed")
        if not isinstance(data, (bytes, bytearray)):
            raise SignBootError("send: data must be bytes")
        data = bytes(data)
        for i in range(0, len(data) or 1, 16384):
            self._send_all(self._encrypt_record(_RT_APP_DATA,
                                                data[i:i + 16384]))
            if not data:
                break

    def recv(self, n=None):
        """Return the next chunk of application data (b'' on close_notify).

        With no argument, returns one record's payload. With n, returns
        up to n bytes, buffering any remainder for the next call -- so
        callers that read exact sizes (CDTunnel) can use recv(n).
        """
        while True:
            if self._app_buf:
                if n is None:
                    out = bytes(self._app_buf)
                    self._app_buf.clear()
                    return out
                out = bytes(self._app_buf[:n])
                del self._app_buf[:len(out)]
                return out
            rtype, payload = self._read_record()
            if rtype == _RT_APP_DATA:
                self._app_buf += payload
                continue
            if rtype == _RT_ALERT:
                if len(payload) >= 2 and payload[0] == 1 \
                        and payload[1] == 0:  # warning, close_notify
                    self._closed = True
                    return b""
                raise SignBootError(
                    "recv: server sent fatal alert %s" % payload.hex())
            raise SignBootError(
                "recv: unexpected record type %d" % rtype)


# ------------------------------------------------------------------- connect
def tls_psk_connect(sock, psk, identity=b""):
    """TLS 1.2 PSK handshake over an already-connected socket.

    psk: bytes. identity: PSK identity sent in ClientKeyExchange;
    defaults to EMPTY bytes (sending a made-up identity risks the
    peer's unknown_psk_identity alert 115). Returns a TLSRecordLayer
    whose send()/recv() carry application data.
    """
    if isinstance(identity, str):
        identity = identity.encode()
    layer = TLSRecordLayer(sock)
    transcript = bytearray()

    # 1. ClientHello (both suites, no extensions).
    client_random = os.urandom(32)
    hello_msg = build_client_hello(client_random)
    transcript += hello_msg
    layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, hello_msg))

    # 2. ServerHello ... ServerHelloDone (Certificate / ServerKeyExchange
    #    are tolerated but ignored; PSK needs neither).
    server_random = None
    suite = None
    while True:
        mtype, body = layer.read_handshake_msg()
        transcript += _hs_msg(mtype, body)
        if mtype == _HS_SERVER_HELLO:
            parsed = parse_server_hello(body)
            server_random = parsed["server_random"]
            suite = parsed["cipher_suite"]
        elif mtype in (_HS_CERTIFICATE, _HS_SERVER_KEY_EXCHANGE):
            continue
        elif mtype == _HS_SERVER_HELLO_DONE:
            break
        else:
            raise SignBootError(
                "handshake: unexpected handshake message type %d" % mtype)
    if server_random is None or suite is None:
        raise SignBootError("handshake: no ServerHello received before "
                            "ServerHelloDone")

    # 3. Key schedule (RFC 4279 premaster, PRF per negotiated suite).
    keys = derive_psk_keys(psk, client_random, server_random, suite)
    layer._install_keys(keys["client_mac_key"], keys["client_enc_key"],
                        keys["server_mac_key"], keys["server_enc_key"],
                        mac_hash=keys["mac_hash"], mac_len=keys["mac_len"])

    # 4. ClientKeyExchange carrying the (empty by default) identity.
    cke_body = struct.pack(">H", len(identity)) + identity
    cke_msg = _hs_msg(_HS_CLIENT_KEY_EXCHANGE, cke_body)
    transcript += cke_msg
    layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, cke_msg))

    # 5. ChangeCipherSpec, then Finished (encrypted).
    layer._send_all(bytes([_RT_CHANGE_CIPHER_SPEC]) + TLS_VERSION
                    + struct.pack(">H", 1) + b"\x01")
    layer._send_encrypted = True
    fin = _finished_verify_data(keys["master_secret"], bytes(transcript),
                                b"client finished", keys["prf_hash"])
    fin_msg = _hs_msg(_HS_FINISHED, fin)
    transcript += fin_msg
    layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, fin_msg))

    # 6. Server ChangeCipherSpec (co the co them CCS thua) roi Finished;
    # moi handshake message khac sau CCS deu bi bo qua (siboot
    # tls_psk.py: skip CCS + skip non-Finished). _recv_encrypted bat
    # truoc vong lap; CCS van doc tho nho _read_record.
    layer._recv_encrypted = True
    while True:
        mtype, body = layer.read_handshake_msg()
        if mtype == _HS_FINISHED:
            break
        # Any other post-CCS handshake message: skip, keep waiting.
    # 7. Server Finished -- verify against the transcript so far
    #    (which includes our Finished).
    expect = _finished_verify_data(keys["master_secret"], bytes(transcript),
                                   b"server finished", keys["prf_hash"])
    if not hmac.compare_digest(expect, body):
        raise SignBootError("handshake: server Finished verify_data mismatch")
    return layer


# ---------------------------------------------------------------- self-test
def _self_test():
    """Offline checks only: no socket peer, no device."""
    import socket as _socket

    ok = []

    # ClientHello layout: type 1, TLS 1.2, 32B random, sid len 0,
    # 2 suites, compression null, NO extensions at all (siboot hello:
    # khong co ca field extensions-length 2 byte).
    rnd = bytes(range(32))
    msg = build_client_hello(rnd)
    assert len(msg) == 47 and msg[0] == _HS_CLIENT_HELLO, msg.hex()
    assert msg[4:6] == TLS_VERSION and msg[6:38] == rnd
    assert msg[38] == 0 and msg[39:41] == struct.pack(">H", 4)
    assert msg[41:45] == struct.pack(">HH", 0x00AF, 0x008C)
    assert msg[45:47] == b"\x01\x00"
    ok.append("ClientHello: 2 suites 0xAF+0x8C, no extensions")

    # ServerHello parse: both suites accepted, bad version / suite /
    # compression rejected.
    for suite in (0x00AF, 0x008C):
        body = TLS_VERSION + bytes([7]) * 32 + b"\x00" \
            + struct.pack(">H", suite) + b"\x00" + struct.pack(">H", 0)
        parsed = parse_server_hello(body)
        assert parsed["cipher_suite"] == suite
        assert parsed["server_random"] == bytes([7]) * 32
    for bad in (b"\x03\x01" + bytes(38),
                TLS_VERSION + bytes(32) + b"\x00" + struct.pack(">H", 0x009F)
                + b"\x00" + struct.pack(">H", 0),
                TLS_VERSION + bytes(32) + b"\x00" + struct.pack(">H", 0x00AF)
                + b"\x01" + struct.pack(">H", 0)):
        try:
            parse_server_hello(bad)
            raise AssertionError("bad ServerHello accepted: %r" % bad[:4])
        except SignBootError:
            pass
    ok.append("ServerHello parse: both suites OK, bad input rejected")

    # PRF: deterministic, exact lengths.
    a = _prf("sha384", b"secret", b"label", b"seed", 48)
    assert len(a) == 48 and a == _prf("sha384", b"secret", b"label", b"seed", 48)
    assert len(_prf("sha256", b"s", b"l", b"seed", 192)) == 192
    ok.append("PRF-SHA384/SHA256 deterministic, correct lengths")

    # Key schedule: lengths, determinism, premaster shape (RFC 4279
    # section 2: len || zeros(len) || len || psk).
    psk = b"test-psk-32-bytes-long-0123456789"
    pre = (struct.pack(">H", len(psk)) + b"\x00" * len(psk)
           + struct.pack(">H", len(psk)) + psk)
    assert len(pre) == 2 * len(psk) + 4
    want_master = _prf("sha384", pre, b"master secret",
                       bytes(32) + bytes([1]) * 32, 48)
    keys = derive_psk_keys(psk, bytes(32), bytes([1]) * 32)
    assert keys["master_secret"] == want_master
    assert keys == derive_psk_keys(psk, bytes(32), bytes([1]) * 32)
    assert len(keys["client_mac_key"]) == 48
    assert len(keys["client_enc_key"]) == 32
    assert len(keys["client_iv"]) == 16
    keys8c = derive_psk_keys(b"psk", bytes(32), bytes([1]) * 32, 0x008C)
    assert keys8c["mac_len"] == 20 and keys8c["key_len"] == 16
    assert keys8c["mac_hash"] == "sha1" and keys8c["prf_hash"] == "sha256"
    ok.append("PSK key schedule: premaster shape + lengths + 0x8C suite")

    # Record layer round-trip over a socketpair, keys installed by hand
    # (the handshake itself is not exercised -- no peer exists).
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
    ok.append("record layer AES-CBC+HMAC round-trip (socketpair)")

    # A plaintext record whose header carries an old version byte
    # (0x0301) is still accepted before encryption starts.
    a, b = _socket.socketpair()
    try:
        la = TLSRecordLayer(a)
        b.sendall(bytes([_RT_APP_DATA]) + b"\x03\x01"
                  + struct.pack(">H", 5) + b"v301!")
        assert la.recv() == b"v301!"
    finally:
        a.close()
        b.close()
    ok.append("plaintext record version 0x0301 tolerated")

    # CCS thua sau Finished bi bo qua: peer gui CCS (tho, ke ca khi
    # da bat _recv_encrypted) + 1 Finished ma hoa — read_handshake_msg
    # phai tra ve Finished, khong chet o CCS.
    a, b = _socket.socketpair()
    try:
        la, lb = TLSRecordLayer(a), TLSRecordLayer(b)
        la._install_keys(b"C" * 48, b"K" * 32, b"S" * 48, b"J" * 32)
        lb._install_keys(b"S" * 48, b"J" * 32, b"C" * 48, b"K" * 32)
        la._send_encrypted = la._recv_encrypted = True
        lb._send_encrypted = lb._recv_encrypted = True
        lb._send_all(bytes([_RT_CHANGE_CIPHER_SPEC]) + TLS_VERSION
                     + struct.pack(">H", 1) + b"\x01")
        lb._send_all(lb._encrypt_record(
            _RT_HANDSHAKE, _hs_msg(_HS_FINISHED, b"F" * 12)))
        mtype, body = la.read_handshake_msg()
        assert (mtype, body) == (_HS_FINISHED, b"F" * 12), (mtype, body)
    finally:
        a.close()
        b.close()
    ok.append("post-CCS handshake: stray CCS skipped, Finished read")

    for line in ok:
        print("PASS:", line)
    print("sb_tlspsk self-test: %d/%d passed" % (len(ok), len(ok)))
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
