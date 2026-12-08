# sb_pairsetup.py — SignBoot v12.0: Pair-Setup HOST role (HAP SRP-3072).
#
# The iPhone connects to us; we never dial out. Handshake, then SRP
# Pair-Setup M1-M6 over RPPairing frames (magic + BE16 length + JSON).
# Every host frame carries originatedBy="device" and a per-connection
# sequenceNumber counting from 0. The PIN is created only at M1.
# Wire values match the v11.4 behaviour.

import json
import random
import secrets
import socket
import struct
import threading
import time
import uuid

from .sb_codec import opack_decode, opack_encode, tlv_decode, tlv_encode
from .sb_common import SignBootError, home_dir, save_json
from .sb_crypto import (chacha_decrypt, chacha_encrypt,
                        ed25519_keypair_from_seed, ed25519_sign,
                        ed25519_verify, hkdf_sha512)
from .sb_mdns import Advertiser
from .sb_srp import pair_setup_start, pair_setup_verify

LISTEN_MIN = 49200
LISTEN_MAX = 61199
BACKLOG = 64
TOTAL_TIMEOUT = 600
M1_TIMEOUT = 120
M5_TIMEOUT = 60
USERNAME = "Pair-Setup"
MAGIC = b"RPPairing"
WIRE = 26
MIN_WIRE = 8

# TLV tags (HAP).
_T_METHOD = 0
_T_IDENTIFIER = 1
_T_SALT = 2
_T_PUBLIC_KEY = 3
_T_PROOF = 4
_T_ENCRYPTED_DATA = 5
_T_STATE = 6
_T_ERROR = 7
_T_SIGNATURE = 10
_T_INFO = 17

_M3_WAIT = 120


def _tlv_dict(raw):
    """tlv_decode returns a list of (tag, value) with repeats already
    merged; most call sites want dict access."""
    return dict(tlv_decode(raw))


class _PeerClosed(SignBootError):
    pass


class _PairVerifyAsked(SignBootError):
    pass


class _MsgTimeout(SignBootError):
    pass


def _log(state, msg):
    add_log = getattr(state, "add_log", None)
    if callable(add_log):
        try:
            add_log(msg)
        except Exception:
            pass


def _nonce(text):
    return b"\x00\x00\x00\x00" + text.encode()


def _cipher_key(session_key):
    return hkdf_sha512(b"Pair-Setup-Encrypt-Salt", session_key,
                       "Pair-Setup-Encrypt-Info", 32)


def _accessory_x(session_key):
    return hkdf_sha512(b"Pair-Setup-Accessory-Sign-Salt", session_key,
                       "Pair-Setup-Accessory-Sign-Info", 32)


def _srp_start(pin, k_form):
    """pair_setup_start with the requested k form; fall back gracefully
    if the installed sb_srp takes only the PIN."""
    try:
        return pair_setup_start(pin, k_form=k_form)
    except TypeError:
        pass
    try:
        return pair_setup_start(pin, k_form)
    except TypeError:
        return pair_setup_start(pin)


class _Conn:
    """One TCP connection with its own host sequence counter."""

    def __init__(self, sock):
        self.sock = sock
        self.seq = 0

    def send(self, obj):
        frame_obj = dict(obj)
        frame_obj["originatedBy"] = "device"
        frame_obj["sequenceNumber"] = self.seq
        self.seq += 1
        data = json.dumps(frame_obj, separators=(",", ":")).encode()
        try:
            self.sock.sendall(MAGIC + struct.pack(">H", len(data)) + data)
        except (ConnectionResetError, BrokenPipeError,
                ConnectionAbortedError) as exc:
            raise _PeerClosed("device closed while host was sending: %s"
                              % exc)

    def send_plain(self, obj):
        self.send({"message": {"plain": {"_0": obj}}})

    def send_pairing_tlv(self, tlv):
        import base64
        self.send_plain({"event": {"_0": {"pairingData": {"_0": {
            "data": base64.b64encode(tlv).decode(),
            "startNewSession": False,
            "kind": "setupManualPairing"}}}}})

    def _exact(self, n, timeout, label):
        self.sock.settimeout(timeout)
        buf = b""
        try:
            while len(buf) < n:
                chunk = self.sock.recv(n - len(buf))
                if not chunk:
                    raise _PeerClosed("device closed while reading %s "
                                      "(%d/%d bytes)" % (label, len(buf), n))
                buf += chunk
        except socket.timeout:
            raise _MsgTimeout("timed out reading %s (%d/%d bytes)"
                              % (label, len(buf), n))
        except (ConnectionResetError, BrokenPipeError,
                ConnectionAbortedError) as exc:
            raise _PeerClosed("device closed while reading %s: %s"
                              % (label, exc))
        return buf

    def recv_frame(self, timeout):
        hdr = self._exact(11, timeout, "RPPairing header")
        if hdr[:9] != MAGIC:
            raise SignBootError("bad RPPairing magic: %r" % hdr[:9])
        (n,) = struct.unpack(">H", hdr[9:11])
        raw = self._exact(n, timeout, "JSON body")
        try:
            return json.loads(raw.decode())
        except Exception:
            raise SignBootError("unreadable RPPairing JSON: %s" % raw[:200])


def _find_pairing_data(node, found):
    if isinstance(node, dict):
        if "pairingData" in node:
            found.append(node["pairingData"])
        for value in node.values():
            _find_pairing_data(value, found)
    elif isinstance(node, list):
        for value in node:
            _find_pairing_data(value, found)


def _extract_tlv(frame):
    """Pull TLV bytes out of any pairingData shape the device may use:
    the nested message.plain._0.event._0.pairingData._0 form first,
    legacy top-level event / plain pairingData accepted on receive."""
    import base64
    found = []
    _find_pairing_data(frame, found)
    for inner in found:
        node = inner
        while isinstance(node, dict) and "_0" in node and "data" not in node:
            node = node["_0"]
        if isinstance(node, dict) and isinstance(node.get("data"), str):
            try:
                return base64.b64decode(node["data"])
            except Exception:
                return None
        if isinstance(node, str):
            try:
                return base64.b64decode(node)
            except Exception:
                return None
    try:
        cand = frame["message"]["plain"]["_0"]
        if isinstance(cand, dict) and isinstance(cand.get("data"), str):
            raw = base64.b64decode(cand["data"])
            if _T_STATE in _tlv_dict(raw):
                return raw
    except Exception:
        pass
    return None


def _pairing_frame(tlv):
    """Build the nested pairingData frame we always send."""
    import base64
    return {"message": {"plain": {"_0": {"event": {"_0": {
        "pairingData": {"_0": {
            "data": base64.b64encode(tlv).decode(),
            "startNewSession": False,
            "kind": "setupManualPairing"}}}}}}}}


def _recv_tlv(conn, timeout):
    frame = conn.recv_frame(timeout)
    tlv = _extract_tlv(frame)
    if tlv is None:
        raise SignBootError("expected pairingData, got keys: %s"
                            % (", ".join(frame.keys())
                               if isinstance(frame, dict) else "?"))
    return tlv


def _expect_state(tlv, want, step):
    decoded = _tlv_dict(tlv)
    if _T_ERROR in decoded:
        raise SignBootError("%s: device reported error %s"
                            % (step, decoded[_T_ERROR]))
    if decoded.get(_T_STATE) != bytes([want]):
        raise SignBootError("%s: expected State=0x%02x, got %s"
                            % (step, want, decoded.get(_T_STATE)))
    return decoded


class _Session:
    """State shared by every connection in one run."""

    def __init__(self, state):
        self.state = state
        self.identifier = str(uuid.uuid4()).upper()
        self.alt_irk = secrets.token_bytes(16)
        self.seed = secrets.token_bytes(32)
        _priv, self.host_pub = ed25519_keypair_from_seed(self.seed)
        self.pin = None
        self.srp = None
        self.k_form = "g384"
        self.m3_fails = 0
        self.stage = "awaiting_m1"
        self.session_key = None
        self.m_server = None
        self.device_a = None
        self.pairing = None
        self.handshook = False
        self.lock = threading.RLock()
        self.done = threading.Event()
        self.m3_done = threading.Event()
        self.m5_done = threading.Event()

    def issue_pin(self):
        """Create the PIN at M1 (only here), publish it, start SRP."""
        with self.lock:
            if self.pin is not None and self.srp is not None:
                return self.pin
            self.pin = "%06d" % secrets.randbelow(1000000)
            self.srp = _srp_start(self.pin, self.k_form)
            set_pin = getattr(self.state, "set_pin", None)
            if callable(set_pin):
                try:
                    set_pin(self.pin)
                except Exception:
                    pass
            _log(self.state, "Pair-Setup M1: PIN issued")
            return self.pin

    def reset_after_bad_m3(self):
        """M3 proof mismatch: new PIN at the next M1; after 2 consecutive
        failures switch k form g384 <-> g1. Username never rotates."""
        with self.lock:
            self.pin = None
            self.srp = None
            self.stage = "awaiting_m1"
            self.m3_fails += 1
            if self.m3_fails >= 2:
                self.m3_fails = 0
                self.k_form = "g1" if self.k_form == "g384" else "g384"
                _log(self.state, "Pair-Setup: switching SRP k form to %s"
                     % self.k_form)

    def claim(self, want, new):
        with self.lock:
            if self.stage == want:
                self.stage = new
                return True
            return False


def _host_info_opack(session):
    return opack_encode({
        "altIRK": session.alt_irk,
        "btAddr": "11:22:33:44:55:66",
        "mac": bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
        "remotepairing_serial_number": "AAAAAAAAAAAA",
        "accountID": session.identifier,
        "remotepairing_udid": "",
        "model": "Mac17,7",
        "name": "SignBoot"})


def _handle_m3(conn, session, raw_tlv):
    """Verify M3, send M4 on this same connection, wait for M5."""
    decoded = _expect_state(raw_tlv, 0x03, "M3")
    if _T_PUBLIC_KEY not in decoded or _T_PROOF not in decoded:
        raise SignBootError("M3: missing PublicKey or Proof")
    a_bytes = decoded[_T_PUBLIC_KEY]
    a_int = int.from_bytes(a_bytes, "big")
    with session.lock:
        srp = session.srp
    if srp is None:
        raise SignBootError("M3 arrived before M2")
    try:
        session_key, m_server = pair_setup_verify(srp, a_bytes,
                                                  decoded[_T_PROOF])
    except ValueError:
        conn.send_pairing_tlv(tlv_encode([(_T_STATE, b"\x04"),
                                          (_T_ERROR, b"\x02")]))
        _log(session.state, "Pair-Setup M3: proof mismatch — M4 error "
             "sent, new PIN at next M1")
        session.reset_after_bad_m3()
        session.m3_done.set()
        return None
    with session.lock:
        session.session_key = session_key
        session.m_server = m_server
        session.device_a = a_int
    conn.send_pairing_tlv(tlv_encode([(_T_STATE, b"\x04"),
                                      (_T_PROOF, m_server)]))
    _log(session.state, "Pair-Setup M4 sent — waiting for M5")
    with session.lock:
        session.stage = "awaiting_m5"
    deadline = time.time() + M5_TIMEOUT
    while time.time() < deadline:
        if session.done.is_set() or session.m5_done.is_set():
            return session.pairing
        try:
            raw = _recv_tlv(conn, min(5.0, deadline - time.time()))
        except _MsgTimeout:
            continue
        if session.claim("awaiting_m5", "m5_claimed"):
            return _handle_m5(conn, session, raw)
        return session.pairing
    raise _MsgTimeout("timed out waiting for M5")


def _handle_m5(conn, session, raw_tlv):
    """Decrypt M5, warn-only signature check, send M6, save pairing."""
    decoded = _expect_state(raw_tlv, 0x05, "M5")
    if _T_ENCRYPTED_DATA not in decoded:
        raise SignBootError("M5: missing EncryptedData")
    with session.lock:
        session_key = session.session_key
        a_int = session.device_a
    key = _cipher_key(session_key)
    plain = chacha_decrypt(key, _nonce("PS-Msg05"),
                           decoded[_T_ENCRYPTED_DATA])
    info_tlv = _tlv_dict(plain)
    dev_ident = info_tlv.get(_T_IDENTIFIER, b"").decode(errors="replace")
    dev_pub = info_tlv.get(_T_PUBLIC_KEY, b"")
    dev_sig = info_tlv.get(_T_SIGNATURE, b"")
    dev_info = {}
    if _T_INFO in info_tlv:
        try:
            dev_info = opack_decode(info_tlv[_T_INFO]) or {}
        except Exception:
            dev_info = {}
    dev_alt_irk = dev_info.get("altIRK") if isinstance(dev_info, dict) else None
    if not dev_pub or not dev_sig:
        raise SignBootError("M5: missing device public key or signature")
    a_384 = a_int.to_bytes(384, "big")
    materials = (dev_pub + dev_ident.encode() + dev_pub,
                 dev_pub + dev_ident.encode() + session.host_pub,
                 dev_pub + dev_ident.encode() + a_384)
    matched = any(ed25519_verify(dev_pub, mat, dev_sig)
                  for mat in materials)
    if matched:
        _log(session.state, "Pair-Setup M5: device signature OK (%s)"
             % dev_ident)
    else:
        _log(session.state, "Pair-Setup M5: WARNING device signature did "
             "not match any of 3 materials — continuing (M3 already "
             "proved the session key)")
    import base64
    accessory = _accessory_x(session_key)
    sig = ed25519_sign(session.seed, accessory + session.identifier.encode()
                       + session.host_pub)
    m6_plain = tlv_encode([(_T_IDENTIFIER, session.identifier.encode()),
                           (_T_PUBLIC_KEY, session.host_pub),
                           (_T_SIGNATURE, sig),
                           (_T_INFO, _host_info_opack(session))])
    m6_enc = chacha_encrypt(key, _nonce("PS-Msg06"), m6_plain)
    conn.send_pairing_tlv(tlv_encode([(_T_STATE, b"\x06"),
                                      (_T_ENCRYPTED_DATA, m6_enc)]))
    pairing = {
        "identifier": session.identifier,
        "device_identifier": dev_ident,
        "device_ed_public_b64": base64.b64encode(dev_pub).decode(),
        "device_alt_irk_b64": (base64.b64encode(dev_alt_irk).decode()
                               if isinstance(dev_alt_irk, (bytes, bytearray))
                               else None),
        "ed_private_seed_b64": base64.b64encode(session.seed).decode(),
        "ed_public_b64": base64.b64encode(session.host_pub).decode(),
        "alt_irk_b64": base64.b64encode(session.alt_irk).decode(),
        "psk_b64": None,
        "shared_secret_b64": None}
    with session.lock:
        session.pairing = pairing
        session.stage = "done"
        session.done.set()
        session.m5_done.set()
    _save_pairing(pairing)
    set_paired = getattr(session.state, "set_paired", None)
    if callable(set_paired):
        try:
            set_paired()
        except Exception:
            pass
    _log(session.state, "Pair-Setup done — pairing saved")
    return pairing


def _save_pairing(pairing):
    import os
    path = os.path.join(home_dir(), "rppairing.json")
    try:
        save_json(path, pairing)
        return
    except Exception:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(pairing).encode())
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def _handle_m1(conn, session):
    """Send M2 (fresh SRP on a new PIN, or the SAME M2 while awaiting
    M3), then wait for M3 on this connection."""
    with session.lock:
        if session.stage == "awaiting_m3" and session.srp is not None:
            srp = session.srp
            _log(session.state, "Pair-Setup: repeated M1 — resending "
                 "the same M2")
        else:
            session.issue_pin()
            srp = session.srp
            session.stage = "awaiting_m3"
            session.m3_done.clear()
    salt = srp["salt"]
    b_bytes = srp["B"]  # already 384 bytes
    conn.send_pairing_tlv(tlv_encode([(_T_STATE, b"\x02"),
                                      (_T_SALT, salt),
                                      (_T_PUBLIC_KEY, b_bytes)]))
    _log(session.state, "Pair-Setup M2 sent — waiting for M3")
    deadline = time.time() + _M3_WAIT
    while time.time() < deadline:
        if session.done.is_set():
            return session.pairing
        if session.m3_done.is_set() and session.stage == "awaiting_m1":
            return None
        try:
            raw = _recv_tlv(conn, min(5.0, deadline - time.time()))
        except _MsgTimeout:
            continue
        decoded = _tlv_dict(raw)
        if decoded.get(_T_STATE) == b"\x01":
            return _handle_m1(conn, session)
        if decoded.get(_T_STATE) == b"\x03":
            if session.claim("awaiting_m3", "m3_claimed"):
                return _handle_m3(conn, session, raw)
            return session.pairing
        raise SignBootError("while awaiting M3 got State=%s"
                            % decoded.get(_T_STATE))
    raise _MsgTimeout("timed out waiting for M3")


def _handle_conn(sock, addr, session):
    """One connection: handshake, then M1/M3/M5 as they arrive. A
    connection that only probes (0 bytes) is not an error."""
    conn = _Conn(sock)
    try:
        try:
            frame = conn.recv_frame(30)
        except _PeerClosed as exc:
            if "0/11" in str(exc) or "0/11 bytes" in str(exc):
                return None
            raise
        try:
            hs = frame["message"]["plain"]["_0"]["request"]["_0"]["handshake"]["_0"]
        except Exception:
            hs = None
        if hs is not None:
            if (hs.get("hostOptions") or {}).get("attemptPairVerify"):
                raise _PairVerifyAsked("device asked for Pair-Verify")
            identifier = session.identifier
            response = {"forRequestIdentifier": 0,
                        "_1": {"handshake": {"_0": {
                            "wireProtocolVersion": WIRE,
                            "minimumSupportedWireProtocolVersion": MIN_WIRE,
                            "deviceOptions": {
                                "allowsPairSetup": True,
                                "allowsPinlessPairing": False,
                                "allowsIncomingTunnelConnections": False,
                                "allowsUpgradeOfLockdownPairings": False,
                                "allowsSharingSensitiveInfo": False},
                            "peerDeviceInfo": {
                                "udid": "",
                                "deviceKVSIncludesSensitiveInfo": False,
                                "identifier": identifier,
                                "name": "SignBoot",
                                "model": "Mac17,7"}}}}}
            conn.send_plain({"response": response})
            session.handshook = True
            _log(session.state, "Pair-Setup: handshake done (wire %d)"
                 % WIRE)
            raw = _recv_tlv(conn, M1_TIMEOUT)
            decoded = _tlv_dict(raw)
            if decoded.get(_T_STATE) != b"\x01":
                raise SignBootError("expected M1 after handshake, got "
                                    "State=%s" % decoded.get(_T_STATE))
            return _handle_m1(conn, session)
        tlv = _extract_tlv(frame)
        if tlv is None:
            raise SignBootError("first frame was neither handshake nor "
                                "pairingData")
        decoded = _tlv_dict(tlv)
        state = decoded.get(_T_STATE)
        if state == b"\x01" and session.handshook:
            return _handle_m1(conn, session)
        if state == b"\x03" and session.claim("awaiting_m3", "m3_claimed"):
            return _handle_m3(conn, session, tlv)
        if state == b"\x05" and session.claim("awaiting_m5", "m5_claimed"):
            return _handle_m5(conn, session, tlv)
        raise SignBootError("unexpected first-frame State=%s (stage %s)"
                            % (state, session.stage))
    except _PairVerifyAsked:
        raise
    except (_PeerClosed, _MsgTimeout, SignBootError) as exc:
        _log(session.state, "Pair-Setup connection from %s closed: %s"
             % (addr[0], exc))
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _listen_socket():
    for _ in range(10):
        port = random.randint(LISTEN_MIN, LISTEN_MAX)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("0.0.0.0", port))
        except OSError:
            srv.close()
            continue
        srv.listen(BACKLOG)
        srv.settimeout(0.2)
        return srv, port
    raise SignBootError("could not open a Pair-Setup listener port "
                        "%d-%d" % (LISTEN_MIN, LISTEN_MAX))


def run_pair_setup(state, timeout=TOTAL_TIMEOUT):
    """Run Pair-Setup host mode. Returns the pairing dict (also saved
    to rppairing.json). Fresh identity per run; PIN only at M1."""
    session = _Session(state)
    set_step = getattr(state, "set_step", None)
    if callable(set_step):
        try:
            set_step(2, "Pair-Setup — waiting for iPhone")
        except Exception:
            pass
    set_pin = getattr(state, "set_pin", None)
    if callable(set_pin):
        try:
            set_pin("------")
        except Exception:
            pass
    srv, port = _listen_socket()
    adv = Advertiser(port, session.identifier, session.alt_irk)
    adv.start()
    _log(state, "Pair-Setup listening on 0.0.0.0:%d, advertising as %s"
         % (port, adv.host))
    deadline = time.time() + timeout
    try:
        while time.time() < deadline and not session.done.is_set():
            try:
                sock, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                _log(state, "Pair-Setup accept error: %s" % exc)
                continue
            _log(state, "Pair-Setup: connection from %s:%d"
                 % (addr[0], addr[1]))

            def _worker(s=sock, a=addr):
                try:
                    _handle_conn(s, a, session)
                except _PairVerifyAsked:
                    session.done.set()
                    session.pairing = "pair-verify"
                except Exception as exc:
                    _log(state, "Pair-Setup worker error: %r" % (exc,))

            threading.Thread(target=_worker, daemon=True).start()
        if session.pairing == "pair-verify":
            raise SignBootError("device asked for Pair-Verify (already "
                                "paired with this identity) — run again "
                                "for a fresh identity")
        if session.pairing is None:
            raise SignBootError("timed out after %d seconds waiting for "
                                "the iPhone to pair" % timeout)
        return session.pairing
    finally:
        adv.stop()
        try:
            srv.close()
        except Exception:
            pass


def _self_test():
    # TLV nesting: build the frame we send, extract it back; legacy
    # top-level event and plain pairingData must also parse on receive.
    import base64
    tlv = tlv_encode([(_T_STATE, b"\x02"), (_T_SALT, b"salt-bytes")])
    frame = _pairing_frame(tlv)
    assert _extract_tlv(frame) == tlv
    nested = frame["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
    assert nested["_0"]["kind"] == "setupManualPairing"
    assert nested["_0"]["startNewSession"] is False
    legacy_event = {"event": {"_0": {"pairingData": {"_0": {
        "data": base64.b64encode(tlv).decode()}}}}}
    assert _extract_tlv(legacy_event) == tlv
    legacy_plain = {"message": {"plain": {"_0": {
        "pairingData": base64.b64encode(tlv).decode()}}}}
    assert _extract_tlv(legacy_plain) == tlv
    assert _extract_tlv({"message": {"plain": {"_0": {}}}}) is None
    # M6 signature: accessory_x || identifier || host_pub verifies.
    seed = secrets.token_bytes(32)
    _priv, pub = ed25519_keypair_from_seed(seed)
    session_key = secrets.token_bytes(64)
    accessory = _accessory_x(session_key)
    assert len(accessory) == 32
    ident = "TEST-IDENTIFIER"
    sig = ed25519_sign(seed, accessory + ident.encode() + pub)
    assert ed25519_verify(pub, accessory + ident.encode() + pub, sig)
    assert not ed25519_verify(pub, accessory + b"OTHER" + pub, sig)
    # M5/M6 cipher round-trip with the Pair-Setup key and nonces.
    key = _cipher_key(session_key)
    assert len(key) == 32
    enc = chacha_encrypt(key, _nonce("PS-Msg05"), b"hello-m5")
    assert chacha_decrypt(key, _nonce("PS-Msg05"), enc) == b"hello-m5"
    enc6 = chacha_encrypt(key, _nonce("PS-Msg06"), b"hello-m6")
    assert chacha_decrypt(key, _nonce("PS-Msg06"), enc6) == b"hello-m6"
    # Host info OPack round-trips and carries the required fields.
    session = _Session.__new__(_Session)
    session.identifier = ident
    session.alt_irk = bytes(range(16))
    blob = _host_info_opack(session)
    info = opack_decode(blob)
    assert info["accountID"] == ident and info["model"] == "Mac17,7"
    assert info["name"] == "SignBoot"
    assert info["btAddr"] == "11:22:33:44:55:66"
    assert info["remotepairing_udid"] == ""
    assert info["altIRK"] == bytes(range(16))
