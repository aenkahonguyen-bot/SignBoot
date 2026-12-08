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
from .sb_common import (FlowCancelled, SignBootError, home_dir,
                        save_bytes_atomic, save_json)
from .sb_crypto import (chacha_decrypt, chacha_encrypt,
                        ed25519_keypair_from_seed, ed25519_sign,
                        ed25519_verify, hkdf_sha512)
from .sb_mdns import Advertiser
from .sb_srp import pair_setup_start, pair_setup_verify

LISTEN_MIN = 49200
LISTEN_MAX = 61199
BACKLOG = 64
TOTAL_TIMEOUT = 600
M1_TIMEOUT = 300
M5_TIMEOUT = 60
USERNAME = "Pair-Setup"
MAGIC = b"RPPairing"
WIRE = 26
MIN_WIRE = 8
MAX_WRONG_PIN = 3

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


def _srp_start(pin):
    """pair_setup_start with the ONE fixed k form (siboot srp.py
    fixes k = H(N || PAD(g)) — g pad 384 byte, khong bao gio xoay).
    Fall back gracefully if the installed sb_srp takes only the PIN."""
    try:
        return pair_setup_start(pin, k_form="g384")
    except TypeError:
        pass
    try:
        return pair_setup_start(pin, "g384")
    except TypeError:
        return pair_setup_start(pin)


def _cancelled(session):
    """True neu user huy luong (nut huy API / go 'quit' o terminal)."""
    fn = getattr(session.state, "cancelled", None)
    try:
        return bool(fn()) if callable(fn) else False
    except Exception:
        return False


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
        self.wrong_count = 0
        self.error = None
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
            self.srp = _srp_start(self.pin)
            set_pin = getattr(self.state, "set_pin", None)
            if callable(set_pin):
                try:
                    set_pin(self.pin)
                except Exception:
                    pass
            _log(self.state, "Pair-Setup M1: PIN issued")
            return self.pin

    def reset_session(self):
        """Quay ve cho M1 voi PIN moi o lan M1 toi: xoa PIN, SRP,
        khoa phien va trang thai — khong giu lai gi cua phien cu."""
        with self.lock:
            self.pin = None
            self.srp = None
            self.session_key = None
            self.m_server = None
            self.device_a = None
            self.stage = "awaiting_m1"

    def reset_after_bad_m3(self):
        """M3 proof mismatch: M4 loi da gui, PIN moi o M1 toi. k
        KHONG bao gio xoay (siboot srp.py co dinh k = H(N||PAD(g)));
        username khong bao gio xoay. Sai PIN du 3 lan thi that bai
        ca luot chay (nhu siboot flow.py: 3 tries) — chay lai de co
        identity moi."""
        with self.lock:
            self.reset_session()
            self.wrong_count += 1
            if self.wrong_count >= MAX_WRONG_PIN:
                self.error = ("Sai mã PIN %d lần — dừng ghép nối, "
                              "chạy lại để có identity mới."
                              % MAX_WRONG_PIN)
                self.done.set()
                _log(self.state, "Pair-Setup: %s" % self.error)

    def fail(self, msg):
        """That bai ca luot chay: wait() se raise SignBootError."""
        with self.lock:
            self.error = msg
            self.done.set()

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
        if _cancelled(session):
            raise FlowCancelled("Đã hủy lúc đang chờ M5.")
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
    """Decrypt M5, warn-only signature check, send M6, save pairing.
    Giai ma M5 that bai (sai tag) thi reset phien nhu siboot host.py
    raise Protocol ket thuc attempt: PIN moi o M1 toi, khong ket o
    awaiting_m5 voi SRP/PIN cu. Thieu public key/signature cua may
    chi canh bao, khong dung (siboot khong kiem tra chu ky M5)."""
    decoded = _expect_state(raw_tlv, 0x05, "M5")
    if _T_ENCRYPTED_DATA not in decoded:
        raise SignBootError("M5: missing EncryptedData")
    with session.lock:
        session_key = session.session_key
        a_int = session.device_a
    key = _cipher_key(session_key)
    try:
        plain = chacha_decrypt(key, _nonce("PS-Msg05"),
                               decoded[_T_ENCRYPTED_DATA])
    except Exception as exc:
        _log(session.state, "Pair-Setup M5: khong giai ma duoc "
             "EncryptedData (%s: %s) — bo phien nay, PIN moi o M1 toi"
             % (type(exc).__name__, exc))
        session.reset_session()
        return None
    info_tlv = _tlv_dict(plain)
    dev_ident = info_tlv.get(_T_IDENTIFIER, b"").decode(errors="replace")
    dev_pub = info_tlv.get(_T_PUBLIC_KEY, b"")
    dev_sig = info_tlv.get(_T_SIGNATURE, b"")
    dev_info = {}
    if _T_INFO in info_tlv:
        try:
            dev_info = opack_decode(info_tlv[_T_INFO]) or {}
        except Exception as exc:
            _log(session.state, "Pair-Setup M5: khong giai duoc OPACK "
                 "info cua may (%s: %s) — mat altIRK/ten may o M5 nay"
                 % (type(exc).__name__, exc))
            dev_info = {}
    if not isinstance(dev_info, dict):
        dev_info = {}
    # Peer identifier lay tu OPACK accountID (nhu siboot host.py),
    # KHONG lay tu TLV Identifier.
    peer_ident = dev_info.get("accountID") or dev_ident
    if not isinstance(peer_ident, str):
        peer_ident = dev_ident
    peer_name = dev_info.get("name") if isinstance(
        dev_info.get("name"), str) else ""
    peer_model = dev_info.get("model") if isinstance(
        dev_info.get("model"), str) else ""
    peer_udid = dev_info.get("remotepairing_udid") if isinstance(
        dev_info.get("remotepairing_udid"), str) else ""
    dev_alt_irk = dev_info.get("altIRK") if isinstance(dev_info, dict) else None
    if not dev_pub or not dev_sig:
        _log(session.state, "Pair-Setup M5: WARNING may khong gui "
             "public key hoac signature — tiep tuc (M3 da chung minh "
             "khoa phien dung)")
    else:
        a_384 = a_int.to_bytes(384, "big")
        materials = (dev_pub + dev_ident.encode() + dev_pub,
                     dev_pub + dev_ident.encode() + session.host_pub,
                     dev_pub + dev_ident.encode() + a_384)
        matched = any(ed25519_verify(dev_pub, mat, dev_sig)
                      for mat in materials)
        if matched:
            _log(session.state, "Pair-Setup M5: device signature OK (%s)"
                 % peer_ident)
        else:
            _log(session.state, "Pair-Setup M5: WARNING device signature "
                 "did not match any of 3 materials — continuing (M3 "
                 "already proved the session key)")
    import base64
    accessory = _accessory_x(session_key)
    sig = ed25519_sign(session.seed, accessory + session.identifier.encode()
                       + session.host_pub)
    m6_plain = tlv_encode([(_T_IDENTIFIER, session.identifier.encode()),
                           (_T_PUBLIC_KEY, session.host_pub),
                           (_T_SIGNATURE, sig),
                           (_T_INFO, _host_info_opack(session))])
    m6_enc = chacha_encrypt(key, _nonce("PS-Msg06"), m6_plain)
    conn.send_pairing_tlv(tlv_encode([(_T_ENCRYPTED_DATA, m6_enc),
                                      (_T_STATE, b"\x06")]))
    pairing = {
        "identifier": session.identifier,
        "device_identifier": peer_ident,
        "device_ed_public_b64": base64.b64encode(dev_pub).decode(),
        "device_alt_irk_b64": (base64.b64encode(dev_alt_irk).decode()
                               if isinstance(dev_alt_irk, (bytes, bytearray))
                               else None),
        "ed_private_seed_b64": base64.b64encode(session.seed).decode(),
        "ed_public_b64": base64.b64encode(session.host_pub).decode(),
        "alt_irk_b64": base64.b64encode(session.alt_irk).decode(),
        "peer_name": peer_name,
        "peer_model": peer_model,
        "peer_udid": peer_udid,
        "psk_b64": None,
        "shared_secret_b64": None}
    with session.lock:
        session.pairing = pairing
        session.stage = "done"
        session.done.set()
        session.m5_done.set()
    _save_pairing(session, pairing, peer_ident, peer_name, peer_model,
                  peer_udid, dev_pub, dev_alt_irk)
    set_paired = getattr(session.state, "set_paired", None)
    if callable(set_paired):
        try:
            set_paired()
        except Exception:
            pass
    _log(session.state, "Pair-Setup done — pairing saved")
    return pairing


def _save_pairing(session, pairing, peer_ident, peer_name, peer_model,
                  peer_udid, dev_pub, dev_alt_irk):
    """Luu pairing dang pairing.plist XML chuan (nhu siboot
    flow.py/identity.py): public_key/private_key/identifier/alt_irk
    + peer_* — app khac import duoc. peer identifier tu OPACK
    accountID, kem ten/model/UDID cua may. Van giu ban sao JSON
    rppairing.json de ban cu van doc duoc; _load_pairing doc plist
    truoc, JSON sau."""
    import os
    import plistlib
    record = {
        "identifier": session.identifier,
        "public_key": bytes(session.host_pub),
        "private_key": bytes(session.seed),
        "alt_irk": bytes(session.alt_irk),
        "peer_identifier": peer_ident,
        "peer_public_key": bytes(dev_pub),
        "peer_name": peer_name,
        "peer_model": peer_model,
        "peer_udid": peer_udid}
    if isinstance(dev_alt_irk, (bytes, bytearray)):
        record["peer_alt_irk"] = bytes(dev_alt_irk)
    plist_path = os.path.join(home_dir(), "pairing.plist")
    try:
        save_bytes_atomic(plist_path,
                          plistlib.dumps(record, fmt=plistlib.FMT_XML))
    except Exception as exc:
        _log(session.state, "Pair-Setup: khong luu duoc pairing.plist "
             "(%s) — van luu JSON de chay tiep" % exc)
    json_path = os.path.join(home_dir(), "rppairing.json")
    try:
        save_json(json_path, pairing)
    except Exception:
        fd = os.open(json_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        try:
            os.write(fd, json.dumps(pairing).encode())
        finally:
            os.close(fd)
        try:
            os.chmod(json_path, 0o600)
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
        if _cancelled(session):
            raise FlowCancelled("Đã hủy lúc đang chờ M3.")
        if session.done.is_set():
            if session.error:
                raise SignBootError(session.error)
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
            if decoded.get(_T_STATE) == b"\x01":
                return _handle_m1(conn, session)
            # Dien thoai co the mo ket noi moi cho M3/M5 va bat tay
            # lai truoc: chap nhan ca 3 trang thai o day, khong duoc
            # diet ket noi vi "expected M1" — truoc day M3 sau
            # handshake bi diet, dien thoai doi M4 mai nen ket o man
            # hinh nhap PIN (loi may that 12:19 08/12).
            if decoded.get(_T_STATE) == b"\x03" and session.claim(
                    "awaiting_m3", "m3_claimed"):
                return _handle_m3(conn, session, raw)
            if decoded.get(_T_STATE) == b"\x05" and session.claim(
                    "awaiting_m5", "m5_claimed"):
                return _handle_m5(conn, session, raw)
            raise SignBootError("expected M1/M3/M5 after handshake, got "
                                "State=%s" % decoded.get(_T_STATE))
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
    """TCP listener: IPv6 dual-stack first (the phone may connect via
    the advertised AAAA), then IPv4. Random port 49200-61199."""
    for _ in range(10):
        port = random.randint(LISTEN_MIN, LISTEN_MAX)
        for family, addr in ((socket.AF_INET6, ("::", port)),
                             (socket.AF_INET, ("0.0.0.0", port))):
            srv = socket.socket(family, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                if family == socket.AF_INET6:
                    try:
                        srv.setsockopt(socket.IPPROTO_IPV6,
                                       socket.IPV6_V6ONLY, 0)
                    except (OSError, AttributeError):
                        pass
                srv.bind(addr)
            except OSError:
                srv.close()
                continue
            srv.listen(BACKLOG)
            srv.settimeout(0.2)
            return srv, port
    raise SignBootError("could not open a Pair-Setup listener port "
                        "%d-%d" % (LISTEN_MIN, LISTEN_MAX))


class _PairSetupServer:
    """A Pair-Setup listener + advertiser running in the background.
    Created at tool start so the phone sees the entry before the user
    taps anything on the web page; the flow only waits for it later."""

    def __init__(self, state, timeout=TOTAL_TIMEOUT):
        self.state = state
        self.session = _Session(state)
        self.timeout = timeout
        self.deadline = time.time() + timeout
        self.srv, self.port = _listen_socket()
        self.adv = Advertiser(self.port, self.session.identifier,
                              self.session.alt_irk, state=state)
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        set_step = getattr(self.state, "set_step", None)
        if callable(set_step):
            try:
                set_step(2, "Pair-Setup — waiting for iPhone")
            except Exception:
                pass
        set_pin = getattr(self.state, "set_pin", None)
        if callable(set_pin):
            try:
                set_pin("------")
            except Exception:
                pass
        self.adv.start()
        _log(self.state, "Pair-Setup listening on port %d, advertising "
             "as %s" % (self.port, self.adv.host))
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        session = self.session
        try:
            while (time.time() < self.deadline
                   and not session.done.is_set()
                   and not self._stop.is_set()):
                try:
                    sock, addr = self.srv.accept()
                except socket.timeout:
                    continue
                except OSError as exc:
                    _log(self.state, "Pair-Setup accept error: %s" % exc)
                    continue
                _log(self.state, "Pair-Setup: connection from %s:%d"
                     % (addr[0], addr[1]))

                def _worker(s=sock, a=addr):
                    try:
                        _handle_conn(s, a, session)
                    except _PairVerifyAsked:
                        session.done.set()
                        session.pairing = "pair-verify"
                    except Exception as exc:
                        _log(self.state, "Pair-Setup worker error: %r"
                             % (exc,))

                threading.Thread(target=_worker, daemon=True).start()
        finally:
            self.adv.stop()
            try:
                self.srv.close()
            except Exception:
                pass

    def is_done(self):
        return self.session.done.is_set()

    def expired(self):
        return not self.is_done() and time.time() >= self.deadline

    def wait(self):
        """Block until paired (or the deadline). Returns the pairing
        dict. Raises SignBootError on timeout / Pair-Verify ask / 3
        wrong PINs, FlowCancelled when the user cancels."""
        session = self.session
        while not session.done.is_set():
            if _cancelled(session):
                self.stop()
                raise FlowCancelled("Đã hủy ghép nối.")
            if time.time() >= self.deadline or self._stop.is_set():
                break
            session.done.wait(0.5)
        if self._thread is not None:
            self._thread.join(timeout=5)
        if session.error:
            raise SignBootError(session.error)
        if session.pairing == "pair-verify":
            raise SignBootError("device asked for Pair-Verify (already "
                                "paired with this identity) — run again "
                                "for a fresh identity")
        if session.pairing is None:
            raise SignBootError("timed out after %d seconds waiting for "
                                "the iPhone to pair" % self.timeout)
        return session.pairing

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


def start_pair_setup(state, timeout=TOTAL_TIMEOUT):
    """Start the Pair-Setup server in the background (listener +
    advertiser). Returns a _PairSetupServer; call .wait() for the
    pairing dict. Fresh identity per run; PIN only at M1."""
    return _PairSetupServer(state, timeout).start()


def wait_pair_setup(server):
    """Wait for an already-started Pair-Setup server to finish."""
    return server.wait()


def run_pair_setup(state, timeout=TOTAL_TIMEOUT):
    """Run Pair-Setup host mode. Returns the pairing dict (also saved
    to pairing.plist + rppairing.json). Fresh identity per run; PIN
    only at M1; 3 wrong PINs fail the run."""
    return wait_pair_setup(start_pair_setup(state, timeout))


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
    # k-form co dinh g384: reset sau M3 sai khong xoay k; sai PIN 3
    # lan thi that bai ca luot chay.
    ctx = _srp_start("123456")
    assert ctx["k_form"] == "g384"

    class _FakeState:
        def __init__(self):
            self.logs = []
            self.pin = None
            self.paired = False

        def add_log(self, msg):
            self.logs.append(msg)

        def set_pin(self, pin):
            self.pin = pin

        def set_paired(self):
            self.paired = True

        def cancelled(self):
            return False

    s2 = _Session(_FakeState())
    assert not hasattr(s2, "k_form")
    s2.issue_pin()
    assert s2.srp["k_form"] == "g384"
    for _ in range(2):
        s2.reset_after_bad_m3()
        assert s2.error is None and s2.stage == "awaiting_m1"
        s2.issue_pin()
    s2.reset_after_bad_m3()
    assert s2.error and s2.done.is_set()
    print("PASS: k co dinh g384 + sai PIN 3 lan that bai luot chay")

    class _RecConn:
        def __init__(self):
            self.sent_tlv = []

        def send_pairing_tlv(self, tlv):
            self.sent_tlv.append(bytes(tlv))

    # M5: giai ma that bai -> reset phien, PIN moi o M1 toi (khong
    # ket o awaiting_m5); M5 dung nhung thieu pubkey/signature ->
    # chi canh bao, van xong; M6 gui EncryptedData truoc, State sau;
    # peer identifier lay tu OPACK accountID; pairing.plist XML +
    # JSON mirror.
    import os
    import plistlib
    import tempfile
    tmp = tempfile.mkdtemp(prefix="sb_pairsetup_test_")
    old_home = os.environ.get("SIGNBOOT_HOME")
    os.environ["SIGNBOOT_HOME"] = tmp
    try:
        st = _FakeState()
        sess = _Session(st)
        sess.issue_pin()
        sess.session_key = secrets.token_bytes(64)
        sess.device_a = 12345
        sess.stage = "awaiting_m5"
        key = _cipher_key(sess.session_key)
        bad_m5 = tlv_encode([(_T_STATE, b"\x05"),
                             (_T_ENCRYPTED_DATA, b"\x00" * 32)])
        conn = _RecConn()
        assert _handle_m5(conn, sess, bad_m5) is None
        assert sess.stage == "awaiting_m1" and sess.pin is None
        assert sess.session_key is None
        assert not conn.sent_tlv
        # Reset sau M5 loi da xoa khoa phien — dat lai khoa moi cho
        # phan M5 dung (nhu phien moi that).
        sess.session_key = secrets.token_bytes(64)
        key = _cipher_key(sess.session_key)
        dev_info = {"accountID": "PEER-ACCOUNT-ID",
                    "name": "iPhone Mock", "model": "iPhone18,2",
                    "remotepairing_udid": "UDID-1234",
                    "altIRK": bytes(range(16))}
        m5_plain = tlv_encode([(_T_IDENTIFIER, b"TLV-IDENT"),
                               (_T_INFO, opack_encode(dev_info))])
        m5_enc = chacha_encrypt(key, _nonce("PS-Msg05"), m5_plain)
        good_m5 = tlv_encode([(_T_STATE, b"\x05"),
                              (_T_ENCRYPTED_DATA, m5_enc)])
        sess.stage = "awaiting_m5"
        pairing = _handle_m5(conn, sess, good_m5)
        assert pairing["device_identifier"] == "PEER-ACCOUNT-ID"
        assert pairing["peer_name"] == "iPhone Mock"
        assert pairing["peer_model"] == "iPhone18,2"
        assert pairing["peer_udid"] == "UDID-1234"
        assert pairing["device_ed_public_b64"] == ""
        assert st.paired is True
        assert len(conn.sent_tlv) == 1
        m6_items = tlv_decode(conn.sent_tlv[0])
        assert m6_items[0][0] == _T_ENCRYPTED_DATA
        assert m6_items[1][0] == _T_STATE
        m6_plain = tlv_decode(chacha_decrypt(
            key, _nonce("PS-Msg06"), dict(m6_items)[_T_ENCRYPTED_DATA]))
        assert dict(m6_plain)[_T_IDENTIFIER] == sess.identifier.encode()
        with open(os.path.join(tmp, "pairing.plist"), "rb") as f:
            rec = plistlib.load(f)
        assert rec["identifier"] == sess.identifier
        assert rec["public_key"] == sess.host_pub
        assert rec["private_key"] == sess.seed
        assert rec["alt_irk"] == sess.alt_irk
        assert rec["peer_identifier"] == "PEER-ACCOUNT-ID"
        assert rec["peer_name"] == "iPhone Mock"
        assert rec["peer_model"] == "iPhone18,2"
        assert rec["peer_udid"] == "UDID-1234"
        assert rec["peer_alt_irk"] == bytes(range(16))
        with open(os.path.join(tmp, "rppairing.json"),
                  encoding="utf-8") as f:
            mirror = json.load(f)
        assert mirror["device_identifier"] == "PEER-ACCOUNT-ID"
        print("PASS: M5 sai tag reset phien + M5 thieu key chi canh bao "
              "+ M6 EncryptedData truoc + pairing.plist XML")
    finally:
        if old_home is None:
            os.environ.pop("SIGNBOOT_HOME", None)
        else:
            os.environ["SIGNBOOT_HOME"] = old_home
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    # --- v12.4: M3/M5 sau handshake tren ket noi moi ---
    # Dien thoai co the mo ket noi moi cho M3/M5 va bat tay lai
    # truoc: truoc day tool diet ket noi vi "expected M1 after
    # handshake", dien thoai doi M4 mai nen ket o man hinh nhap
    # PIN (may that 12:19 08/12). Test dung socketpair that.
    import base64 as _b64

    def _send_frame(sock, obj):
        data = json.dumps(obj, sort_keys=True,
                          separators=(",", ":")).encode()
        sock.sendall(MAGIC + struct.pack(">H", len(data)) + data)

    def _recv_frame(sock):
        hdr = b""
        while len(hdr) < 11:
            chunk = sock.recv(11 - len(hdr))
            assert chunk, "tool dong ket noi giua chung"
            hdr += chunk
        assert hdr[:9] == MAGIC
        (n,) = struct.unpack(">H", hdr[9:11])
        raw = b""
        while len(raw) < n:
            raw += sock.recv(n - len(raw))
        return json.loads(raw.decode())

    def _hs_frame():
        return {"message": {"plain": {"_0": {"request": {"_0": {
            "handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": False},
                "wireProtocolVersion": 26}}}}}}},
            "originatedBy": "host", "sequenceNumber": 0}

    def _pairing_frame2(tlv):
        return {"message": {"plain": {"_0": {"event": {"_0": {
            "pairingData": {"_0": {
                "data": _b64.b64encode(tlv).decode(),
                "startNewSession": False,
                "kind": "setupManualPairing"}}}}}}}}

    def _run_tool(sock, sess, errors):
        try:
            _handle_conn(sock, ("127.0.0.1", 1), sess)
        except Exception as exc:  # noqa: BLE001 - tra ve main thread
            errors.append(exc)

    # (1) M3 sau handshake: proof sai -> M4 loi, khong diet ket noi.
    _st = _FakeState()
    _sess = _Session(_st)
    _sess.issue_pin()
    _sess.stage = "awaiting_m3"
    _tool, _phone = socket.socketpair()
    _phone.settimeout(10)
    _errs = []
    _th = threading.Thread(target=_run_tool, args=(_tool, _sess, _errs),
                           daemon=True)
    _th.start()
    _send_frame(_phone, _hs_frame())
    _resp = _recv_frame(_phone)
    assert "response" in _resp["message"]["plain"]["_0"], _resp
    _m3 = tlv_encode([(_T_STATE, b"\x03"),
                      (_T_PUBLIC_KEY, bytes(range(32))),
                      (_T_PROOF, bytes(range(32, 64)))])
    _send_frame(_phone, _pairing_frame2(_m3))
    _m4 = _recv_frame(_phone)
    _m4_tlv = _tlv_dict(_extract_tlv(_m4))
    assert _m4_tlv.get(_T_STATE) == b"\x04", _m4_tlv
    assert _T_ERROR in _m4_tlv, _m4_tlv
    _th.join(timeout=5)
    assert not _errs, _errs
    _phone.close()
    print("PASS: M3 sau handshake duoc xu ly (M4 loi), khong diet "
          "ket noi")
    # (2) M5 sau handshake: thieu pubkey/signature -> chi canh bao,
    # M6 gui, pairing luu.
    _tmp3 = tempfile.mkdtemp(prefix="sb_pairsetup_hs5_")
    _old_home3 = os.environ.get("SIGNBOOT_HOME")
    os.environ["SIGNBOOT_HOME"] = _tmp3
    try:
        _st2 = _FakeState()
        _sess2 = _Session(_st2)
        _sess2.session_key = secrets.token_bytes(64)
        _sess2.device_a = 999
        _sess2.stage = "awaiting_m5"
        _key2 = _cipher_key(_sess2.session_key)
        _dev_info2 = {"accountID": "PEER-HS5", "name": "iPhone HS5",
                      "model": "iPhone18,2",
                      "remotepairing_udid": "UDID-HS5",
                      "altIRK": bytes(range(16))}
        _m5_plain = tlv_encode([(_T_IDENTIFIER, b"TLV-HS5"),
                                (_T_INFO, opack_encode(_dev_info2))])
        _m5_enc = chacha_encrypt(_key2, _nonce("PS-Msg05"), _m5_plain)
        _m5 = tlv_encode([(_T_STATE, b"\x05"),
                          (_T_ENCRYPTED_DATA, _m5_enc)])
        _tool2, _phone2 = socket.socketpair()
        _phone2.settimeout(10)
        _errs2 = []
        _th2 = threading.Thread(target=_run_tool,
                                args=(_tool2, _sess2, _errs2),
                                daemon=True)
        _th2.start()
        _send_frame(_phone2, _hs_frame())
        _resp2 = _recv_frame(_phone2)
        assert "response" in _resp2["message"]["plain"]["_0"], _resp2
        _send_frame(_phone2, _pairing_frame2(_m5))
        _m6 = _recv_frame(_phone2)
        _m6_items = tlv_decode(_extract_tlv(_m6))
        assert _m6_items[0][0] == _T_ENCRYPTED_DATA
        assert _m6_items[1][0] == _T_STATE
        assert dict(_m6_items)[_T_STATE] == b"\x06"
        _th2.join(timeout=5)
        assert not _errs2, _errs2
        assert _st2.paired is True
        with open(os.path.join(_tmp3, "pairing.plist"), "rb") as f:
            _rec = plistlib.load(f)
        assert _rec["peer_identifier"] == "PEER-HS5"
        _phone2.close()
        print("PASS: M5 sau handshake duoc xu ly (M6 gui, pairing luu)")
    finally:
        if _old_home3 is None:
            os.environ.pop("SIGNBOOT_HOME", None)
        else:
            os.environ["SIGNBOOT_HOME"] = _old_home3
        import shutil
        shutil.rmtree(_tmp3, ignore_errors=True)
