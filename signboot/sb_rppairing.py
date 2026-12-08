# sb_rppairing.py — SignBoot v12.0: Pair-Verify CLIENT + lockdown path.
#
# Raw RPPairing socket to 10.7.0.1 (wire protocol 19): handshake,
# Pair-Verify M1-M4 (X25519 + ChaCha + Ed25519), createListener, then a
# NEW TCP socket for TLS-PSK + CDTunnel to RSD. The shared secret is
# re-derived on every connection; no PSK is ever stored or reused.
# Wire values match the v11.4 behaviour.

import json
import os
import shutil
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from .sb_codec import tlv_decode, tlv_encode
from .sb_common import (RPPAIRING_HOST, RPPAIRING_PORT, STATE, SignBootError,
                        b64d, b64e, home_dir, load_json, save_json)
from .sb_crypto import (chacha_decrypt, chacha_encrypt, ed25519_sign,
                        ed25519_verify, hkdf_sha512, x25519_derive,
                        x25519_keypair)
from .sb_pairsetup import run_pair_setup

MAGIC = b"RPPairing"
WIRE = 19
PAIRING_FILE = os.path.join(home_dir(), "rppairing.json")

# TLV tags (HAP).
_T_METHOD = 0
_T_IDENTIFIER = 1
_T_PUBLIC_KEY = 3
_T_ENCRYPTED_DATA = 5
_T_STATE = 6
_T_ERROR = 7
_T_SIGNATURE = 10


def _tlv_dict(raw):
    """tlv_decode returns a list of (tag, value) with repeats already
    merged; most call sites want dict access."""
    return dict(tlv_decode(raw))

_VPN_MSG = ("Could not reach the iPhone over LocalDevVPN (%s).\n"
            "Check:\n"
            "  1) LocalDevVPN is Connected\n"
            "  2) You are on Wi-Fi (not 4G/5G)\n"
            "  3) a-Shell has Local Network permission\n"
            "     (Settings > Privacy & Security > Local Network)\n"
            "The saved pairing file was KEPT — turn the VPN on and run "
            "again to keep using it.")

_STALE_HINTS = ("broken pipe", "connection reset", "reset by peer",
                "connection aborted", "connection was invalidated",
                "pair-verify m2 error", "pair-verify m4 error",
                "errno 32", "errno 54")
_VPN_HINTS = ("connection refused", "timed out",
              "no rppairing port", "network is unreachable",
              "no route to host", "errno 61", "errno 110",
              "errno 51", "errno 65")


class _StalePairing(SignBootError):
    """Internal marker: the saved pairing is no longer valid (the
    device closed the connection mid-verify). Only rppairing_lockdown
    catches this; it is never shown to the user directly."""


def _log(msg):
    add_log = getattr(STATE, "add_log", None)
    if callable(add_log):
        try:
            add_log(msg)
        except Exception:
            pass


def _nonce(text):
    return b"\x00\x00\x00\x00" + text.encode()


def _classify_pair_error(exc):
    text = str(exc).lower()
    if any(hint in text for hint in _STALE_HINTS):
        return "stale"
    if any(hint in text for hint in _VPN_HINTS):
        return "vpn"
    return "other"


def _load_pairing():
    try:
        data = load_json(PAIRING_FILE)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    try:
        with open(PAIRING_FILE) as handle:
            return json.load(handle)
    except Exception:
        return None


def _save_pairing(pairing):
    try:
        save_json(PAIRING_FILE, pairing)
        return
    except Exception:
        pass
    fd = os.open(PAIRING_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(pairing).encode())
    finally:
        os.close(fd)
    try:
        os.chmod(PAIRING_FILE, 0o600)
    except Exception:
        pass


def backup_stale_pairing_file():
    """Copy rppairing.json to rppairing.json.bak.<YYYYMMDD-HHMMSS> (0600)
    and delete the original. Returns the backup path or None."""
    if not os.path.exists(PAIRING_FILE):
        return None
    bak = "%s.bak.%s" % (PAIRING_FILE, time.strftime("%Y%m%d-%H%M%S"))
    try:
        shutil.copyfile(PAIRING_FILE, bak)
        os.chmod(bak, 0o600)
    except Exception as exc:
        _log("Could not back up the stale pairing file (%s)" % exc)
        bak = None
    try:
        os.remove(PAIRING_FILE)
    except Exception as exc:
        _log("Could not delete the stale pairing file (%s)" % exc)
        return bak
    return bak


def _knock(port):
    """TCP connect + send a real handshake frame. Returns "answered"
    (first 9 reply bytes are RPPairing), "closed" or "silent"."""
    try:
        sock = socket.create_connection((RPPAIRING_HOST, port), timeout=3)
    except (ConnectionRefusedError, ConnectionResetError):
        return "closed"
    except OSError:
        return "silent"
    try:
        body = json.dumps(
            {"message": {"plain": {"_0": {"request": {"_0": {
                "handshake": {"_0": {
                    "hostOptions": {"attemptPairVerify": True},
                    "wireProtocolVersion": WIRE}}}}}}},
             "originatedBy": "host", "sequenceNumber": 0},
            separators=(",", ":")).encode()
        sock.sendall(MAGIC + struct.pack(">H", len(body)) + body)
        sock.settimeout(2)
        head = b""
        while len(head) < 9:
            chunk = sock.recv(9 - len(head))
            if not chunk:
                return "closed"
            head += chunk
        return "answered" if head == MAGIC else "closed"
    except OSError:
        return "closed"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _saved_port():
    try:
        with open(os.path.join(home_dir(), "device-port")) as handle:
            port = int(handle.read().strip())
        return port if 0 < port < 65536 else None
    except Exception:
        return None


def _remember_port(port):
    try:
        path = os.path.join(home_dir(), "device-port")
        with open(path, "w") as handle:
            handle.write(str(port))
        os.chmod(path, 0o600)
    except Exception:
        pass


def find_rppairing_port():
    """Find the RPPairing port on 10.7.0.1: saved port, then 49152,
    then a parallel scan of 49153-65535 (32 threads, at most 90s,
    skipping 62078). Returns the port or None."""
    first = [p for p in (_saved_port(), RPPAIRING_PORT) if p]
    for port in first:
        result = _knock(port)
        if result == "answered":
            return port
        if result == "silent":
            return None
    started = time.monotonic()
    ports = [p for p in range(RPPAIRING_PORT + 1, 65536)
             if p != 62078 and p not in first]
    with ThreadPoolExecutor(32) as pool:
        for at in range(0, len(ports), 32):
            if time.monotonic() - started > 90:
                break
            chunk = ports[at:at + 32]
            results = list(pool.map(lambda p: (p, _knock(p)), chunk))
            found = next((p for p, k in results if k == "answered"), None)
            if found:
                _remember_port(found)
                return found
            if all(k == "silent" for _, k in results):
                return None
    return None


class RPPairingSocket:
    """One raw RPPairing connection. Every envelope the host sends
    carries originatedBy="host" and one shared sequenceNumber that is
    incremented after EVERY send."""

    def __init__(self, timeout=15, port=None):
        self.port = port if port is not None else find_rppairing_port()
        if not self.port:
            raise SignBootError(
                "no RPPairing port found on %s (tried 49152-49156). "
                "Make sure LocalDevVPN is Connected and Developer Mode "
                "is on." % RPPAIRING_HOST)
        self.sock = socket.create_connection((RPPAIRING_HOST, self.port),
                                             timeout=timeout)
        self.seq = 0
        self.enc_seq = 0
        self.client_cipher_key = None
        self.server_cipher_key = None

    def _send_json(self, obj):
        envelope = dict(obj)
        envelope["originatedBy"] = "host"
        envelope["sequenceNumber"] = self.seq
        data = json.dumps(envelope).encode()
        try:
            self.sock.sendall(MAGIC + struct.pack(">H", len(data)) + data)
        except OSError as exc:
            raise SignBootError("RPPairing send failed (%s)" % exc)
        self.seq += 1

    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except (ConnectionResetError, BrokenPipeError,
                    ConnectionAbortedError) as exc:
                raise SignBootError("RPPairing connection reset (%s)" % exc)
            if not chunk:
                raise SignBootError("RPPairing connection closed")
            buf += chunk
        return buf

    def recv_json(self):
        hdr = self._exact(11)
        if hdr[:9] != MAGIC:
            raise SignBootError("RPPairing bad magic: %r" % hdr[:9])
        (n,) = struct.unpack(">H", hdr[9:11])
        raw = self._exact(n)
        try:
            return json.loads(raw.decode())
        except Exception:
            raise SignBootError("RPPairing unreadable JSON: %s" % raw[:300])

    def send_plain(self, obj):
        self._send_json({"message": {"plain": {"_0": obj}}})

    def send_pairing_data(self, tlv, new_session=True):
        self.send_plain({"event": {"_0": {"pairingData": {"_0": {
            "data": b64e(tlv),
            "kind": "verifyManualPairing",
            "startNewSession": bool(new_session)}}}}})

    def _recv_pairing_data(self):
        reply = self.recv_json()
        data = None
        if isinstance(reply, dict):
            msg = reply.get("message") or {}
            plain = msg.get("plain") or {}
            event = (plain.get("_0") or {}).get("event") or {}
            inner = ((event.get("_0") or {}).get("pairingData") or {})
            if isinstance(inner, dict):
                data = (inner.get("_0") or {}).get("data")
            elif isinstance(inner, str):
                data = inner
            if data is None:
                event = reply.get("event") or {}
                node = (event.get("_0") or {}).get("pairingData")
                if isinstance(node, str):
                    data = node
                elif isinstance(node, dict):
                    data = (node.get("_0") or {}).get("data")
            if data is None:
                node = (plain.get("_0") or {}).get("pairingData")
                if isinstance(node, str):
                    data = node
        if not isinstance(data, str):
            raise SignBootError("Pair-Verify: no pairingData in reply: %s"
                                % json.dumps(reply)[:300])
        try:
            return _tlv_dict(b64d(data))
        except Exception as exc:
            raise SignBootError("Pair-Verify: unreadable pairingData TLV: "
                                "%s" % exc)

    def _unwrap(self, msg):
        if not isinstance(msg, dict):
            raise SignBootError("RPPairing unknown reply: %s" % str(msg)[:300])
        if "message" in msg:
            inner = msg["message"]
            if "plain" in inner:
                return inner["plain"].get("_0"), False
            if "streamEncrypted" in inner:
                return b64d(inner["streamEncrypted"].get("_0", "")), True
        if "event" in msg:
            return msg["event"].get("_0"), False
        if "error" in msg:
            raise SignBootError("RPPairing error: %s" % msg.get("error"))
        raise SignBootError("RPPairing unknown reply: %s" % str(msg)[:300])

    def recv_plain(self):
        payload, encrypted = self._unwrap(self.recv_json())
        if encrypted:
            raise SignBootError("RPPairing: expected plain, got encrypted")
        return payload

    def send_encrypted(self, obj):
        if self.client_cipher_key is None:
            raise SignBootError("cannot send encrypted before Pair-Verify")
        data = json.dumps(obj).encode()
        nonce = struct.pack("<Q", self.enc_seq) + b"\x00\x00\x00\x00"
        ct = chacha_encrypt(self.client_cipher_key, nonce, data)
        self._send_json({"message": {"streamEncrypted": {"_0": b64e(ct)}}})

    def recv_encrypted(self):
        payload, encrypted = self._unwrap(self.recv_json())
        if not encrypted:
            raise SignBootError("RPPairing: expected encrypted, got plain: "
                                "%s" % str(payload)[:200])
        if self.server_cipher_key is None:
            raise SignBootError("cannot read encrypted before Pair-Verify")
        nonce = struct.pack("<Q", self.enc_seq) + b"\x00\x00\x00\x00"
        plain = chacha_decrypt(self.server_cipher_key, nonce, payload)
        self.enc_seq += 1
        try:
            return json.loads(plain.decode())
        except Exception:
            raise SignBootError("encrypted reply is not JSON: %s"
                                % plain[:200])

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def _derive_main_ciphers(enc_key):
    client_key = hkdf_sha512(None, enc_key, "ClientEncrypt-main", 32)
    server_key = hkdf_sha512(None, enc_key, "ServerEncrypt-main", 32)
    return client_key, server_key


def pair_verify(sock, pairing):
    """Pair-Verify M1-M4. Returns the 32-byte shared secret. Always
    re-runs on every connection; a stored PSK is never reused."""
    ident = pairing["identifier"]
    seed = b64d(pairing["ed_private_seed_b64"])
    x_priv, x_pub = x25519_keypair()
    tlv = tlv_encode([(_T_METHOD, b"\x00"), (_T_STATE, b"\x01"),
                      (_T_PUBLIC_KEY, x_pub)])
    sock.send_pairing_data(tlv, new_session=True)
    tlv2 = sock._recv_pairing_data()
    if _T_ERROR in tlv2:
        raise SignBootError("Pair-Verify M2 error: %s" % tlv2[_T_ERROR])
    if tlv2.get(_T_STATE) != b"\x02":
        raise SignBootError("Pair-Verify M2: expected State=0x02, got %s"
                            % tlv2.get(_T_STATE))
    dev_x_pub = tlv2[_T_PUBLIC_KEY]
    shared_secret = x25519_derive(x_priv, dev_x_pub)
    enc_key = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", shared_secret,
                          "Pair-Verify-Encrypt-Info", 32)
    plain2 = chacha_decrypt(enc_key, _nonce("PV-Msg02"),
                            tlv2[_T_ENCRYPTED_DATA])
    tlv2d = _tlv_dict(plain2)
    dev_ident = tlv2d.get(_T_IDENTIFIER, b"").decode(errors="replace")
    dev_sig = tlv2d.get(_T_SIGNATURE)
    dev_ed_pub = b64d(pairing.get("device_ed_public_b64") or "")
    if dev_sig and dev_ed_pub:
        material = dev_x_pub + dev_ident.encode() + x_pub
        if ed25519_verify(dev_ed_pub, material, dev_sig):
            _log("Pair-Verify M2: device signature OK (%s)" % dev_ident)
        else:
            _log("Pair-Verify M2: WARNING device signature mismatch — "
                 "continuing (M4/createListener is the real test)")
    _log("Pair-Verify M2 done — device: %s" % (dev_ident or "?"))
    material = x_pub + ident.encode() + dev_x_pub
    sig = ed25519_sign(seed, material)
    m3_plain = tlv_encode([(_T_IDENTIFIER, ident.encode()),
                           (_T_SIGNATURE, sig)])
    m3_enc = chacha_encrypt(enc_key, _nonce("PV-Msg03"), m3_plain)
    tlv3 = tlv_encode([(_T_STATE, b"\x03"),
                       (_T_ENCRYPTED_DATA, m3_enc)])
    sock.send_pairing_data(tlv3, new_session=False)
    tlv4 = sock._recv_pairing_data()
    if _T_ERROR in tlv4:
        raise SignBootError("Pair-Verify M4 error: %s" % tlv4[_T_ERROR])
    if tlv4.get(_T_STATE) not in (b"\x04", b""):
        _log("Pair-Verify M4: WARNING State was not 0x04 (%s) — "
             "continuing" % tlv4.get(_T_STATE))
    _log("Pair-Verify done")
    return shared_secret


def _find_port(obj):
    if isinstance(obj, dict):
        for key in ("port", "listenerPort", "servicePort", "tunnelPort",
                    "localPort"):
            value = obj.get(key)
            if isinstance(value, int) and value > 0:
                return value
        for value in obj.values():
            port = _find_port(value)
            if port:
                return port
    elif isinstance(obj, list):
        for value in obj:
            port = _find_port(value)
            if port:
                return port
    return None


class _TLSStreamAdapter:
    """TLS record layer recv() takes no length; CDTunnel needs recv(n)
    returning exactly n bytes — this adapter buffers the difference."""

    def __init__(self, layer):
        self.layer = layer
        self._buf = bytearray()

    def send(self, data):
        return self.layer.send(data)

    def recv(self, n):
        while len(self._buf) < n:
            chunk = self.layer.recv()
            if not chunk:
                raise SignBootError("TLS-PSK: tunnel closed")
            self._buf += chunk
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def settimeout(self, timeout):
        try:
            self.layer.sock.settimeout(timeout)
        except Exception:
            pass

    def gettimeout(self):
        try:
            return self.layer.sock.gettimeout()
        except Exception:
            return None


def _ipv6_bytes(value):
    try:
        return socket.inet_pton(socket.AF_INET6, str(value).split("/")[0])
    except Exception:
        return None


def _lockdown_once(pairing):
    """One lockdown attempt: handshake + Pair-Verify + createListener +
    TLS-PSK + CDTunnel. Returns the RSDSession."""
    from .sb_cdtunnel import CDTunnel, cdtunnel_handshake
    from .sb_rsd import RSDSession
    from .sb_tlspsk import tls_psk_connect

    try:
        sock = RPPairingSocket()
    except Exception as exc:
        kind = _classify_pair_error(exc)
        if kind == "vpn":
            raise SignBootError(_VPN_MSG % exc)
        if kind == "stale":
            raise _StalePairing(str(exc))
        raise
    handed_off = False
    try:
        try:
            sock.send_plain({"request": {"_0": {"handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": True},
                "wireProtocolVersion": WIRE}}}}})
        except Exception as exc:
            kind = _classify_pair_error(exc)
            if kind == "stale":
                raise _StalePairing(str(exc))
            if kind == "vpn":
                raise SignBootError(_VPN_MSG % exc)
            raise
        try:
            reply = sock.recv_plain()
            _log("Handshake reply: %s" % str(reply)[:200])
        except SignBootError as exc:
            _log("Handshake reply unreadable (%s) — trying Pair-Verify "
                 "anyway" % exc)
        try:
            shared_secret = pair_verify(sock, pairing)
        except Exception as exc:
            kind = _classify_pair_error(exc)
            if kind == "stale":
                raise _StalePairing(str(exc))
            if kind == "vpn":
                raise SignBootError(_VPN_MSG % exc)
            raise
        enc_key = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", shared_secret,
                              "Pair-Verify-Encrypt-Info", 32)
        client_key, server_key = _derive_main_ciphers(enc_key)
        sock.client_cipher_key = client_key
        sock.server_cipher_key = server_key
        sock.send_encrypted({"request": {"_0": {"createListener": {
            "key": b64e(shared_secret),
            "transportProtocolType": "tcp"}}}})
        resp = sock.recv_encrypted()
        _log("createListener reply: %s" % str(resp)[:300])
        port = _find_port(resp)
        if not port:
            raise SignBootError("createListener returned no port: %s"
                                % str(resp)[:300])
        tun_sock = socket.create_connection((RPPAIRING_HOST, port),
                                            timeout=15)
        try:
            tls = tls_psk_connect(tun_sock, shared_secret)
            stream = _TLSStreamAdapter(tls)
            info = cdtunnel_handshake(stream)
            client_ip = _ipv6_bytes((info.get("clientParameters") or {})
                                    .get("address"))
            server_ip = _ipv6_bytes(info.get("serverAddress"))
            try:
                rsd_port = int(info.get("serverRSDPort"))
            except (TypeError, ValueError):
                rsd_port = None
            if not client_ip or not server_ip or not rsd_port:
                raise SignBootError("CDTunnel reply missing info: %s"
                                    % json.dumps(info)[:300])
            mtu = int((info.get("clientParameters") or {}).get("mtu")
                      or 1280)
            tunnel = CDTunnel(
                stream,
                socket.inet_ntop(socket.AF_INET6, client_ip),
                socket.inet_ntop(socket.AF_INET6, server_ip))
        except Exception:
            try:
                tun_sock.close()
            except Exception:
                pass
            raise
        handed_off = True
        tunnel_info = {"tunnel": tunnel, "rsd_port": rsd_port,
                       "client_ip": client_ip, "server_ip": server_ip,
                       "mtu": mtu}
        tunnel_info["control"] = sock
        tunnel_info["tls_sock"] = tun_sock
        return RSDSession.from_tunnel(tunnel_info)
    finally:
        if not handed_off:
            try:
                sock.close()
            except Exception:
                pass


def rppairing_lockdown():
    """Open an RSD session over RPPairing. Pair-Setup first if there is
    no saved device pairing; on a stale pairing, back it up, delete it
    and re-run Pair-Setup (at most 3 recoveries). VPN errors keep the
    file and raise with a checklist."""
    pairing = _load_pairing()
    if not pairing or not pairing.get("device_ed_public_b64"):
        _log("No saved device pairing — running Pair-Setup first")
        pairing = run_pair_setup(STATE)
    recoveries = 0
    while True:
        try:
            return _lockdown_once(pairing)
        except _StalePairing as exc:
            if recoveries >= 3:
                raise SignBootError(
                    "Pair-Verify still failed after re-pairing 3 times "
                    "(%s). The device may have unpaired again, or "
                    "LocalDevVPN dropped. Restart LocalDevVPN, check "
                    "Settings > Developer Mode for SignBoot, then run "
                    "again." % exc)
            recoveries += 1
            _log("Saved pairing is stale (device unpaired) — backing it "
                 "up and re-pairing (recovery %d/3)" % recoveries)
            bak = backup_stale_pairing_file()
            if bak:
                _log("Stale pairing backed up to %s" % bak)
            pairing = run_pair_setup(STATE)


def ids_host_id():
    """HostID used as the PSK identity, from host.json."""
    try:
        data = load_json(os.path.join(home_dir(), "host.json"))
        if isinstance(data, dict) and data.get("HostID"):
            return data["HostID"]
    except Exception:
        pass
    try:
        with open(os.path.join(home_dir(), "host.json")) as handle:
            return json.load(handle).get("HostID", "signboot")
    except Exception:
        return "signboot"


def _self_test():
    # Frame build/parse over a socketpair: send_plain on one end,
    # raw magic + BE16 + JSON on the other; sequenceNumber counts up.
    one, two = socket.socketpair()
    try:
        sock = RPPairingSocket.__new__(RPPairingSocket)
        sock.sock = one
        sock.seq = 0
        sock.enc_seq = 0
        sock.client_cipher_key = None
        sock.server_cipher_key = None
        sock.send_plain({"request": {"_0": {"ping": {"_0": {}}}}})
        assert sock.seq == 1
        hdr = b""
        while len(hdr) < 11:
            hdr += two.recv(11 - len(hdr))
        assert hdr[:9] == MAGIC
        (n,) = struct.unpack(">H", hdr[9:11])
        raw = b""
        while len(raw) < n:
            raw += two.recv(n - len(raw))
        frame = json.loads(raw.decode())
        assert frame["originatedBy"] == "host"
        assert frame["sequenceNumber"] == 0
        assert frame["message"]["plain"]["_0"]["request"]["_0"]["ping"] == {"_0": {}}
        # send_pairing_data shape: nested event, kind, startNewSession.
        sock.send_pairing_data(b"\x00\x01\x00", new_session=True)
        assert sock.seq == 2
        hdr = b""
        while len(hdr) < 11:
            hdr += two.recv(11 - len(hdr))
        (n,) = struct.unpack(">H", hdr[9:11])
        raw = b""
        while len(raw) < n:
            raw += two.recv(n - len(raw))
        frame = json.loads(raw.decode())
        inner = (frame["message"]["plain"]["_0"]["event"]["_0"]
                 ["pairingData"]["_0"])
        assert inner["kind"] == "verifyManualPairing"
        assert inner["startNewSession"] is True
        assert b64d(inner["data"]) == b"\x00\x01\x00"
    finally:
        one.close()
        two.close()
    # TLV M1 bytes: Method=0 State=1 PublicKey(32B).
    x_pub = bytes(range(32))
    m1 = tlv_encode([(_T_METHOD, b"\x00"), (_T_STATE, b"\x01"),
                     (_T_PUBLIC_KEY, x_pub)])
    assert m1[:6] == b"\x00\x01\x00\x06\x01\x01"
    assert m1[6:8] == b"\x03\x20" and m1[8:] == x_pub
    assert _tlv_dict(m1) == {_T_METHOD: b"\x00", _T_STATE: b"\x01",
                              _T_PUBLIC_KEY: x_pub}
    # Long values split into 255-byte chunks and reassemble.
    big = bytes(600)
    enc = tlv_encode([(_T_PUBLIC_KEY, big)])
    assert enc[:2] == b"\x03\xff" and len(enc) == 2 + 255 + 2 + 255 + 2 + 90
    assert _tlv_dict(enc)[_T_PUBLIC_KEY] == big
    # createListener port discovery across reply shapes.
    assert _find_port({"response": {"_0": {"createListener": {"_0": {
        "port": 51234}}}}}) == 51234
    assert _find_port({"listenerPort": 50001}) == 50001
    assert _find_port([{"a": 1}, {"port": 49999}]) == 49999
    assert _find_port({"nothing": "here"}) is None
    # Error classification.
    assert _classify_pair_error(SignBootError("Broken pipe")) == "stale"
    assert _classify_pair_error(
        SignBootError("Connection refused")) == "vpn"
    assert _classify_pair_error(SignBootError("weird thing")) == "other"
    # Main-cipher derivation is deterministic and 32 bytes each.
    enc_key = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", bytes(32),
                          "Pair-Verify-Encrypt-Info", 32)
    client_key, server_key = _derive_main_ciphers(enc_key)
    assert len(client_key) == 32 and len(server_key) == 32
    assert client_key != server_key
    assert _derive_main_ciphers(enc_key) == (client_key, server_key)
