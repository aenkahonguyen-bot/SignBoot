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
import subprocess
import threading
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
PLIST_FILE = os.path.join(home_dir(), "pairing.plist")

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

# Loi rieng cua route(): Wi-Fi va VPN la 2 loi khac nhau, khong
# dung chung 1 thong bao VPN chung chung (siboot session.py).
NO_WIFI = "Not on Wi-Fi. Join Wi-Fi and try again."
NO_VPN = "LocalDevVPN is not connected. Open it and tap Connect."


def _wifi_joined():
    """en0 co dia chi IPv4 khong (siboot netinfo.wifi_joined).
    True/False chac chan; None neu khong doc duoc ifconfig."""
    try:
        proc = subprocess.run(["ifconfig"], capture_output=True, text=True,
                              timeout=5)
    except Exception:
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    in_en0 = False
    saw_en0 = False
    for line in proc.stdout.splitlines():
        if line and not line[0].isspace():
            in_en0 = line.startswith("en0:")
            if in_en0:
                saw_en0 = True
            continue
        if in_en0 and line.strip().startswith("inet "):
            addr = line.strip().split()[1]
            if not addr.startswith("169.254."):
                return True
    if not saw_en0:
        return None
    return False


def _udp_echo(host, data, wait, port=None):
    """UDP echo: datagram toi host:port co tra ve khong (LocalDevVPN
    tra lai moi goi IPv4 cho 10.7.0.1 — siboot session.py udp_echo).
    port=None: tu chon cong nhu siboot (49152-65535, tru 62078)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if port is None:
            for _ in range(8):
                port = 49152 + int.from_bytes(os.urandom(2), "big") % 16383
                if port == 62078:
                    continue
                try:
                    sock.bind(("0.0.0.0", port))
                    break
                except OSError:
                    continue
            else:
                raise OSError("no free UDP port")
        sock.connect((host, port))
        sock.send(data)
        end = time.monotonic() + wait
        got = b""
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return False
            sock.settimeout(left)
            try:
                got += sock.recv(256)
            except socket.timeout:
                return False
            except ConnectionRefusedError:
                return False
            if data in got:
                return True
    finally:
        sock.close()


def route(host=RPPAIRING_HOST, wifi_check=None):
    """None neu Wi-Fi + LocalDevVPN deu co, khong thi NO_WIFI/NO_VPN
    (siboot session.py route(): en0 truoc, roi UDP echo 10.7.0.1).
    wifi_check: ham tra True/False/None (chi de test)."""
    joined = wifi_check() if wifi_check is not None else _wifi_joined()
    if joined is False:
        _log("device: not on Wi-Fi (no IPv4 address on en0)")
        return NO_WIFI
    # Thu 2 lan: vua ve foreground, lan dau co the di dau mat trong
    # luc LocalDevVPN quay lai (siboot session.py).
    for _ in range(2):
        word = ("signboot %s" % os.urandom(8).hex()).encode()
        try:
            if _udp_echo(host, word, 0.6):
                return None
            _log("device: nothing came back from %s" % host)
        except OSError as exc:
            _log("device: %s: %s" % (host, exc))
        time.sleep(0.3)
    return NO_VPN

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


def _plist_to_pairing(record):
    """Doi pairing.plist XML chuan (siboot) ve dang dict JSON ma
    pair_verify/rppairing_lockdown dung. Tra None neu thieu khoa
    bat buoc."""
    import base64

    def _b64(value):
        if isinstance(value, (bytes, bytearray)):
            return base64.b64encode(bytes(value)).decode()
        return value if isinstance(value, str) else None

    try:
        ident = record["identifier"]
        seed = record["private_key"]
        host_pub = record["public_key"]
        alt_irk = record["alt_irk"]
        dev_pub = record["peer_public_key"]
    except Exception:
        return None
    if isinstance(ident, (bytes, bytearray)):
        ident = bytes(ident).decode(errors="replace")
    return {
        "identifier": ident,
        "device_identifier": record.get("peer_identifier", ""),
        "device_ed_public_b64": _b64(dev_pub),
        "device_alt_irk_b64": _b64(record.get("peer_alt_irk")),
        "ed_private_seed_b64": _b64(seed),
        "ed_public_b64": _b64(host_pub),
        "alt_irk_b64": _b64(alt_irk),
        "peer_name": record.get("peer_name", ""),
        "peer_model": record.get("peer_model", ""),
        "peer_udid": record.get("peer_udid", ""),
        "psk_b64": None,
        "shared_secret_b64": None}


def _load_pairing():
    """Doc pairing.plist truoc (dang chuan tu v12.2), roi JSON
    rppairing.json cu. JSON chi de lap cac truong plist khong co
    (psk/shared_secret neu tung duoc luu)."""
    import plistlib
    pairing = None
    try:
        with open(PLIST_FILE, "rb") as handle:
            pairing = _plist_to_pairing(plistlib.load(handle))
    except Exception:
        pairing = None
    for loader in (lambda: load_json(PAIRING_FILE),
                   lambda: json.load(open(PAIRING_FILE))):
        try:
            data = loader()
        except Exception:
            continue
        if isinstance(data, dict):
            if pairing is None:
                return data
            for key in ("psk_b64", "shared_secret_b64"):
                if data.get(key):
                    pairing[key] = data[key]
            return pairing
    return pairing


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
    """Copy rppairing.json + pairing.plist to *.bak.<YYYYMMDD-HHMMSS>
    (0600) and delete the originals. Returns the JSON backup path
    (or the plist one if only that exists), or None."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    bak = None
    for path in (PAIRING_FILE, PLIST_FILE):
        if not os.path.exists(path):
            continue
        this_bak = "%s.bak.%s" % (path, stamp)
        try:
            shutil.copyfile(path, this_bak)
            os.chmod(this_bak, 0o600)
        except Exception as exc:
            _log("Could not back up the stale pairing file (%s)" % exc)
            this_bak = None
        try:
            os.remove(path)
        except Exception as exc:
            _log("Could not delete the stale pairing file (%s)" % exc)
        if bak is None:
            bak = this_bak
    return bak


def _knock(port, answer=0.3, connect_timeout=3):
    """TCP connect + send a real handshake frame. Returns "answered"
    (first 9 reply bytes are RPPairing), "closed" or "silent".
    answer: thoi gian doi reply — 5s cho cong da biet, 0.3s cho
    quet (siboot session.py knock). connect_timeout: thoi gian doi
    mo ket noi — vong cho cong mo dung 2s de go lai nhanh."""
    try:
        sock = socket.create_connection((RPPAIRING_HOST, port),
                                        timeout=connect_timeout)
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
            sort_keys=True, separators=(",", ":")).encode()
        sock.sendall(MAGIC + struct.pack(">H", len(body)) + body)
        sock.settimeout(answer)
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


def wait_rppairing_port(deadline=60.0, interval=2.0, ports=None):
    """Wait for the RPPairing port to open after pairing: knock 49152
    (and the saved port) every `interval` seconds until `deadline`.
    iOS mo cong nghe RPPairing cham sau khi Pair-Setup xong — go 1
    lan ngay sau khi ghep noi thi chua thay gi (loi may that 12:16
    08/12: go 49152 khong thay, quet 20 giay cung khong go lai
    49152 nen that bai). Tra (port, all_silent) — port None neu
    khong bao gio tra loi; all_silent True neu moi lan go deu im
    lang (duong VPN co van de, khac voi cong chi chua mo). Log tien
    do (web log + terminal) de luong khong bao gio im trong luc
    cho."""
    targets = []
    for p in (list(ports) if ports is not None
              else [_saved_port(), RPPAIRING_PORT]):
        if p and p not in targets:
            targets.append(p)

    def _say(msg):
        _log(msg)
        print(msg, flush=True)

    started = time.monotonic()
    last_state = {}
    last_progress = 0.0
    rounds = 0
    silent_rounds = 0
    while True:
        rounds += 1
        round_silent = True
        for port in targets:
            result = _knock(port, answer=1.0, connect_timeout=2.0)
            if result == "answered":
                _say("RPPairing: cổng %d đã mở — máy trả lời" % port)
                _remember_port(port)
                return port, False
            if result != "silent":
                round_silent = False
            if result != last_state.get(port):
                last_state[port] = result
                _say("RPPairing: cổng %d %s — đang chờ máy mở cổng…"
                     % (port, {"closed": "đóng (chưa có gì nghe)",
                               "silent": "không trả lời"}[result]))
        if round_silent:
            silent_rounds += 1
        elapsed = time.monotonic() - started
        if elapsed >= deadline:
            break
        if elapsed - last_progress >= 10.0:
            last_progress = elapsed
            _say("RPPairing: đang chờ máy mở cổng %d… (%.0f/%.0f giây)"
                 % (RPPAIRING_PORT, elapsed, deadline))
        time.sleep(interval)
    return None, silent_rounds == rounds


def find_rppairing_port(scan_deadline=20.0, scan_ports=None,
                       wait_deadline=60.0):
    """Find the RPPairing port on 10.7.0.1: saved port, then 49152,
    then WAIT for 49152 to open (up to wait_deadline seconds —
    iOS mo cong cham sau Pair-Setup, khong duoc go 1 lan roi bo),
    then a scan of the rest (32 threads, at most scan_deadline
    seconds). Moi giai doan deu log to qua _log (len web log +
    siboot.log) de user thay may dang lam gi. Neu cac lan go deu
    im lang (VPN co van de) thi dung ngay sau vong cho, khong quet
    vo ich. scan_ports / wait_deadline: chi de test."""
    first = [p for p in (_saved_port(), RPPAIRING_PORT) if p]
    for port in first:
        result = _knock(port, 5)
        _log("RPPairing: thử cổng %d — %s"
             % (port, {"answered": "máy trả lời",
                       "closed": "đóng (không có gì nghe)",
                       "silent": "không trả lời"}[result]))
        if result == "answered":
            _log("RPPairing: cổng %d trả lời" % port)
            _remember_port(port)
            return port
    # Vong cho 49152 mo (loi v12.3: go 1 lan khong thay la quet
    # ngay cac cong khac, khong bao gio go lai 49152 — trong khi
    # iOS chi mo cong nay vai giay sau khi Pair-Setup xong).
    if wait_deadline and wait_deadline > 0:
        port, all_silent = wait_rppairing_port(deadline=wait_deadline)
        if port:
            return port
        if all_silent:
            _log("RPPairing: các lần gõ đều im lặng — kiểm tra "
                 "LocalDevVPN đã Connect chưa, rồi chạy lại")
            return None
    _log("RPPairing: cổng %d đóng — đang quét các cổng khác "
         "(tối đa %.0f giây)…" % (RPPAIRING_PORT, scan_deadline))
    started = time.monotonic()
    ports = (list(scan_ports) if scan_ports is not None
             else [p for p in range(RPPAIRING_PORT + 1, 65536)
                   if p != 62078 and p not in first])
    tried = 0
    last_log = 0.0
    with ThreadPoolExecutor(32) as pool:
        for at in range(0, len(ports), 32):
            if time.monotonic() - started > scan_deadline:
                break
            chunk = ports[at:at + 32]
            results = list(pool.map(lambda p: (p, _knock(p)), chunk))
            tried += len(chunk)
            now = time.monotonic()
            if now - last_log >= 5.0:
                last_log = now
                _log("RPPairing: đang quét cổng… đã thử %d cổng "
                     "(%.0f giây)" % (tried, now - started))
            found = next((p for p, k in results if k == "answered"), None)
            if found:
                _log("RPPairing: tìm thấy cổng %d" % found)
                _remember_port(found)
                return found
            if all(k == "silent" for _, k in results):
                _log("RPPairing: các cổng đều im lặng — kiểm tra "
                     "LocalDevVPN")
                return None
    _log("RPPairing: quét xong %.0f giây, không thấy cổng nào — "
         "kiểm tra LocalDevVPN + Chế độ nhà phát triển"
         % (time.monotonic() - started))
    return None


class RPPairingSocket:
    """One raw RPPairing connection. Every envelope the host sends
    carries originatedBy="host" and one shared sequenceNumber that is
    incremented after EVERY send."""

    def __init__(self, timeout=30, port=None):
        self.port = port if port is not None else find_rppairing_port()
        if not self.port:
            raise SignBootError(
                "Không tìm thấy cổng RPPairing trên %s sau 60 giây chờ "
                "— máy đã Pair nhưng không nối được qua LocalDevVPN. "
                "Kiểm tra: 1) LocalDevVPN đang Connect, 2) iPhone "
                "đang mở Wi-Fi, 3) Chế độ nhà phát triển đang bật, "
                "rồi chạy lại. File pairing vẫn còn, không cần Pair "
                "lại." % RPPAIRING_HOST)
        self.sock = socket.create_connection((RPPAIRING_HOST, self.port),
                                             timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(30)
        _log("RPPairing: đã nối %s:%d — đang gửi Pair-Verify"
             % (RPPAIRING_HOST, self.port))
        self.seq = 0
        self.enc_seq = 0
        self.client_cipher_key = None
        self.server_cipher_key = None

    def _send_json(self, obj):
        envelope = dict(obj)
        envelope["originatedBy"] = "host"
        envelope["sequenceNumber"] = self.seq
        data = json.dumps(envelope, sort_keys=True,
                          separators=(",", ":")).encode()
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
            except socket.timeout:
                # Timeout tho (socket.timeout) khong duoc de roi
                # xuong dang traceback tho — phai thanh loi ro de
                # web hien cho user thay vi treo im.
                raise SignBootError(
                    "RPPairing hết thời gian chờ trả lời (30 giây) — "
                    "iPhone có thể đã ngắt kết nối, chạy lại để thử "
                    "tiếp (file pairing vẫn còn, không cần Pair lại)")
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
        data = json.dumps(obj, sort_keys=True,
                          separators=(",", ":")).encode()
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


def _derive_main_ciphers(shared_secret):
    """Main cipher keys for the encrypted RPPairing channel: HKDF-SHA512
    over the X25519 shared secret itself (NOT the Pair-Verify-Encrypt
    key), salt 64 zero bytes. Siboot rppairing.py _verify does exactly
    this; deriving from enc_key makes createListener undecryptable."""
    client_key = hkdf_sha512(b"\0" * 64, shared_secret,
                             "ClientEncrypt-main", 32)
    server_key = hkdf_sha512(b"\0" * 64, shared_secret,
                             "ServerEncrypt-main", 32)
    return client_key, server_key


def pair_verify(sock, pairing):
    """Pair-Verify M1-M4. Returns the 32-byte shared secret. Always
    re-runs on every connection; a stored PSK is never reused."""
    ident = pairing["identifier"]
    seed = b64d(pairing["ed_private_seed_b64"])
    x_priv, x_pub = x25519_keypair()
    # M1: chi State + PublicKey (siboot rppairing.py — khong co METHOD).
    tlv = tlv_encode([(_T_STATE, b"\x01"), (_T_PUBLIC_KEY, x_pub)])
    sock.send_pairing_data(tlv, new_session=True)
    tlv2 = sock._recv_pairing_data()
    if _T_ERROR in tlv2:
        raise SignBootError("Pair-Verify M2 error: %s" % tlv2[_T_ERROR])
    dev_x_pub = tlv2.get(_T_PUBLIC_KEY)
    if not dev_x_pub or len(dev_x_pub) != 32:
        raise SignBootError("Pair-Verify M2 without a 32-byte key")
    if tlv2.get(_T_STATE) != b"\x02":
        _log("Pair-Verify M2: WARNING State was not 0x02 (%s) — "
             "continuing" % tlv2.get(_T_STATE))
    shared_secret = x25519_derive(x_priv, dev_x_pub)
    enc_key = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", shared_secret,
                          "Pair-Verify-Encrypt-Info", 32)
    # EncryptedData cua M2: siboot bo qua hoan toan — chi dung de
    # kiem tra chu ky neu giai ma duoc; thieu hoac hong thi chi
    # canh bao, khong dung (M4/createListener moi la bai test that).
    dev_ident = ""
    enc = tlv2.get(_T_ENCRYPTED_DATA)
    if enc is None:
        _log("Pair-Verify M2: WARNING no EncryptedData — skipping "
             "device signature check")
    else:
        try:
            tlv2d = _tlv_dict(chacha_decrypt(enc_key, _nonce("PV-Msg02"),
                                             enc))
        except Exception as exc:
            _log("Pair-Verify M2: WARNING EncryptedData decrypt failed "
                 "(%s) — continuing" % exc)
            tlv2d = {}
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


def _create_listener_port(resp):
    """Cong tunnel tu response._1.createListener.port — dung duong
    dan nay, khong lay key "port" dau tien gap o dau (siboot
    rppairing.py create_tcp_listener). Tra None neu khong co."""
    node = resp
    for key in ("response", "_1", "createListener", "port"):
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    try:
        port = int(node)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def _peer_udid(reply):
    """UDID cua may tu handshake reply:
    response._1.handshake._0.peerDeviceInfo.udid (siboot rppairing.py
    Control.peer_info — record.peer.udid). Tra "" neu khong co."""
    node = reply
    for key in ("response", "_1", "handshake", "_0", "peerDeviceInfo",
                "udid"):
        if not isinstance(node, dict):
            return ""
        node = node.get(key)
    return node if isinstance(node, str) else ""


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

    # Kiem tra duong truoc khi go cong (siboot session.py route()):
    # Wi-Fi (en0) truoc, roi UDP echo toi 10.7.0.1 (LocalDevVPN).
    # Loi Wi-Fi va loi VPN khac nhau, khong dung chung 1 thong bao.
    _log("Đã ghép nối xong — đang xác nhận lại với iPhone "
         "(Pair-Verify)…")
    _log("Đang kiểm tra đường tới iPhone (Wi-Fi + LocalDevVPN)…")
    problem = route()
    if problem is not None:
        raise SignBootError(problem)
    _log("Đường tới iPhone OK — đang tìm cổng RPPairing…")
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
    peer_udid = ""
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
            peer_udid = _peer_udid(reply)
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
        _log("Pair-Verify xong — đang mở cổng tunnel…")
        client_key, server_key = _derive_main_ciphers(shared_secret)
        sock.client_cipher_key = client_key
        sock.server_cipher_key = server_key
        sock.send_encrypted({"request": {"_0": {"createListener": {
            "key": b64e(shared_secret),
            "transportProtocolType": "tcp"}}}})
        resp = sock.recv_encrypted()
        _log("createListener reply: %s" % str(resp)[:300])
        port = _create_listener_port(resp)
        if not port:
            raise SignBootError("createListener returned no port: %s"
                                % str(resp)[:300])
        _log("Đã mở cổng tunnel %d — đang bắt tay CDTunnel…" % port)
        tun_sock = socket.create_connection((RPPAIRING_HOST, port),
                                            timeout=15)
        tun_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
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
            # MSS tu MTU cua tunnel (siboot tcp.py Stack: MTU toi da
            # 8192-60), khong phai luc nao cung 1220.
            mss = max(536, min(max(mtu, 1280), 8192) - 60)
            tunnel = CDTunnel(
                stream,
                socket.inet_ntop(socket.AF_INET6, client_ip),
                socket.inet_ntop(socket.AF_INET6, server_ip),
                mss=mss)
        except Exception:
            try:
                tun_sock.close()
            except Exception:
                pass
            raise
        handed_off = True
        _log("Đường hầm xong (RSD cổng %d) — đang lấy UDID…" % rsd_port)
        tunnel_info = {"tunnel": tunnel, "rsd_port": rsd_port,
                       "client_ip": client_ip, "server_ip": server_ip,
                       "mtu": mtu, "peer_udid": peer_udid}
        tunnel_info["control"] = sock
        tunnel_info["tls_sock"] = tun_sock
        return RSDSession.from_tunnel(tunnel_info)
    finally:
        if not handed_off:
            try:
                sock.close()
            except Exception:
                pass


def has_saved_pairing():
    """True neu co file pairing (plist hoac JSON) voi khoa public
    cua may — chay lai thi bo qua Pair-Setup, di thang toi cho
    cong + Pair-Verify. main() dung ham nay de KHONG quang ba
    identity Pair-Setup moi khi da co pairing: khong thi may lai
    hien muc Pair moi, user bam vao nhap PIN cho mot luot ghep noi
    ma luong chinh khong can — luong chinh that bai va thoat giua
    chung thi dien thoai ket o man hinh nhap PIN (loi may that
    12:19 08/12)."""
    pairing = _load_pairing()
    return bool(pairing and pairing.get("device_ed_public_b64"))


def rppairing_lockdown(pairing_server=None, on_paired=None):
    """Open an RSD session over RPPairing. Pair-Setup first if there is
    no saved device pairing; on a stale pairing, back it up, delete it
    and re-run Pair-Setup (at most 3 recoveries). VPN errors keep the
    file and raise with a checklist. pairing_server: an already
    started _PairSetupServer (advertising since tool start) to wait
    for instead of starting a second one. on_paired: goi NGAY khi
    da co pairing (truoc khi _lockdown_once bat dau quet cong) de
    web nhay sang buoc xac nhan — v12.2 khong co callback nay nen
    web dung o "Pair-Setup" suot thoi gian tim cong + Pair-Verify."""
    pairing = _load_pairing()
    if not pairing or not pairing.get("device_ed_public_b64"):
        if pairing_server is not None and not pairing_server.expired():
            _log("No saved device pairing — waiting for the Pair-Setup "
                 "server started at launch")
            pairing = pairing_server.wait()
        else:
            _log("No saved device pairing — running Pair-Setup first")
            pairing = run_pair_setup(STATE)
    if callable(on_paired):
        try:
            on_paired()
        except Exception:
            pass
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
    # TLV M1 bytes: State=1 PublicKey(32B) — khong co METHOD
    # (siboot rppairing.py _verify).
    x_pub = bytes(range(32))
    m1 = tlv_encode([(_T_STATE, b"\x01"), (_T_PUBLIC_KEY, x_pub)])
    assert m1[:5] == b"\x06\x01\x01\x03\x20" and m1[5:] == x_pub
    assert _tlv_dict(m1) == {_T_STATE: b"\x01", _T_PUBLIC_KEY: x_pub}
    # Long values split into 255-byte chunks and reassemble.
    big = bytes(600)
    enc = tlv_encode([(_T_PUBLIC_KEY, big)])
    assert enc[:2] == b"\x03\xff" and len(enc) == 2 + 255 + 2 + 255 + 2 + 90
    assert _tlv_dict(enc)[_T_PUBLIC_KEY] == big
    # createListener port: chi duong dan chinh xac
    # response._1.createListener.port (siboot rppairing.py).
    assert _create_listener_port(
        {"response": {"_1": {"createListener": {"port": 51234}}}}) == 51234
    assert _create_listener_port(
        {"response": {"_1": {"createListener": {"port": 0}}}}) is None
    assert _create_listener_port(
        {"response": {"_1": {"createListener": {}}}}) is None
    # "port" o cho khac (dang cu _0, listenerPort, list) khong duoc lay.
    assert _create_listener_port(
        {"response": {"_0": {"createListener": {"_0": {"port": 51234}}}}}) \
        is None
    assert _create_listener_port({"listenerPort": 50001}) is None
    assert _create_listener_port([{"a": 1}, {"port": 49999}]) is None
    # UDID cua may tu handshake reply (peerDeviceInfo.udid).
    assert _peer_udid(
        {"response": {"_1": {"handshake": {"_0": {"peerDeviceInfo": {
            "udid": "DEV-UDID-1"}}}}}}) == "DEV-UDID-1"
    assert _peer_udid({"response": {"_1": {}}}) == ""
    assert _peer_udid({}) == ""
    # Error classification.
    assert _classify_pair_error(SignBootError("Broken pipe")) == "stale"
    assert _classify_pair_error(
        SignBootError("Connection refused")) == "vpn"
    assert _classify_pair_error(SignBootError("weird thing")) == "other"
    # Main-cipher derivation is deterministic and 32 bytes each, and
    # uses the shared secret (not the Pair-Verify-Encrypt key).
    secret = bytes(range(32))
    client_key, server_key = _derive_main_ciphers(secret)
    assert len(client_key) == 32 and len(server_key) == 32
    assert client_key != server_key
    assert _derive_main_ciphers(secret) == (client_key, server_key)
    enc_key = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", secret,
                          "Pair-Verify-Encrypt-Info", 32)
    assert _derive_main_ciphers(enc_key) != (client_key, server_key)
    # route(): Wi-Fi va VPN la 2 loi khac nhau (siboot session.py).
    # 192.0.2.1 (TEST-NET-1): khong co ai echo — dung 127.0.0.1 se
    # tu echo lai chinh minh (cong gui == cong nhan) nen khong test
    # duoc NO_VPN.
    assert route(wifi_check=lambda: False) == NO_WIFI
    assert route(host="192.0.2.1", wifi_check=lambda: True) == NO_VPN
    # UDP echo: server tra lai dung du lieu -> True; cong dong -> False.
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    echo_port = srv.getsockname()[1]

    def _echo_once():
        try:
            data, addr = srv.recvfrom(256)
            # connect()+send() (khong dung sendto: sandbox o day chan
            # sendto chua connect, giong siboot udp_echo dung connect).
            srv.connect(addr)
            srv.send(data)
        except OSError:
            pass
    threading.Thread(target=_echo_once, daemon=True).start()
    assert _udp_echo("127.0.0.1", b"ping", 1.0, port=echo_port) is True
    srv.close()
    assert _udp_echo("192.0.2.1", b"ping", 0.2) is False
    # _load_pairing: doc duoc pairing.plist XML (uu tien) va JSON cu;
    # plist thang, JSON chi lap psk neu co.
    import base64
    import plistlib
    import tempfile
    record = {"identifier": "test-host",
              "public_key": b"H" * 32, "private_key": b"S" * 32,
              "alt_irk": b"A" * 16, "peer_identifier": "dev-1",
              "peer_public_key": b"D" * 32, "peer_alt_irk": b"I" * 16,
              "peer_name": "iPhone", "peer_model": "iPhone17,2",
              "peer_udid": "00008030-00123456789ABC"}
    got = _plist_to_pairing(record)
    assert got["identifier"] == "test-host"
    assert got["ed_private_seed_b64"] == base64.b64encode(b"S" * 32).decode()
    assert got["device_ed_public_b64"] == base64.b64encode(b"D" * 32).decode()
    assert got["device_identifier"] == "dev-1"
    assert got["peer_udid"] == "00008030-00123456789ABC"
    assert _plist_to_pairing({"identifier": "x"}) is None
    tmp = tempfile.mkdtemp()
    global PAIRING_FILE, PLIST_FILE
    old_pair, old_plist = PAIRING_FILE, PLIST_FILE
    try:
        PAIRING_FILE = os.path.join(tmp, "rppairing.json")
        PLIST_FILE = os.path.join(tmp, "pairing.plist")
        assert _load_pairing() is None
        with open(PLIST_FILE, "wb") as f:
            f.write(plistlib.dumps(record, fmt=plistlib.FMT_XML))
        got = _load_pairing()
        assert got and got["identifier"] == "test-host"
        assert got["ed_public_b64"] == base64.b64encode(b"H" * 32).decode()
        # JSON cu van doc duoc khi khong co plist; plist thang JSON.
        os.remove(PLIST_FILE)
        save_json(PAIRING_FILE, {"identifier": "old-json",
                                 "device_ed_public_b64": "AAAA"})
        got = _load_pairing()
        assert got["identifier"] == "old-json"
        with open(PLIST_FILE, "wb") as f:
            f.write(plistlib.dumps(record, fmt=plistlib.FMT_XML))
        save_json(PAIRING_FILE, {"identifier": "stale-json",
                                 "psk_b64": "cHNl"})
        got = _load_pairing()
        assert got["identifier"] == "test-host"  # plist thang
        assert got["psk_b64"] == "cHNl"  # JSON chi lap psk
        # backup ca 2 file.
        assert backup_stale_pairing_file() is not None
        assert not os.path.exists(PAIRING_FILE)
        assert not os.path.exists(PLIST_FILE)
    finally:
        PAIRING_FILE, PLIST_FILE = old_pair, old_plist
    print("sb_rppairing self-test: M1/M2 + route + createListener + "
          "pairing.plist OK")
    # --- v12.3: tai hien dung kich ban may that 12:03 08/12 ---
    # Pair-Setup xong, pairing da luu — luong phai toi Pair-Verify
    # trong 2 giay va web phai thoat khoi chu "Pair-Setup", khong
    # duoc dung im. Mock cu dung socketpair nen khong bao gio chay
    # qua find_rppairing_port()/RPPairingSocket — test nay dung TCP
    # that tren 127.0.0.1:49152 (may gia tra loi knock + Pair-Verify
    # M1-M3 nhu iPhone that).
    import base64 as _b64

    def _frame(sock, obj):
        data = json.dumps(obj, sort_keys=True,
                          separators=(",", ":")).encode()
        sock.sendall(MAGIC + struct.pack(">H", len(data)) + data)

    def _read_frame(sock):
        hdr = b""
        while len(hdr) < 11:
            chunk = sock.recv(11 - len(hdr))
            assert chunk, "may gia dong ket noi giua chung"
            hdr += chunk
        assert hdr[:9] == MAGIC
        (n,) = struct.unpack(">H", hdr[9:11])
        raw = b""
        while len(raw) < n:
            raw += sock.recv(n - len(raw))
        return json.loads(raw.decode())

    def _pairing_reply(tlv):
        return {"message": {"plain": {"_0": {"event": {"_0": {
            "pairingData": {"_0": {
                "data": _b64.b64encode(tlv).decode(),
                "kind": "verifyManualPairing",
                "startNewSession": True}}}}}}}}

    def _read_frame_or_none(sock):
        hdr = b""
        try:
            while len(hdr) < 11:
                chunk = sock.recv(11 - len(hdr))
                if not chunk:
                    return None
                hdr += chunk
        except OSError:
            return None
        if hdr[:9] != MAGIC:
            return None
        (n,) = struct.unpack(">H", hdr[9:11])
        raw = b""
        try:
            while len(raw) < n:
                chunk = sock.recv(n - len(raw))
                if not chunk:
                    return None
                raw += chunk
        except OSError:
            return None
        try:
            return json.loads(raw.decode())
        except Exception:
            return None

    def _fake_rp_server(port, mode, ready, max_conn=4):
        """May gia RPPairing tren TCP that: tra loi knock (handshake)
        roi xu ly Pair-Verify. mode="ok": M2 (khong EncryptedData)
        + M4; mode="m2-error": M2 bao loi. Chap nhan toi da max_conn
        ket noi (knock dong sau 9 byte, Pair-Verify mo ket noi moi).
        max_conn=1 cho test (b): server tat ngay sau 1 ket noi,
        khong de lai cong nghe lam test quet-rong (c) rot oan."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        deadline = time.time() + 5.0
        while True:
            try:
                srv.bind(("127.0.0.1", port))
                break
            except OSError:
                if time.time() >= deadline:
                    raise
                time.sleep(0.1)
        srv.listen(4)
        srv.settimeout(10)
        ready.append(True)
        try:
            for _ in range(max_conn):
                try:
                    conn, _addr = srv.accept()
                except socket.timeout:
                    return
                conn.settimeout(5)
                try:
                    req = _read_frame_or_none(conn)
                    if req is None or "handshake" not in json.dumps(req):
                        continue
                    try:
                        _frame(conn, {"message": {"plain": {"_0": {
                            "response": {"_1": {"handshake": {"_0": {
                                "peerDeviceInfo": {
                                    "udid": "FAKE-UDID-1234"}}}}}}}}})
                    except OSError:
                        continue  # knock: client dong ngay sau 9 byte
                    req = _read_frame_or_none(conn)
                    if req is None:
                        continue  # knock: client dong sau 9 byte
                    inner = req["message"]["plain"]["_0"]["event"]["_0"]
                    m1 = _tlv_dict(_b64.b64decode(
                        inner["pairingData"]["_0"]["data"]))
                    assert m1.get(_T_STATE) == b"\x01"
                    assert len(m1.get(_T_PUBLIC_KEY, b"")) == 32
                    if mode == "m2-error":
                        _frame(conn, _pairing_reply(tlv_encode(
                            [(_T_STATE, b"\x02"),
                             (_T_ERROR, b"\x02")])))
                        return
                    _x_priv, _x_pub = x25519_keypair()
                    _frame(conn, _pairing_reply(tlv_encode(
                        [(_T_STATE, b"\x02"),
                         (_T_PUBLIC_KEY, _x_pub)])))
                    req = _read_frame_or_none(conn)
                    assert req is not None
                    inner = req["message"]["plain"]["_0"]["event"]["_0"]
                    m3 = _tlv_dict(_b64.b64decode(
                        inner["pairingData"]["_0"]["data"]))
                    assert m3.get(_T_STATE) == b"\x03"
                    assert _T_ENCRYPTED_DATA in m3
                    _frame(conn, _pairing_reply(tlv_encode(
                        [(_T_STATE, b"\x04")])))
                    return
                finally:
                    conn.close()
        finally:
            srv.close()

    global RPPAIRING_HOST
    _old_host = RPPAIRING_HOST
    try:
        RPPAIRING_HOST = "127.0.0.1"
        # (a) Tim cong + Pair-Verify OK trong 2 giay.
        ready = []
        threading.Thread(target=_fake_rp_server,
                         args=(49152, "ok", ready), daemon=True).start()
        for _ in range(50):
            if ready:
                break
            time.sleep(0.1)
        assert ready, "may gia RPPairing khong mo duoc cong 49152"
        _t0 = time.monotonic()
        assert find_rppairing_port() == 49152
        _dt = time.monotonic() - _t0
        assert _dt < 2.0, "tim cong mat %.1fs (phai < 2s)" % _dt
        pairing = {"identifier": "TEST-HOST-ID",
                   "device_ed_public_b64": _b64.b64encode(b"D" * 32).decode(),
                   "ed_private_seed_b64": _b64.b64encode(b"S" * 32).decode()}
        _t0 = time.monotonic()
        sock = RPPairingSocket(port=49152)
        try:
            sock.send_plain({"request": {"_0": {"handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": True},
                "wireProtocolVersion": WIRE}}}}})
            _reply = sock.recv_plain()
            secret = pair_verify(sock, pairing)
        finally:
            sock.close()
        assert len(secret) == 32
        _dt = time.monotonic() - _t0
        assert _dt < 2.0, "Pair-Verify mat %.1fs (phai < 2s)" % _dt
        print("PASS: tim cong 49152 + Pair-Verify qua TCP that < 2s")
        # (b) Pair-Verify loi phai no loi RO trong 5 giay, khong treo.
        # max_conn=1: may gia tat ngay sau ket noi nay, khong de lai
        # cong 49152 dang nghe lam test (c) rot oan.
        ready = []
        threading.Thread(target=_fake_rp_server,
                         args=(49152, "m2-error", ready, 1),
                         daemon=True).start()
        for _ in range(50):
            if ready:
                break
            time.sleep(0.1)
        assert ready, "may gia M2-error khong mo duoc cong 49152"
        _t0 = time.monotonic()
        sock = RPPairingSocket(port=49152)
        try:
            sock.send_plain({"request": {"_0": {"handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": True},
                "wireProtocolVersion": WIRE}}}}})
            _reply = sock.recv_plain()
            try:
                pair_verify(sock, pairing)
                raise AssertionError("M2 loi phai raise SignBootError")
            except SignBootError as exc:
                assert "M2 error" in str(exc), exc
        finally:
            sock.close()
        _dt = time.monotonic() - _t0
        assert _dt < 5.0, "M2 loi mat %.1fs moi bao (phai < 5s)" % _dt
        print("PASS: Pair-Verify loi hien ro trong %.1fs" % _dt)
        # (c) Quet khong thay may: phai het trong han + log ro (bat
        # dau + ket thuc), khong quet im 90 giay nhu v12.2. Dong
        # "đang quét cổng… đã thử N cổng" chi hien moi 5 giay trong
        # luc quet dai — quet nhanh thi chi co dong bat dau/ket thuc.
        # wait_deadline=0: bo qua vong cho 60 giay (da test rieng
        # o (a2)) de test nay khong mat 1 phut. Truoc khi quet, doi
        # cong 49152 dong han (may gia (b) vua tat, luong can 1
        # tich tac de dong socket) — khong thi go 49152 se "tra
        # loi" va test quet-rong rot oan tuy toc do may.
        for _ in range(20):
            try:
                _probe = socket.create_connection(
                    ("127.0.0.1", 49152), timeout=0.2)
                _probe.close()
            except OSError:
                break
            time.sleep(0.1)
        _logs_before = len(STATE.logs)
        _t0 = time.monotonic()
        assert find_rppairing_port(scan_deadline=2.0,
                                   scan_ports=range(49153, 49173),
                                   wait_deadline=0) is None
        _dt = time.monotonic() - _t0
        assert _dt < 5.0, "quet rong mat %.1fs (phai < 5s)" % _dt
        _new_logs = " ".join(STATE.logs[_logs_before:])
        assert "đang quét các cổng khác" in _new_logs, _new_logs[-500:]
        assert "quét xong" in _new_logs, _new_logs[-500:]
        print("PASS: quet khong thay may het trong %.1fs + co log "
              "bat dau/ket thuc" % _dt)
        # (a2) v12.4: cong 49152 mo MUON (10 giay sau khi ghep noi)
        # — luong phai CHO va thanh cong, khong duoc that bai nhu
        # v12.3 (go 1 lan khong thay la quet ngay cac cong khac).
        ready = []

        def _late_server():
            time.sleep(10)
            _fake_rp_server(49152, "ok", ready)

        threading.Thread(target=_late_server, daemon=True).start()
        _t0 = time.monotonic()
        assert find_rppairing_port() == 49152
        _dt = time.monotonic() - _t0
        assert 9.0 <= _dt < 65.0, "cong mo muon mat %.1fs" % _dt
        print("PASS: cong 49152 mo muon 10s — cho va tim thay trong "
              "%.1fs" % _dt)
        # (d) on_paired chay TRUOC _lockdown_once: web nhay buoc 3
        # ngay khi da co pairing, khong doi het tim cong.
        _order = []
        _old_load = _load_pairing
        _old_once = _lockdown_once
        try:
            globals()["_load_pairing"] = lambda: dict(pairing)
            globals()["_lockdown_once"] = lambda p: _order.append(
                "lockdown") or "SESSION-GIA"
            rppairing_lockdown(
                on_paired=lambda: _order.append("paired"))
            assert _order == ["paired", "lockdown"], _order
        finally:
            globals()["_load_pairing"] = _old_load
            globals()["_lockdown_once"] = _old_once
        print("PASS: on_paired chay truoc _lockdown_once")
        # (e) Resume v12.4: co file pairing san (that, tren dia) ->
        # rppairing_lockdown KHONG chay Pair-Setup (khong PIN moi),
        # di thang toi _lockdown_once; has_saved_pairing() True khi
        # co file, False khi khong co.
        _tmp2 = tempfile.mkdtemp()
        _old_pair2, _old_plist2 = PAIRING_FILE, PLIST_FILE
        _old_run = run_pair_setup
        _old_once2 = _lockdown_once
        try:
            PAIRING_FILE = os.path.join(_tmp2, "rppairing.json")
            PLIST_FILE = os.path.join(_tmp2, "pairing.plist")
            assert has_saved_pairing() is False
            save_json(PAIRING_FILE, dict(pairing))
            assert has_saved_pairing() is True
            globals()["run_pair_setup"] = (
                lambda *a, **k: (_ for _ in ()).throw(AssertionError(
                    "Pair-Setup must not run on resume")))
            globals()["_lockdown_once"] = lambda p: "SESSION-RESUME"
            _order2 = []
            assert rppairing_lockdown(
                on_paired=lambda: _order2.append("paired")) \
                == "SESSION-RESUME"
            assert _order2 == ["paired"], _order2
            os.remove(PAIRING_FILE)
            assert has_saved_pairing() is False
        finally:
            PAIRING_FILE, PLIST_FILE = _old_pair2, _old_plist2
            globals()["run_pair_setup"] = _old_run
            globals()["_lockdown_once"] = _old_once2
        print("PASS: resume bo qua Pair-Setup, di thang Pair-Verify")
    finally:
        RPPAIRING_HOST = _old_host
    print("sb_rppairing self-test: them 6 test v12.3/v12.4 OK")
    return 0
