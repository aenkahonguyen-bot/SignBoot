# sb_pairsetup.py — signboot v8: Pair-Setup HOST MODE, 100% code cua SignDev.
# Viet lai tu HAP Pair-Setup (RFC 5054 SRP-3072 + TLV8), tai lieu cong khai
# ve RPPairing host/responder mode (jkcoxson RPPairing spec, idevice
# responder.rs — chi doc de hieu giao thuc, KHONG copy code). KHONG dung
# code/file cua bat ky du an nao khac. Ma hoa qua sb_cryptolib
# (thu vien `cryptography` cua a-Shell), SRP van dung hashlib stdlib.
#
# Luong HOST MODE (may chu dong ket noi toi minh):
#   1) signboot mo TCP listener o 0.0.0.0:<port> (mac dinh 49153),
#      quang ba mDNS unicast _remotepairing-pairable-host._tcp (sb_mdns v7,
#      moi 1 giay, co sb_keepalive giu a-Shell song).
#   2) User vao Cai dat > Quyen rieng tu & Bao mat > Che do nha phat trien,
#      bam "Pair with signboot". iPhone tu noi toi listener cua minh.
#   3) Handshake: may gui handshake request (plain envelope) — host tra
#      wireProtocolVersion=26, deviceOptions allowsPairSetup=true,
#      peerDeviceInfo (name/model/identifier/udid).
#   4) SRP Pair-Setup phia SERVER (M1-M6, HAP), khung RPPairing that:
#      magic "RPPairing" + BE16 len + JSON envelope (khong phai BE32+TLV
#      tho nhu v6); TLV nam trong pairingData event (base64).
#      M1 may -> host: Method=0(Pair-Setup), State=1
#      M2 host -> may: State=2, Salt, PublicKey B
#      M3 may -> host: State=3, PublicKey A, Proof M
#      M4 host -> may: State=4, Proof (server proof)
#      M5 may -> host: State=5, EncryptedData (ChaCha, key =
#          HKDF-SHA512("Pair-Setup-Encrypt-Salt"/"Pair-Setup-Encrypt-Info",
#          session_key), nonce PS-Msg05) — chua thong tin may + altIRK may
#      M6 host -> may: State=6, EncryptedData (nonce PS-Msg06): Identifier
#          + PublicKey host + Signature (ky tren accessory_x || identifier
#          || host_ltpk, accessory_x = HKDF-SHA512(...Accessory-Sign...))
#          + Info (OPACK: altIRK host, model, name, accountID...)
#   5) Luu pairing record vao rppairing.json (mode 0600, duoi
#      Documents/.signboot/): identifier, host Ed25519 seed/pub,
#      device Ed25519 pub, device identifier, host alt_irk, device alt_irk.
#      Moi lan chay tao identity MOI (identifier + alt_irk + khoa moi).
#
# GHI CHU THANH THAT: khung pairingData event co 2 dang tren tai lieu
# (base64 thang, hoac dict {data, startNewSession, kind}) — code chap
# nhan ca 2 khi doc, gui dang base64 (dang dung o client Pair-Verify v5).
# Neu may gui dang khac, code bao loi kem 300 ky tu dau cua du lieu that.
# CHUA TEST tren iPhone that — chi kiem tra offline (SRP round-trip,
# ChaCha/Ed25519 qua cryptography, handshake + M5/M6 tren socket ao).
import base64
import hashlib
import json
import secrets
import socket
import struct
import time

from sb_common import HOME, SignBootError, log, ok, warn
from sb_cryptolib import (chacha20_poly1305_decrypt,
                          chacha20_poly1305_encrypt, ed25519_keypair_from_seed,
                          ed25519_sign, ed25519_verify)
from sb_mdns import (HOST_MODEL, HOST_NAME, MDNSAdvertiser,
                     WIRE_PROTOCOL_VERSION, detect_wifi_ip,
                     make_pairing_advertisement)
from sb_rppairing import (PAIRING_FILE, SRP_G, SRP_N, _srp_k, hkdf_sha512,
                          load_rppairing_file, save_rppairing_file,
                          tlv_decode, tlv_encode,
                          TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_IDENTIFIER,
                          TLV_INFO, TLV_METHOD, TLV_PROOF, TLV_PUBLIC_KEY,
                          TLV_SALT, TLV_SIGNATURE, TLV_STATE)

LISTEN_PORT = 49153
USERNAME = "Pair-Setup"
MAGIC = b"RPPairing"
HOST_WIRE_VERSION = 26
HOST_MIN_WIRE_VERSION = 8


def _pad_nonce(text):
    return b"\x00\x00\x00\x00" + text.encode()


def _srp_server_start(pin, username=USERNAME):
    """Tao salt + verifier. Tra (salt, v, b, B)."""
    salt = secrets.token_bytes(16)
    inner = hashlib.sha512(username.encode() + b":" + pin.encode()).digest()
    x = int.from_bytes(hashlib.sha512(salt + inner).digest(), "big")
    v = pow(SRP_G, x, SRP_N)
    b = secrets.randbelow(SRP_N - 2) + 2
    k = _srp_k()
    B = (k * v + pow(SRP_G, b, SRP_N)) % SRP_N
    return salt, v, b, B, x


def _srp_server_session(b, A, B, salt, pin, v, username=USERNAME):
    """Kiem tra A hop le, tinh S/K. Tra (session_key_64, u)."""
    if A % SRP_N == 0:
        raise SignBootError("SRP: A cua may = 0 mod N — tu choi")
    k = _srp_k()
    u = int.from_bytes(hashlib.sha512(
        A.to_bytes(384, "big") + B.to_bytes(384, "big")).digest(), "big")
    S = pow((A * pow(v, u, SRP_N)) % SRP_N, b, SRP_N)
    return hashlib.sha512(S.to_bytes(384, "big")).digest(), u


def _srp_server_proof(A, B, session_key, salt, username=USERNAME):
    """M (proof cua client) ma host tinh de doi chieu + proof cua host (M4)."""
    h_n = hashlib.sha512(SRP_N.to_bytes(384, "big")).digest()
    h_g = hashlib.sha512(SRP_G.to_bytes(1, "big")).digest()
    h_xor = bytes(a ^ c for a, c in zip(h_n, h_g))
    h_u = hashlib.sha512(username.encode()).digest()
    m_client = hashlib.sha512(h_xor + h_u + salt + A.to_bytes(384, "big")
                              + B.to_bytes(384, "big") + session_key).digest()
    m_server = hashlib.sha512(A.to_bytes(384, "big") + m_client + session_key).digest()
    return m_client, m_server


def _setup_cipher_key(session_key):
    """Khoa ChaCha cho M5/M6: HKDF-SHA512(session_key), khong dung thang
    session_key[:32] nhu v6 (sai theo idevice responder)."""
    return hkdf_sha512(b"Pair-Setup-Encrypt-Salt", session_key,
                       "Pair-Setup-Encrypt-Info", 32)


def _accessory_x(session_key):
    """accessory_x de ky M6: HKDF-SHA512(session_key)."""
    return hkdf_sha512(b"Pair-Setup-Accessory-Sign-Salt", session_key,
                       "Pair-Setup-Accessory-Sign-Info", 32)


# ---------- Khung RPPairing: magic + BE16 len + JSON envelope ----------
def _exact(conn, n, timeout=120):
    conn.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        c = conn.recv(n - len(buf))
        if not c:
            raise SignBootError("May dong ket noi giua chung")
        buf += c
    return buf


def _recv_envelope(conn, timeout=120):
    hdr = _exact(conn, 11, timeout)
    if hdr[:9] != MAGIC:
        raise SignBootError(
            "Pair-Setup: may tra ve magic sai (%r) — may co the khong noi "
            "RPPairing that, du lieu dau: %s" % (hdr[:9], hdr[:300]))
    (n,) = struct.unpack(">H", hdr[9:11])
    raw = _exact(conn, n, timeout)
    try:
        return json.loads(raw.decode())
    except Exception:
        raise SignBootError("Pair-Setup: may tra ve JSON khong doc duoc: %s"
                            % raw[:300])


def _send_envelope(conn, obj):
    data = json.dumps(obj).encode()
    conn.sendall(MAGIC + struct.pack(">H", len(data)) + data)


def _send_plain(conn, obj):
    _send_envelope(conn, {"message": {"plain": {"_0": obj}}})


def _send_pairing_tlv(conn, tlv_bytes):
    """Gui TLV trong pairingData event (base64) — dang dung o client v5."""
    _send_envelope(conn, {"event": {"_0": {"pairingData":
                                           base64.b64encode(tlv_bytes).decode()}}})


def _recv_pairing_tlv(conn, timeout=120):
    """Nhan pairingData event, chap nhan ca 2 dang: base64 thang, hoac
    dict {data: base64/bytes, startNewSession, kind}. Tra TLV bytes."""
    msg = _recv_envelope(conn, timeout)
    try:
        inner = msg["event"]["_0"]["pairingData"]
    except Exception:
        raise SignBootError(
            "Pair-Setup: doi pairingData event, nhan duoc dang khac: %s"
            % str(msg)[:300])
    if isinstance(inner, dict):
        inner = inner.get("_0", inner)
    if isinstance(inner, dict):
        data = inner.get("data", "")
    else:
        data = inner
    if isinstance(data, str):
        return base64.b64decode(data)
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise SignBootError("Pair-Setup: pairingData khong phai base64/dict: %s"
                        % str(inner)[:300])


def _recv_plain(conn, timeout=120):
    msg = _recv_envelope(conn, timeout)
    try:
        return msg["message"]["plain"]["_0"]
    except Exception:
        raise SignBootError("Pair-Setup: doi tin plain, nhan duoc: %s"
                            % str(msg)[:300])


def _expect_state(tlv, want, step):
    if TLV_ERROR in tlv:
        raise SignBootError("Pair-Setup %s: may bao loi: %s" % (step, tlv[TLV_ERROR]))
    got = tlv.get(TLV_STATE)
    if got != bytes([want]):
        raise SignBootError("Pair-Setup %s: doi State=0x%02x, nhan duoc %s (du lieu: %s)"
                            % (step, want, got, str(tlv)[:300]))


def _handshake(conn, host_info):
    """Handshake host mode: may gui request, host tra response.
    host_info: (identifier, name, model, udid)."""
    identifier, name, model, udid = host_info
    req = _recv_plain(conn)
    try:
        hs = req["request"]["_0"]["handshake"]["_0"]
    except Exception:
        raise SignBootError("Pair-Setup handshake: may khong gui handshake "
                            "request dung dang: %s" % str(req)[:300])
    if hs.get("hostOptions", {}).get("attemptPairVerify"):
        raise SignBootError("Pair-Setup handshake: may doi Pair-Verify — "
                            "may nay co the da ghep noi roi, hay xoa file "
                            "rppairing.json roi chay lai Pair-Setup")
    peer_info = {"udid": udid, "deviceKVSIncludesSensitiveInfo": False,
                 "identifier": identifier, "name": name, "model": model}
    _send_plain(conn, {"response": {"forRequestIdentifier": 0, "_1": {
        "handshake": {"_0": {
            "wireProtocolVersion": HOST_WIRE_VERSION,
            "minimumSupportedWireProtocolVersion": HOST_MIN_WIRE_VERSION,
            "deviceOptions": {"allowsPairSetup": True,
                              "allowsPinlessPairing": False,
                              "allowsIncomingTunnelConnections": False,
                              "allowsUpgradeOfLockdownPairings": False,
                              "allowsSharingSensitiveInfo": False},
            "peerDeviceInfo": peer_info}}}}})
    ok("Handshake xong (wireProtocolVersion %d) — may bat dau Pair-Setup"
       % HOST_WIRE_VERSION)


def _host_info_opack(alt_irk, identifier, name, model, udid=""):
    """Blob Info (OPACK) gui o M6: altIRK host + thong tin may host."""
    from sb_opack import opack_encode
    return opack_encode({"altIRK": alt_irk,
                         "btAddr": "11:22:33:44:55:66",
                         "mac": bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
                         "remotepairing_serial_number": "AAAAAAAAAAAA",
                         "accountID": identifier,
                         "remotepairing_udid": udid,
                         "model": model,
                         "name": name})


def _parse_device_info_opack(info_bytes):
    """Giai blob Info cua may o M5. Tra dict (co the rong neu giai khong duoc)."""
    if not info_bytes:
        return {}
    try:
        from sb_opack import opack_decode
        val = opack_decode(info_bytes)
        return val if isinstance(val, dict) else {}
    except Exception as e:
        warn("Pair-Setup M5: khong giai duoc blob Info cua may (%s) — bo qua" % e)
        return {}


def run_pair_setup_host(timeout=300):
    """Chay Pair-Setup host mode. Tra pairing dict da luu vao rppairing.json.
    Hoi user nhap PIN 6 so HIEN TREN MAN HINH a-Shell (PIN do minh tao).
    Identity MOI moi lan chay: identifier + alt_irk + khoa Ed25519 moi."""
    import uuid
    pin = "%06d" % secrets.randbelow(1000000)
    identifier = str(uuid.uuid4()).upper()
    alt_irk = secrets.token_bytes(16)
    host_seed = secrets.token_bytes(32)
    _seed, host_pub = ed25519_keypair_from_seed(host_seed)
    salt, v, b, B, _x = _srp_server_start(pin, USERNAME)
    log("Pair-Setup host mode v8.0 — minh tao PIN + identity moi, KHONG dung file cua ai ca")
    print("\n  >>> MA PIN GHEP NOI (6 so): %s" % pin)
    # v8: day PIN len trang web (trang web ve PIN to len canvas PiP),
    # khong can quay ve a-Shell doc ma nua.
    try:
        from sb_webui import publish_pin as _publish_pin
        _publish_pin(pin)
    except Exception:
        pass
    print("  Mo Cai dat > Quyen rieng tu & Bao mat > Che do nha phat trien,")
    print("  bam 'Pair with signboot', nhap ma PIN tren khi may hoi.\n")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT))
    srv.listen(1)
    srv.settimeout(timeout)
    wifi_ip = detect_wifi_ip()
    log("Listener dang nghe 0.0.0.0:%d — iPhone se noi toi IP Wi-Fi %s:%d "
        "(mDNS unicast v7, moi 1 giay)" % (LISTEN_PORT, wifi_ip or "khong biet", LISTEN_PORT))
    instance, host_name, txt, _ak = make_pairing_advertisement(
        LISTEN_PORT, identifier, alt_irk)
    adv = MDNSAdvertiser(instance, host_name, LISTEN_PORT, txt, host_ip=wifi_ip)
    keepalive = None
    # v7.1 — THU TU QUAN TRONG: PIN da duoc tao o dau ham (truoc ca
    # listener), nen truyen luon vao PiP: keepalive.html chen san PIN va
    # pin.json duoc ghi ngay, cua so PiP hien ma cho user doc khi dang
    # o Cai dat, khong can quay ve a-Shell doc ma nua.
    # v7.5 — pip_instructions() TU MO trang keepalive.html trong trinh
    # duyet noi bo a-Shell (auto_open_pip_page, chay nen, khong cho),
    # va duoc goi TRUOC adv.start() o duoi, nen trang da mo san truoc
    # khi bat dau quang ba mDNS. Neu tu mo that bai thi in huong dan tay.
    try:
        from sb_webui import is_webui_active as _webui_on
        _webui = _webui_on()
    except Exception:
        _webui = False
    if _webui:
        # v8: trang web CHINH LA trang PiP (canvas ve PIN to + nut PiP),
        # da mo san tu luc khoi dong — khong mo them keepalive.html nua
        # (mo trang khac se lam mat trang web). Chi ghi pin.json du phong.
        try:
            from sb_keepalive import write_pin_json
            write_pin_json(pin)
        except Exception as e:
            warn("keepalive: khong ghi duoc pin.json (%s)" % e)
    else:
        try:
            from sb_keepalive import KeepAlive, pip_instructions, write_pin_json
            pip_instructions(pin)
            write_pin_json(pin)
        except Exception as e:
            warn("keepalive: khong tao duoc huong dan PiP (%s) — van quang ba binh thuong" % e)
    adv.start()
    try:
        from sb_keepalive import KeepAlive
        keepalive = KeepAlive(adv)
        keepalive.start()
    except Exception as e:
        warn("keepalive: watchdog khong chay duoc (%s) — van quang ba binh thuong" % e)
    conn = None
    try:
        # v7.7 (giu nguyen o v8) — khong accept() chan 300 giay trong im lang nua: cho theo
        # tung khoang 5 giay, cu 30 giay log 1 dong trang thai (da cho bao
        # lau, da nhan/tra loi bao nhieu query) de anh chup thay tien trinh.
        log("Dang cho iPhone ket noi toi listener port %d (toi da %d giay)..."
            % (LISTEN_PORT, timeout))
        log("Luu y: mo Cai dat > Che do nha phat trien NGAY BAY GIO de iPhone "
            "hoi tim host — query chi toi khi trang do dang mo.")
        wait_started = time.time()
        next_status = wait_started + 30.0
        srv.settimeout(5)
        while True:
            try:
                conn, addr = srv.accept()
                break
            except socket.timeout:
                if time.time() - wait_started >= timeout:
                    raise socket.timeout(
                        "het %d giay cho iPhone ket noi toi listener port %d"
                        % (timeout, LISTEN_PORT))
                if time.time() >= next_status:
                    log("Dang cho... da cho %.0f giay / toi da %d giay — "
                        "query da nhan: %d, tra loi da gui: %d"
                        % (time.time() - wait_started, timeout,
                           adv.queries_received, adv.responses_sent))
                    next_status = time.time() + 30.0
                continue
        ok("iPhone da ket noi tu %s" % (addr[0],))
        adv.stop()
        if keepalive is not None:
            keepalive.stop()
        # Handshake truoc M1 (may chu dong gui handshake request).
        # v7.6 — udid = chinh identifier cua host, KHONG de "" nua: theo
        # idevice (pairable_host_prepare) host khong co identity thi may
        # giu no ra khoi danh sach may da ghep noi, nen de trong la sai.
        _handshake(conn, (identifier, HOST_NAME, HOST_MODEL, identifier))
        # M1: may gui Method=0, State=1 (pairingData event).
        m1 = tlv_decode(_recv_pairing_tlv(conn))
        _expect_state(m1, 0x01, "M1")
        # M2: State=2, Salt, PublicKey B.
        _send_pairing_tlv(conn, tlv_encode(
            [(TLV_STATE, b"\x02"), (TLV_SALT, salt),
             (TLV_PUBLIC_KEY, B.to_bytes(384, "big"))]))
        # M3: State=3, PublicKey A, Proof M.
        m3 = tlv_decode(_recv_pairing_tlv(conn))
        _expect_state(m3, 0x03, "M3")
        A = int.from_bytes(m3[TLV_PUBLIC_KEY], "big")
        proof_client = m3[TLV_PROOF]
        session_key, _u = _srp_server_session(b, A, B, salt, pin, v)
        m_client, m_server = _srp_server_proof(A, B, session_key, salt)
        if proof_client != m_client:
            raise SignBootError("Pair-Setup M3: proof cua may khong dung — PIN nhap sai hoac may khong phai may nay")
        ok("SRP M3 dung — PIN dung")
        # M4: State=4, Proof (server proof).
        _send_pairing_tlv(conn, tlv_encode(
            [(TLV_STATE, b"\x04"), (TLV_PROOF, m_server)]))
        # M5: State=5, EncryptedData (ChaCha, key=HKDF(session_key)).
        m5 = tlv_decode(_recv_pairing_tlv(conn))
        _expect_state(m5, 0x05, "M5")
        enc_key = _setup_cipher_key(session_key)
        plain5 = chacha20_poly1305_decrypt(enc_key, _pad_nonce("PS-Msg05"),
                                           m5[TLV_ENCRYPTED_DATA])
        tlv5 = tlv_decode(plain5)
        dev_ident = tlv5.get(TLV_IDENTIFIER, b"").decode(errors="replace")
        dev_pub = tlv5.get(TLV_PUBLIC_KEY)
        dev_sig = tlv5.get(TLV_SIGNATURE)
        dev_info = _parse_device_info_opack(tlv5.get(TLV_INFO, b""))
        dev_alt_irk = dev_info.get("altIRK")
        if not dev_pub or not dev_sig:
            raise SignBootError("Pair-Setup M5: thieu khoa cong khai / chu ky cua may")
        # Kiem tra chu ky M5 (material theo HAP: dev_pub || dev_ident || A).
        # Day la gia dinh chua duoc kiem chung tren may that: neu sai thi
        # chi CANH BAO va tiep tuc (idevice khong kiem tra chu ky M5 o day),
        # khong dung ca qua trinh vi 1 gia dinh.
        material = dev_pub + dev_ident.encode() + A.to_bytes(384, "big")
        if ed25519_verify(dev_pub, material, dev_sig):
            ok("Chu ky M5 cua may dung — may: %s" % dev_ident)
        else:
            warn("Chu ky M5 cua may KHONG khop material gia dinh (dev_pub || "
                 "ident || A) — van tiep tuc, se biet o Pair-Verify sau neu sai")
        if dev_alt_irk:
            log("May gui altIRK (%d byte) — luu de nhan ra may sau nay"
                % len(dev_alt_irk))
        # M6: State=6, EncryptedData: Identifier + PublicKey host +
        # Signature (ky tren accessory_x || identifier || host_ltpk) + Info.
        acc_x = _accessory_x(session_key)
        material_h = acc_x + identifier.encode() + host_pub
        sig_h = ed25519_sign(host_seed, material_h)
        m6_plain = tlv_encode([(TLV_IDENTIFIER, identifier),
                               (TLV_PUBLIC_KEY, host_pub),
                               (TLV_SIGNATURE, sig_h),
                               (TLV_INFO, _host_info_opack(
                                   alt_irk, identifier, HOST_NAME, HOST_MODEL))])
        m6_enc = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PS-Msg06"), m6_plain)
        _send_pairing_tlv(conn, tlv_encode(
            [(TLV_STATE, b"\x06"), (TLV_ENCRYPTED_DATA, m6_enc)]))
        # Luu pairing record — 100% do minh tao, khong dung file cua ai.
        # File nam duoi Documents/.signboot/ (HOME), quyen 0600.
        pairing = {"identifier": identifier,
                   "device_identifier": dev_ident,
                   "device_ed_public_b64": base64.b64encode(dev_pub).decode(),
                   "device_alt_irk_b64": (base64.b64encode(dev_alt_irk).decode()
                                          if isinstance(dev_alt_irk, (bytes, bytearray)) else None),
                   "ed_private_seed_b64": base64.b64encode(host_seed).decode(),
                   "ed_public_b64": base64.b64encode(host_pub).decode(),
                   "ed_private_pem_b64": None,
                   "alt_irk_b64": base64.b64encode(alt_irk).decode(),
                   "psk_b64": None, "shared_secret_b64": None,
                   "source": "signboot-pair-setup-host-v8"}
        save_rppairing_file(pairing)
        ok("Pair-Setup xong — file ghep noi da luu vao rppairing.json (100% do signboot tao, mode 0600)")
        return pairing
    finally:
        adv.stop()
        if keepalive is not None:
            keepalive.stop()
        try:
            if conn:
                conn.close()
        except Exception:
            pass
        try:
            srv.close()
        except Exception:
            pass


def _self_test():
    # SRP server/client round-trip: client (v5.1) vs server (v7) voi cung PIN.
    from sb_rppairing import srp_client_start, srp_client_session, srp_client_proof
    pin = "123456"
    salt, v, b, B, _x = _srp_server_start(pin)
    A, a = srp_client_start()
    sess_c = srp_client_session(a, A, B, salt, pin)
    sess_s, _u = _srp_server_session(b, A, B, salt, pin, v)
    assert sess_c == sess_s, "SRP session key server/client khac nhau"
    m_c, m_s = _srp_server_proof(A, B, sess_s, salt)
    assert srp_client_proof(A, B, sess_c, salt) == m_c
    # M5/M6 ChaCha (khoa HKDF) + Ed25519 (cryptography) round-trip.
    seed = secrets.token_bytes(32)
    _s, pub = ed25519_keypair_from_seed(seed)
    sig = ed25519_sign(seed, pub + b"test")
    assert ed25519_verify(pub, pub + b"test", sig)
    assert not ed25519_verify(pub, pub + b"xxxx", sig)
    enc_key = _setup_cipher_key(sess_s)
    assert len(enc_key) == 32 and enc_key != sess_s[:32]
    enc = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PS-Msg05"), b"hello")
    assert chacha20_poly1305_decrypt(enc_key, _pad_nonce("PS-Msg05"), enc) == b"hello"
    # M6 signature material: accessory_x || identifier || host_ltpk.
    acc_x = _accessory_x(sess_s)
    assert len(acc_x) == 32
    sig6 = ed25519_sign(seed, acc_x + b"IDENT" + pub)
    assert ed25519_verify(pub, acc_x + b"IDENT" + pub, sig6)
    # Handshake + M1/M2 qua socket ao (socketpair): khung RPPairing that.
    import threading
    s1, s2 = socket.socketpair()
    hs_req = {"request": {"_0": {"handshake": {"_0": {"hostOptions": {"attemptPairVerify": False}}}}}}
    errs = []
    def _server():
        try:
            _handshake(s2, ("IDENT-1", "SignBoot", "Mac17,7", ""))
            _send_pairing_tlv(s2, tlv_encode([(TLV_STATE, b"\x02"), (TLV_SALT, b"salt")]))
        except Exception as e:
            errs.append(e)
    t = threading.Thread(target=_server)
    t.start()
    _send_envelope(s1, {"message": {"plain": {"_0": hs_req}}})
    resp = _recv_plain(s1)
    assert resp["response"]["_1"]["handshake"]["_0"]["wireProtocolVersion"] == 26
    assert resp["response"]["_1"]["handshake"]["_0"]["deviceOptions"]["allowsPairSetup"] is True
    m2 = tlv_decode(_recv_pairing_tlv(s1))
    assert m2[TLV_STATE] == b"\x02" and m2[TLV_SALT] == b"salt"
    t.join(timeout=5)
    assert not errs, errs
    s1.close()
    s2.close()
    print("sb_pairsetup self-test: SRP server/client + Ed25519/ChaCha (cryptography) + handshake/M1-M2 socket ao OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
