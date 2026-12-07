# sb_pairsetup.py — signboot v6: Pair-Setup HOST MODE, 100% code cua SignDev.
# Viet lai tu HAP Pair-Setup (RFC 5054 SRP-3072 + TLV8) va tai lieu cong khai
# ve RPPairing host/responder mode. KHONG copy code tu bat ky du an nao,
# KHONG dung file cua siboot hay bat ky du an nao khac, KHONG dung thu vien
# ngoai — chi stdlib + cac module tu viet sb_ed25519 / sb_chacha / sb_mdns.
#
# Luong HOST MODE (nguoc voi client mode o v5.1):
#   1) signboot mo TCP listener o 0.0.0.0:<port> (mac dinh 49153),
#      quang ba mDNS _remotepairing-pairable-host._tcp (sb_mdns).
#   2) User vao Cai dat > Quyen rieng tu & Bao mat > Che do nha phat trien,
#      bam "Pair with signboot". iPhone se tu noi toi listener cua minh.
#   3) SRP Pair-Setup phia SERVER (M1-M6, HAP):
#      M1 may -> host: Method=0(Pair-Setup), State=1
#      M2 host -> may: State=2, Salt, PublicKey B
#      M3 may -> host: State=3, PublicKey A, Proof M
#      M4 host -> may: State=4, Proof (server proof)
#      M5 may -> host: State=5, EncryptedData (ChaCha, key=K, nonce PS-Msg05)
#      M6 host -> may: State=6, EncryptedData (ChaCha, nonce PS-Msg06)
#   4) Luu pairing record vao rppairing.json (mode 0600): identifier,
#      host Ed25519 seed/pub, device Ed25519 pub, device identifier, altIRK.
#
# Dinh dang khung tren ket noi host: TLV8, truoc moi ban tin la 4 byte
# do dai big-endian. Ghi chu thanh that: tai lieu cong khai khong ghi ro
# 100% khung cua ket noi host (co the la RemoteXPC/OPack); neu may gui
# dang khac, code se bao loi kem 300 ky tu dau cua du lieu that thay vi
# doan tiep. CHUA TEST tren iPhone that — chi kiem tra offline.
import hashlib
import secrets
import socket
import struct
import threading

from sb_common import HOME, SignBootError, ask, log, ok, warn
from sb_ed25519 import keypair_from_seed, public_from_seed, sign as ed_sign, verify as ed_verify
from sb_chacha import chacha20_poly1305_encrypt, chacha20_poly1305_decrypt
from sb_mdns import MDNSAdvertiser, detect_wifi_ip, make_pairing_advertisement
from sb_rppairing import (PAIRING_FILE, SRP_G, SRP_N, _srp_k, hkdf_sha512,
                          load_rppairing_file, save_rppairing_file,
                          tlv_decode, tlv_encode,
                          TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_IDENTIFIER,
                          TLV_METHOD, TLV_PROOF, TLV_PUBLIC_KEY, TLV_SALT,
                          TLV_SIGNATURE, TLV_STATE)

LISTEN_PORT = 49153
USERNAME = "Pair-Setup"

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

def _recv_framed(conn, timeout=120):
    conn.settimeout(timeout)
    hdr = b""
    while len(hdr) < 4:
        c = conn.recv(4 - len(hdr))
        if not c:
            raise SignBootError("May dong ket noi khi dang cho ban tin Pair-Setup")
        hdr += c
    (n,) = struct.unpack(">I", hdr)
    if n <= 0 or n > 65536:
        raise SignBootError("Pair-Setup: do dai ban tin bat thuong (%d) — may co the dung khung khac, du lieu dau: %s" % (n, hdr[:300]))
    buf = b""
    while len(buf) < n:
        c = conn.recv(min(65536, n - len(buf)))
        if not c:
            raise SignBootError("May dong ket noi giua ban tin Pair-Setup")
        buf += c
    return buf

def _send_framed(conn, data):
    conn.sendall(struct.pack(">I", len(data)) + data)

def _expect_state(tlv, want, step):
    if TLV_ERROR in tlv:
        raise SignBootError("Pair-Setup %s: may bao loi: %s" % (step, tlv[TLV_ERROR]))
    got = tlv.get(TLV_STATE)
    if got != bytes([want]):
        raise SignBootError("Pair-Setup %s: doi State=0x%02x, nhan duoc %s (du lieu: %s)" % (step, want, got, str(tlv)[:300]))

def run_pair_setup_host(timeout=300):
    """Chay Pair-Setup host mode. Tra pairing dict da luu vao rppairing.json.
    Hoi user nhap PIN 6 so HIEN TREN MAN HINH a-Shell (PIN do minh tao)."""
    import uuid
    pin = "%06d" % secrets.randbelow(1000000)
    identifier = str(uuid.uuid4()).upper()
    host_seed = secrets.token_bytes(32)
    host_pub = public_from_seed(host_seed)
    salt, v, b, B, _x = _srp_server_start(pin, USERNAME)
    log("Pair-Setup host mode — minh tao PIN, KHONG dung file cua ai ca")
    print("\n  >>> MA PIN GHEP NOI (6 so): %s" % pin)
    print("  Mo Cai dat > Quyen rieng tu & Bao mat > Che do nha phat trien,")
    print("  bam 'Pair with signboot', nhap ma PIN tren khi may hoi.\n")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT))
    srv.listen(1)
    srv.settimeout(timeout)
    # v6.1: log dia chi that may se noi toi — listener 0.0.0.0 nghia la
    # tat ca interface, nhung iPhone se noi qua IP Wi-Fi (xem sb_mdns).
    wifi_ip = detect_wifi_ip()
    log("Listener dang nghe 0.0.0.0:%d — iPhone se noi toi IP Wi-Fi %s:%d (mDNS thu 3 duong: nghe+unicast, loopback VPN, IPv6)"
        % (LISTEN_PORT, wifi_ip or "khong biet", LISTEN_PORT))
    instance, host_name, txt, _auth_key = make_pairing_advertisement(LISTEN_PORT, identifier)
    adv = MDNSAdvertiser(instance, host_name, LISTEN_PORT, txt, host_ip=wifi_ip)
    adv.start()
    conn = None
    try:
        log("Dang cho iPhone ket noi toi listener port %d (toi da %d giay)..." % (LISTEN_PORT, timeout))
        conn, addr = srv.accept()
        ok("iPhone da ket noi tu %s" % (addr[0],))
        adv.stop()
        # M1: may gui Method=0, State=1.
        m1 = tlv_decode(_recv_framed(conn))
        _expect_state(m1, 0x01, "M1")
        # M2: State=2, Salt, PublicKey B.
        _send_framed(conn, tlv_encode([(TLV_STATE, b"\x02"), (TLV_SALT, salt),
                                       (TLV_PUBLIC_KEY, B.to_bytes(384, "big"))]))
        # M3: State=3, PublicKey A, Proof M.
        m3 = tlv_decode(_recv_framed(conn))
        _expect_state(m3, 0x03, "M3")
        A = int.from_bytes(m3[TLV_PUBLIC_KEY], "big")
        proof_client = m3[TLV_PROOF]
        session_key, _u = _srp_server_session(b, A, B, salt, pin, v)
        m_client, m_server = _srp_server_proof(A, B, session_key, salt)
        if proof_client != m_client:
            raise SignBootError("Pair-Setup M3: proof cua may khong dung — PIN nhap sai hoac may khong phai may nay")
        ok("SRP M3 dung — PIN dung")
        # M4: State=4, Proof (server proof).
        _send_framed(conn, tlv_encode([(TLV_STATE, b"\x04"), (TLV_PROOF, m_server)]))
        # M5: State=5, EncryptedData (ChaCha, key=session_key, nonce PS-Msg05).
        m5 = tlv_decode(_recv_framed(conn))
        _expect_state(m5, 0x05, "M5")
        enc_key = session_key[:32]  # session key HAP 64 byte, ChaCha chi lay 32 byte dau
        plain5 = chacha20_poly1305_decrypt(enc_key, _pad_nonce("PS-Msg05"), m5[TLV_ENCRYPTED_DATA])
        tlv5 = tlv_decode(plain5)
        dev_ident = tlv5.get(TLV_IDENTIFIER, b"").decode(errors="replace")
        dev_pub = tlv5.get(TLV_PUBLIC_KEY)
        dev_sig = tlv5.get(TLV_SIGNATURE)
        if not dev_pub or not dev_sig:
            raise SignBootError("Pair-Setup M5: thieu khoa cong khai / chu ky cua may")
        # Kiem tra chu ky M5: material = device_pub || device_ident || A(384).
        material = dev_pub + dev_ident.encode() + A.to_bytes(384, "big")
        if not ed_verify(dev_pub, material, dev_sig):
            raise SignBootError("Pair-Setup M5: chu ky cua may khong dung")
        ok("Chu ky M5 cua may dung — may: %s" % dev_ident)
        # M6: State=6, EncryptedData: Identifier + PublicKey host + Signature.
        # material host = host_pub || identifier || device_pub.
        material_h = host_pub + identifier.encode() + dev_pub
        sig_h = ed_sign(host_seed, material_h)
        m6_plain = tlv_encode([(TLV_IDENTIFIER, identifier), (TLV_PUBLIC_KEY, host_pub),
                               (TLV_SIGNATURE, sig_h)])
        m6_enc = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PS-Msg06"), m6_plain)
        _send_framed(conn, tlv_encode([(TLV_STATE, b"\x06"), (TLV_ENCRYPTED_DATA, m6_enc)]))
        # Luu pairing record — 100% do minh tao, khong dung file cua ai.
        pairing = {"identifier": identifier,
                   "device_identifier": dev_ident,
                   "device_ed_public_b64": __import__("base64").b64encode(dev_pub).decode(),
                   "ed_private_seed_b64": __import__("base64").b64encode(host_seed).decode(),
                   "ed_public_b64": __import__("base64").b64encode(host_pub).decode(),
                   "ed_private_pem_b64": None,
                   "alt_irk_b64": __import__("base64").b64encode(secrets.token_bytes(16)).decode(),
                   "psk_b64": None, "shared_secret_b64": None,
                   "source": "signboot-pair-setup-host"}
        save_rppairing_file(pairing)
        ok("Pair-Setup xong — file ghep noi da luu vao rppairing.json (100% do signboot tao)")
        return pairing
    finally:
        adv.stop()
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
    # SRP server/client round-trip: client (v5.1) vs server (v6) voi cung PIN.
    from sb_rppairing import srp_client_start, srp_client_session, srp_client_proof
    pin = "123456"
    salt, v, b, B, _x = _srp_server_start(pin)
    A, a = srp_client_start()
    sess_c = srp_client_session(a, A, B, salt, pin)
    sess_s, _u = _srp_server_session(b, A, B, salt, pin, v)
    assert sess_c == sess_s, "SRP session key server/client khac nhau"
    m_c, m_s = _srp_server_proof(A, B, sess_s, salt)
    assert srp_client_proof(A, B, sess_c, salt) == m_c
    # M5/M6 ChaCha round-trip + Ed25519 pure.
    seed = secrets.token_bytes(32)
    pub = public_from_seed(seed)
    sig = ed_sign(seed, pub + b"test")
    assert ed_verify(pub, pub + b"test", sig)
    assert not ed_verify(pub, pub + b"xxxx", sig)
    enc = chacha20_poly1305_encrypt(sess_s[:32], _pad_nonce("PS-Msg05"), b"hello")
    assert chacha20_poly1305_decrypt(sess_s[:32], _pad_nonce("PS-Msg05"), enc) == b"hello"
    print("sb_pairsetup self-test: SRP server/client + Ed25519 + ChaCha M5/M6 OK")
    return 0

if __name__ == "__main__":
    raise SystemExit(_self_test())
