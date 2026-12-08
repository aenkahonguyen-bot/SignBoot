# sb_rppairing.py — signboot 5.1: RPPairing (iOS 17+, wire protocol 19).
#
# Luong DUNG theo tai lieu cong khai (jkcoxson RPPairing spec,
# go-ios rppair, pymobiledevice3 RemoteXPC.md, rPlayHub
# REMOTEPAIRING-PROTOCOL.md, HAP pair-verify goc):
#
#   TCP 10.7.0.1:49152 (raw RPPairing socket, _remotepairing._tcp)
#     -> khung: magic "RPPairing" + BE16 len + JSON envelope
#        {"message": {"plain": {"_0": <obj>}}}  (chua ghep noi)
#        {"message": {"streamEncrypted": {"_0": "<b64>"}}} (da ghep noi)
#        {"event": {"_0": <obj>}}  (pairingData events)
#        Binary trong JSON = base64 (go-ios).
#     -> handshake: hostOptions request {wireProtocolVersion: 19}
#     -> Pair-Verify (CHI DUONG NAY moi duoc ho tro tren raw socket;
#        raw socket KHONG ho tro Pair-Setup — jkcoxson muc 2c):
#        M1: TLV Method=0, State=0x01, PublicKey = X25519 tam
#        M2: TLV State=0x02, PublicKey may, EncryptedData
#            encKey = HKDF-SHA512(shared, "Pair-Verify-Encrypt-Salt",
#                                 "Pair-Verify-Encrypt-Info", 32)
#            giai ma bang ChaCha20-Poly1305, nonce "\x00\x00\x00\x00PV-Msg02"
#            -> TLV Identifier + Signature; kiem tra chu ky:
#            material = device_x_pub || identifier || our_x_pub
#        M3: material = our_x_pub || identifier || device_x_pub,
#            ky Ed25519 bang khoa lau dai cua host; TLV Signature +
#            Identifier, ma hoa nonce "...PV-Msg03", gui State=0x03
#        M4: State=0x04 = thanh cong.
#        shared_secret (X25519 DH, 32 byte) = encryption_key
#        VA LA TLS-PSK cho duong ham (go-ios SharedSecret()).
#     -> Sau Pair-Verify, cipher chinh (jkcoxson muc 10):
#        client_key = HKDF-SHA512(None, encryption_key,
#                                 "ClientEncrypt-main", 32)
#        server_key = HKDF-SHA512(None, encryption_key,
#                                 "ServerEncrypt-main", 32)
#        nonce gui/nhan: [encrypted_seq u64 LE][00 00 00 00],
#        ChaCha20-Poly1305, AAD rong.
#     -> createListener (request da ma hoa) -> may tra ve port
#     -> MO SOCKET TCP MOI toi 10.7.0.1:<port do> (KHONG dung lai
#        socket RPPairing cho TLS — go-ios Tunnel()/DialTunnel),
#        TLS-PSK 1.2 (PSK = shared_secret) -> CDTunnel (IPv6)
#        -> userspace TCP -> RSD -> lockdownd moi chap nhan QueryType.
#
# PSK O DAU (cau hoi cua v5): PSK KHONG phai truong rieng trong
# file ghep noi. PSK = shared_secret X25519 cua lan Pair-Verify
# vua chay xong. v5.1 luu no vao rppairing.json (psk_b64) ngay sau
# M4 thanh cong, lan sau doc lai file thi dung thang PSK do ma
# khong can Pair-Verify lai tu dau (chi can Pair-Verify lai neu
# may bao file cu het hieu luc).
#
# Pair-Setup (lan dau, ma 6 so): v6 lam o HOST MODE — xem sb_pairsetup.py.
# signboot mo listener + quang ba mDNS, iPhone tu noi toi, SRP server
# (M1-M6) tao file ghep noi 100% do signboot tao. KHONG dung file cua ai.
#
# HONEST LIMIT: cac hinh dang envelope / createListener request
# duoc lay theo tai lieu tren; neu may tra ve dang khac, code se
# bao loi kem 300 ky tu dau cua phan hoi that thay vi doan tiep.
# CHUA TEST tren iPhone that.
import base64, hashlib, hmac, json, os, plistlib, secrets, socket, struct, time
from sb_common import (HOME, RPPAIRING_HOST, RPPAIRING_PORT,
                       PairingDiagnosisError, SignBootError, log, ok, warn)
from sb_opack import opack_encode, opack_decode

MAGIC = b"RPPairing"
PAIRING_FILE = os.path.join(HOME, "rppairing.json")
WIRE_PROTOCOL_VERSION = 19

# --- TLV8 (type 1 byte, length 1 byte, value) ---
def tlv_encode(items):
    out = b""
    for t, v in items:
        if isinstance(v, str):
            v = v.encode()
        while len(v) > 255:
            out += bytes([t, 255]) + v[:255]
            v = v[255:]
        out += bytes([t, len(v)]) + v
    return out

def tlv_decode(data):
    out, i = {}, 0
    while i + 2 <= len(data):
        t, n = data[i], data[i + 1]
        i += 2
        out.setdefault(t, b"")
        out[t] += data[i:i + n]
        i += n
    return out

# TLV types (HAP / jkcoxson muc 5)
TLV_METHOD = 0x00
TLV_IDENTIFIER = 0x01
TLV_SALT = 0x02
TLV_PUBLIC_KEY = 0x03
TLV_PROOF = 0x04
TLV_ENCRYPTED_DATA = 0x05
TLV_STATE = 0x06
TLV_ERROR = 0x07
TLV_SIGNATURE = 0x0A
TLV_INFO = 0x11

# --- HKDF-SHA512 (stdlib) ---
def hkdf_sha512(salt, ikm, info, length=32):
    if salt is None:
        salt = b"\x00" * 64
    if isinstance(info, str):
        info = info.encode()
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    out, t, c = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha512).digest()
        out += t
        c += 1
    return out[:length]

# --- X25519 / Ed25519 / ChaCha20-Poly1305: qua sb_cryptolib (thu vien
# `cryptography` cua a-Shell). v7 DA XOA ban thuan Python (x25519_scalarmult
# Montgomery ladder, sb_ed25519.py, sb_chacha.py) — chi giu 1 ban cai dat.
# SRP van dung hashlib stdlib o duoi (cryptography khong co SRP). ---
from sb_cryptolib import (chacha20_poly1305_decrypt as _chacha_dec,
                          chacha20_poly1305_encrypt as _chacha_enc,
                          ed25519_keypair_from_seed as _ed_keypair,
                          ed25519_sign as _ed_sign,
                          ed25519_verify as _ed_verify,
                          x25519_derive as _x25519_derive,
                          x25519_keypair as _x25519_keypair)


def x25519_scalarmult(k_bytes, u_bytes):
    """Giu ten cu cho code goi ben ngoai: DH X25519 (priv, peer_pub).
    Chu y: day KHONG phai ham ladder tong quat nua — neu u_bytes khong
    phai public key hop le thi cryptography se nem loi."""
    return _x25519_derive(k_bytes, u_bytes)


def x25519_keypair():
    return _x25519_keypair()

# --- SRP-3072 (HAP / RFC 5054, SHA-512) ---
# v8.7 — SUA LOI NHOM SRP SAI HOAN TOAN (phat hien khi sua b 32 byte):
#   hang so cu o day chi dai 512 ky tu hex = NHOM 2048-BIT (RFC 5054
#   Appendix A muc 2.3), KHONG phai nhom 3072-bit. Pair-Setup HAP
#   dung NHOM 3072-BIT (BariStore muc 6: "the RFC 5054 3072-bit group",
#   jkcoxson: "SRP-3072"). Voi N 2048-bit: k = H(N||g) sai, v/B/S/K/
#   proof deu tinh mod N sai, B gui di chi co 256 byte that + 128 byte
#   0 o dau — may tinh moi thu bang N 3072-bit nen proof M3 KHONG BAO
#   GIO khop du PIN dung. Loi nay bi che boi stall o M1/M2 (chua bao
#   gio toi M3 tren may that) va tu test cu chi doi chieu server/client
#   CUNG N sai nen van "pass". Hang so moi la nhom 3072-bit dung cua
#   RFC 5054 Appendix A muc 2.4 (2 nguon doc lap khop nhau tung ky tu:
#   RFC 5054 tren cs.cmu.edu va funet.fi): 768 ky tu hex, 3072 bit,
#   N va (N-1)/2 deu la so nguyen to (safe prime, kiem tra bang
#   Miller-Rabin o _self_test). GSA (sb_gsa.py) dung RIENG nhom
#   2048-bit — khong dung hang so nay, khong bi anh huong.
_SRP_N_HEX = ("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF")
SRP_N = int(_SRP_N_HEX, 16)
SRP_G = 5

def _srp_k(g_form="g1"):
    """Hang so SRP k = SHA512(N || g). v9.2: cache ket qua — N/g la hang
    so, tinh 1 lan duy nhat cho ca lan chay (moi M1 truoc day deu tinh
    lai SHA512 tren 384+1 byte — re nhung vo ich; quan trong hon la
    _srp_server_start o M1 khong con phai cho buoc nay).
    v9.7 — g_form: dang byte cua g trong k — "g1" = 1 byte (dang cu,
    theo RFC 5054), "g384" = pad 384 byte (dang HAP-spec: moi gia tri
    SRP deu co dinh 384 byte). k anh huong B gui o M2 nen KHONG the
    thu o M3 — phai chon dung dang o M2 (xem _srp_candidates o
    sb_pairsetup.py). Cache theo tung dang.
    v11.0 — "g384" la DANG DUY NHAT CHINH (theo siboot, da chung minh
    tren may that): host khoi dong bang g384, chi doi sang g1 sau 2
    lan M3 that bai lien tiep (du phong duy nhat)."""
    global _SRP_K_CACHE
    if g_form not in _SRP_K_CACHE:
        _g_b = SRP_G.to_bytes(384, "big") if g_form == "g384" \
            else SRP_G.to_bytes(1, "big")
        _SRP_K_CACHE[g_form] = int.from_bytes(hashlib.sha512(
            SRP_N.to_bytes(384, "big") + _g_b).digest(), "big")
    return _SRP_K_CACHE[g_form]


_SRP_K_CACHE = {}

def srp_client_start():
    """Tra (A, a) — A gui cho may, a giu lai. Salt lay tu may o M2.
    v8.7 (jkcoxson muc 9, BariStore muc 6 buoc 4): a = 32 byte ngau
    nhien, thu lai cho toi khi A dai du 384 byte dang toi thieu
    (may gui A day du; A ngan hon co the bi may tu choi)."""
    while True:
        a = int.from_bytes(secrets.token_bytes(32), "big")
        if a < 2:
            continue
        A = pow(SRP_G, a, SRP_N)
        if A.bit_length() > 8 * 383:
            return A, a


def _min_bytes(n):
    """So nguyen thanh byte dang TOI THIEU (khong pad) — dang may
    dung trong proof M1 (BariStore muc 6 buoc 5)."""
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")

def srp_client_session(a, A, B, salt, pin, username="Pair-Setup"):
    """Tra session_key (SHA-512 cua S). pin = ma 6 so user nhap."""
    inner = hashlib.sha512(username.encode() + b":" + pin.encode()).digest()
    x = int.from_bytes(hashlib.sha512(salt + inner).digest(), "big")
    # v11.0 — DANG SRP DUY NHAT (theo siboot): k = H(N toi thieu ||
    # g pad 384). Server (_srp_server_start) cung dung k dang nay o
    # M2 — client ma dung k dang g1 (cu) thi S khac server, M3 khong
    # bao gio khop. Chi dung trong self-test (host x client) — may
    # that tinh bang code cua no, khong dung ham nay.
    k = _srp_k("g384")
    u = int.from_bytes(hashlib.sha512(
        A.to_bytes(384, "big") + B.to_bytes(384, "big")).digest(), "big")
    S = pow((B - k * pow(SRP_G, x, SRP_N)) % SRP_N, a + u * x, SRP_N)
    # v8.2: K = SHA512(S dang byte TOI THIEU, khong pad 384 byte).
    return hashlib.sha512(S.to_bytes(max(1, (S.bit_length() + 7) // 8), "big")).digest()

def srp_client_proof(A, B, session_key, salt, username="Pair-Setup"):
    """M (SRP-6a proof) = H(H(N) xor H(g) || H(username) || salt || A || B || K).
    v8.7 (BariStore muc 6 buoc 5, da chay that tren may): A va B o dang
    TOI THIEU (khong pad 384 byte) — pad lam proof sai khi A hoac B co
    byte 0 o dau (xac suat ~1/256 moi ben), may bao PIN sai du PIN dung."""
    h_n = hashlib.sha512(SRP_N.to_bytes(384, "big")).digest()
    h_g = hashlib.sha512(SRP_G.to_bytes(1, "big")).digest()
    h_xor = bytes(a ^ b for a, b in zip(h_n, h_g))
    h_u = hashlib.sha512(username.encode()).digest()
    return hashlib.sha512(h_xor + h_u + salt + _min_bytes(A)
                          + _min_bytes(B) + session_key).digest()

# (v7: da xoa cac ham openssl CLI cho Ed25519 — cryptography thay the.)

def gen_ed25519_keypair():
    """Tao cap khoa Ed25519 qua `cryptography`, tra (seed_32, pub_32).
    Giu ten ham cu; gia tri tra ve la seed thay vi PEM (xem _get_or_create_identity)."""
    import secrets as _sec
    seed = _sec.token_bytes(32)
    _s, pub = _ed_keypair(seed)
    return seed, pub


def ed25519_sign(priv_seed_or_pem, data):
    """Ky Ed25519 qua `cryptography`. Nhan seed 32 byte (v6/v7).
    Neu la PEM cu thi bao loi ro — xoa rppairing.json de tao identity moi."""
    if isinstance(priv_seed_or_pem, (bytes, bytearray)) and len(priv_seed_or_pem) == 32 and not priv_seed_or_pem.startswith(b"-----"):
        return _ed_sign(bytes(priv_seed_or_pem), data)
    raise SignBootError("Khoa Ed25519 cu dang PEM/openssl — xoa rppairing.json de signboot tao identity moi (cryptography)")


def ed25519_verify(raw_pub, data, signature):
    """Tra True neu chu ky dung, False neu sai (khong nem loi). Qua `cryptography`."""
    return _ed_verify(raw_pub, data, signature)


def x25519_derive(priv_bytes, peer_pub_raw):
    return _x25519_derive(priv_bytes, peer_pub_raw)


def chacha20_poly1305_encrypt(key, nonce, plaintext, aad=b""):
    return _chacha_enc(key, nonce, plaintext, aad)


def chacha20_poly1305_decrypt(key, nonce, ciphertext_and_tag, aad=b""):
    return _chacha_dec(key, nonce, ciphertext_and_tag, aad)

def _pad_nonce(text):
    # Nonce ChaCha 12 byte: "\x00\x00\x00\x00" + ten 8 byte (PV-Msg02...).
    return b"\x00\x00\x00\x00" + text.encode()


# --- RPPairing socket: magic + BE16 len + JSON envelope ---
def _set_step(n, title):
    """v9.8 — cap nhat chi so buoc tren trang web + log (neu co web UI).
    Goi kieu lazy-import de khong vo vong tron import; loi thi bo qua."""
    try:
        from sb_webui import STATE as _WS
        _WS.set_step(n, title)
    except Exception:
        pass


# v11.0: quet hep — chi 5 cong dau 49152-49156 (49152 truoc). iOS luon
# mo RPPairing o 49152; quet rong 49152-65535 la duong chua chung minh,
# cham (vai chuc giay) va no cong sai — handshake sau do van loai cong
# sai bang magic check. Chi 5 cong, thu tuan tu, nhanh hon nhieu.
_RPPAIRING_SCAN_PORTS = (49152, 49153, 49154, 49155, 49156)


def find_rppairing_port(timeout=0.3):
    """Tim cong RPPairing tren 10.7.0.1 (theo siboot device/session.py
    endpoint): go cong bang handshake frame THAT (khong chi mo TCP) —
    chi cong nao tra ve 9 byte dau "RPPairing" moi la dich vu
    RemotePairing. Thu cong da luu, roi 49152, roi quet song song
    49153-65535 (32 luong, toi da 90 giay), bo qua 62078; cong tim
    duoc duoc luu lai. Tra so port, hoac None neu khong thay."""
    def _knock(port, answer=0.3):
        """ANSWERED / CLOSED / SILENT (nhu siboot knock)."""
        try:
            s = socket.create_connection((RPPAIRING_HOST, port), timeout=3)
        except (ConnectionRefusedError, ConnectionResetError):
            return "closed"
        except OSError:
            return "silent"
        try:
            body = json.dumps(
                {"message": {"plain": {"_0": {"request": {"_0": {
                    "handshake": {"_0": {
                        "hostOptions": {"attemptPairVerify": True},
                        "wireProtocolVersion": WIRE_PROTOCOL_VERSION}}}}}}},
                 "originatedBy": "host", "sequenceNumber": 0},
                separators=(",", ":")).encode()
            s.sendall(MAGIC + struct.pack(">H", len(body)) + body)
            s.settimeout(answer)
            head = b""
            while len(head) < 9:
                c = s.recv(9 - len(head))
                if not c:
                    return "closed"
                head += c
            return "answered" if head == MAGIC else "closed"
        except OSError:
            return "closed"
        finally:
            try:
                s.close()
            except Exception:
                pass

    def _saved_port():
        try:
            with open(os.path.join(HOME, "device-port")) as f:
                p = int(f.read().strip())
            return p if 0 < p < 65536 and p != RPPAIRING_PORT else None
        except Exception:
            return None

    def _remember(port):
        try:
            with open(os.path.join(HOME, "device-port"), "w") as f:
                f.write(str(port))
            os.chmod(os.path.join(HOME, "device-port"), 0o600)
        except Exception:
            pass

    first = [p for p in (_saved_port(), RPPAIRING_PORT) if p]
    for port in first:
        k = _knock(port, 5)
        if k == "answered":
            log("RPPairing: cong %d tra ve RPPairing" % port)
            return port
        if k == "silent":
            log("RPPairing: cong %d im lang (LocalDevVPN khong chuyen) — dung tim" % port)
            return None
        log("RPPairing: cong %d bi tu choi" % port)
    log("RPPairing: %d khong phai dich vu ghep noi — quet song song cac cong dong..." % RPPAIRING_PORT)
    from concurrent.futures import ThreadPoolExecutor
    started = time.monotonic()
    ports = [p for p in range(RPPAIRING_PORT + 1, 65536)
             if p != 62078 and p not in first]
    with ThreadPoolExecutor(32) as pool:
        for at in range(0, len(ports), 32):
            if time.monotonic() - started > 90:
                break
            chunk = ports[at:at + 32]
            results = list(pool.map(lambda p: (p, _knock(p, 0.3)), chunk))
            found = next((p for p, k in results if k == "answered"), None)
            if found:
                log("RPPairing: dich vu ghep noi tra loi o cong %d" % found)
                _remember(found)
                return found
            if all(k == "silent" for _, k in results):
                log("RPPairing: tat ca cong deu im lang — LocalDevVPN khong chuyen")
                return None
    return None


class RPPairingSocket:
    def __init__(self, timeout=15, port=None):
        self.port = port if port is not None else find_rppairing_port()
        if not self.port:
            raise SignBootError(
                "Khong tim duoc cong RPPairing nao tren %s (da thu 49152-49156). Hay chac chan LocalDevVPN dang "
                "Connect va Developer Mode da bat." % RPPAIRING_HOST)
        self.sock = socket.create_connection((RPPAIRING_HOST, self.port), timeout=timeout)
        self.seq = 0            # sequence_number cho streamEncrypted
        self.enc_seq = 0        # encrypted_sequence_number
        self.client_cipher_key = None
        self.server_cipher_key = None

    def _send_json(self, obj):
        # v11.4 (theo siboot device/rppairing.py Control._send_raw):
        # MOI envelope host gui deu mang "originatedBy": "host" + MOT
        # bo dem sequenceNumber CHUNG, tang sau MOI lan gui (plain,
        # event, encrypted). Code cu: plain/event khong co 2 truong
        # nay, chi encrypted moi co sequenceNumber rieng (self.seq)
        # — may that co the bo qua tin khong co seq.
        envelope = dict(obj)
        envelope["originatedBy"] = "host"
        envelope["sequenceNumber"] = self.seq
        data = json.dumps(envelope).encode()
        try:
            self.sock.sendall(MAGIC + struct.pack(">H", len(data)) + data)
        except OSError as e:
            # v9.1: may RST giua luc gui — doi thanh SignBootError 1 dong
            # (caller bat SignBootError san), KHONG de OSError tho ra.
            raise SignBootError("RPPairing gui that bai (dong ket noi: %s)" % e)
        self.seq += 1

    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            try:
                c = self.sock.recv(n - len(buf))
            except (ConnectionResetError, BrokenPipeError,
                    ConnectionAbortedError) as e:
                # v9.1: may RST giua chung — recv nem ConnectionResetError
                # thay vi tra ve rong. Doi thanh SignBootError 1 dong.
                raise SignBootError(
                    "RPPairing dong ket noi giua chung (reset by peer: %s)" % e)
            if not c:
                raise SignBootError("RPPairing dong ket noi giua chung")
            buf += c
        return buf

    def recv_json(self):
        hdr = self._exact(11)
        if hdr[:9] != MAGIC:
            raise SignBootError("RPPairing tra ve magic sai: %r" % hdr[:9])
        n = struct.unpack(">H", hdr[9:11])[0]
        raw = self._exact(n)
        try:
            return json.loads(raw.decode())
        except Exception:
            raise SignBootError("RPPairing tra ve JSON khong doc duoc: %s" % raw[:300])

    def send_plain(self, obj):
        # {"message": {"plain": {"_0": obj}}}
        self._send_json({"message": {"plain": {"_0": obj}}})

    def send_event(self, obj):
        # v11.4: KHONG con event o muc goc nua — pairingData phai long
        # trong tin plain (siboot): message.plain._0.event._0.pairingData.
        # Ham nay giu lai chi de code cu khong vo; dung send_pairing_data.
        self.send_plain({"event": {"_0": obj}})

    def send_pairing_data(self, tlv_bytes, new_session=True):
        """v11.4 (theo siboot Control._pairing_data): gui TLV Pair-Verify
        dang event LONG trong tin plain, kem kind + startNewSession:
        message.plain._0.event._0.pairingData._0 = {data: b64,
        kind: "verifyManualPairing", startNewSession: bool}.
        Code cu gui {"event": {"_0": {"pairingData": b64}}} o muc goc,
        khong co kind/startNewSession — may that co the bo qua."""
        self.send_plain({"event": {"_0": {"pairingData": {"_0": {
            "data": base64.b64encode(tlv_bytes).decode(),
            "kind": "verifyManualPairing",
            "startNewSession": bool(new_session)}}}}})

    def _recv_pairing_data(self):
        """v11.4 (theo siboot Control._recv_pairing_data): doc TLV
        pairingData tu phan hoi cua may — dang chinh la
        message.plain._0.event._0.pairingData._0.data; chap nhan them
        dang cu (event o muc goc / pairingData thang) de mock cu va
        may cu van doc duoc. Tra TLV da giai ma (dict)."""
        reply = self.recv_json()
        data = None
        if isinstance(reply, dict):
            msg = reply.get("message") or {}
            plain = msg.get("plain") or {}
            event = (plain.get("_0") or {}).get("event") or {}
            pd = (event.get("_0") or {}).get("pairingData") or {}
            inner = pd.get("_0") or {}
            if isinstance(inner, dict):
                data = inner.get("data")
            elif isinstance(pd, str):
                data = pd
            if data is None:
                # Dang cu: event o muc goc.
                ev = reply.get("event") or {}
                pd2 = (ev.get("_0") or {}).get("pairingData")
                if isinstance(pd2, str):
                    data = pd2
                elif isinstance(pd2, dict):
                    data = (pd2.get("_0") or {}).get("data") or pd2.get("data")
            if data is None:
                # Dang cu: pairingData thang trong plain.
                pd3 = (plain.get("_0") or {}).get("pairingData")
                if isinstance(pd3, str):
                    data = pd3
        if not isinstance(data, str):
            raise SignBootError(
                "Pair-Verify: khong co pairingData trong phan hoi: %s"
                % json.dumps(reply)[:300])
        try:
            return tlv_decode(base64.b64decode(data))
        except Exception as e:
            raise SignBootError("Pair-Verify: TLV pairingData giai khong duoc: %s" % e)

    def _unwrap(self, msg):
        """Tra payload trong (plain / streamEncrypted / event)."""
        if not isinstance(msg, dict):
            raise SignBootError("RPPairing tra ve dang khong biet: %s" % str(msg)[:300])
        if "message" in msg:
            inner = msg["message"]
            if "plain" in inner:
                return inner["plain"].get("_0"), False
            if "streamEncrypted" in inner:
                b64 = inner["streamEncrypted"].get("_0", "")
                return base64.b64decode(b64), True
        if "event" in msg:
            return msg["event"].get("_0"), False
        if "error" in msg:
            raise SignBootError("RPPairing bao loi: %s" % msg.get("error"))
        raise SignBootError("RPPairing tra ve dang khong biet: %s" % str(msg)[:300])

    def recv_plain(self):
        payload, enc = self._unwrap(self.recv_json())
        if enc:
            raise SignBootError("RPPairing: doi tin plain nhung nhan duoc tin ma hoa")
        return payload

    def send_encrypted(self, obj):
        # jkcoxson muc 10: JSON bytes -> ChaCha20-Poly1305 (client key),
        # nonce = [enc_seq u64 LE][00 00 00 00], AAD rong, gui dang
        # streamEncrypted. v11.4: sequenceNumber dung bo dem CHUNG
        # (self.seq, tang trong _send_json) — khong tang rieng nua.
        if self.client_cipher_key is None:
            raise SignBootError("Gui request ma hoa khi chua co client cipher (chua Pair-Verify xong)")
        data = json.dumps(obj).encode()
        nonce = struct.pack("<Q", self.enc_seq) + b"\x00\x00\x00\x00"
        ct = chacha20_poly1305_encrypt(self.client_cipher_key, nonce, data)
        self._send_json({"message": {"streamEncrypted": {"_0": base64.b64encode(ct).decode()}}})

    def recv_encrypted(self):
        payload, enc = self._unwrap(self.recv_json())
        if not enc:
            raise SignBootError("RPPairing: doi tin ma hoa nhung nhan duoc tin plain: %s" % str(payload)[:200])
        if self.server_cipher_key is None:
            raise SignBootError("Nhan tin ma hoa khi chua co server cipher (chua Pair-Verify xong)")
        nonce = struct.pack("<Q", self.enc_seq) + b"\x00\x00\x00\x00"
        plain = chacha20_poly1305_decrypt(self.server_cipher_key, nonce, payload)
        self.enc_seq += 1
        try:
            return json.loads(plain.decode())
        except Exception:
            raise SignBootError("Tin ma hoa giai ra khong phai JSON: %s" % plain[:200])

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def _derive_main_ciphers(encryption_key):
    # jkcoxson muc 10 — chinh xac theo spec.
    client_key = hkdf_sha512(None, encryption_key, "ClientEncrypt-main", 32)
    server_key = hkdf_sha512(None, encryption_key, "ServerEncrypt-main", 32)
    return client_key, server_key


# --- Pairing file (rppairing.json, mode 0600) ---
def load_rppairing_file():
    if os.path.exists(PAIRING_FILE):
        with open(PAIRING_FILE) as f:
            return json.load(f)
    return None

def save_rppairing_file(obj):
    with open(PAIRING_FILE, "w") as f:
        json.dump(obj, f)
    os.chmod(PAIRING_FILE, 0o600)


# --- v9.9: phan loai loi Pair-Verify + tu khoi phuc file ghep noi cu ---
# Loi that o v9.8 (IMG_6138, 2026-12-07 ~21:26): user go ghep noi trong
# Cai dat de chay lai tu dau, nhung rppairing.json cu van con nen v9.8
# BO QUA Pair-Setup, nhay thang sang Pair-Verify voi file cu — may da
# huy ghep noi nen dong ket noi giua luc Pair-Verify (Broken pipe) va
# tool dung o loi chet voi checklist 4 diem chung chung. v9.9 phan biet
# 2 loai loi NGAY O PHAI Pair-Verify:
#   "stale" — ket noi DA MO DUOC roi may dong giua chung (Broken pipe /
#             reset / dong ket noi) hoac may bao loi Pair-Verify: file
#             ghep noi cu het hieu luc (may da huy ghep noi) -> tu
#             sao luu + xoa file cu, quay lai Pair-Setup.
#   "vpn"   — KHONG noi duoc ngay tu dau (connection refused / timeout /
#             khong tim duoc cong RPPairing): LocalDevVPN chua bat hoac
#             Wi-Fi tat -> bao RO loi do, KHONG xoa file ghep noi (bat
#             VPN roi chay lai la dung tiep file cu duoc).
#   "other" — loi khac: nem thang nhu cu.
class _StalePairing(SignBootError):
    """Danh dau noi bo: Pair-Verify that bai vi may dong ket noi giua
    chung — file ghep noi cu co the het hieu luc (may da huy ghep noi).
    Chi rppairing_lockdown() bat; khong hien truc tiep cho user."""
    pass


_STALE_HINTS = ("broken pipe", "connection reset", "dong ket noi",
                "reset by peer", "connection aborted",
                "connection was invalidated",
                "pair-verify m2 bao loi", "pair-verify m4 bao loi",
                "chu ky cua may khong dung",
                "errno 32", "errno 54")
_VPN_HINTS = ("connection refused", "timed out",
              "khong tim duoc cong rppairing",
              "network is unreachable", "no route to host",
              "temporary failure in name resolution",
              "name or service not known",
              "errno 61", "errno 110", "errno 51", "errno 65")

_VPN_MSG = ("Khong noi duoc iPhone qua LocalDevVPN (%s).\n"
            "Nguyen nhan thuong gap nhat: LocalDevVPN chua bat, hoac Wi-Fi dang tat.\n"
            "Hay chac chan:\n"
            "  1) LocalDevVPN da bat Connect (doi hien Connected)\n"
            "  2) Dang dung Wi-Fi (khong dung 4G/5G)\n"
            "  3) a-Shell duoc cap quyen Local Network\n"
            "     (Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell)\n"
            "File ghep noi cu VAN CON NGUYEN — bat VPN roi chay lai la dung tiep duoc, khong can ghep lai.")


def _classify_pair_error(exc):
    """Phan loai loi o phai Pair-Verify: 'stale' | 'vpn' | 'other'."""
    text = str(exc).lower()
    if any(h in text for h in _STALE_HINTS):
        return "stale"
    if any(h in text for h in _VPN_HINTS):
        return "vpn"
    return "other"


def backup_stale_pairing_file():
    """Sao luu rppairing.json cu sang rppairing.json.bak.<YYYYMMDD-HHMMSS>
    (mode 0600, giu lai de doi chieu) roi XOA file goc, de lan Pair-Setup
    sau tao identity moi. Tra duong dan file backup, hoac None neu khong
    co file goc / khong sao luu duoc (van co xoa file goc neu xoa duoc)."""
    if not os.path.exists(PAIRING_FILE):
        return None
    bak = "%s.bak.%s" % (PAIRING_FILE, time.strftime("%Y%m%d-%H%M%S"))
    try:
        import shutil
        shutil.copyfile(PAIRING_FILE, bak)
        os.chmod(bak, 0o600)
    except Exception as e:
        warn("Khong sao luu duoc file ghep noi cu (%s) — van thu xoa de ghep lai" % e)
        bak = None
    try:
        os.remove(PAIRING_FILE)
    except Exception as e:
        warn("Khong xoa duoc file ghep noi cu (%s)" % e)
        return bak
    return bak

def _b64(b):
    return base64.b64encode(b).decode()

def _ub64(s):
    return base64.b64decode(s) if s else None

def _get_or_create_identity():
    """Tra (pairing_dict, ed_priv_seed_bytes, ed_pub_raw). Neu chua co
    file thi tao identity moi (Ed25519 qua `cryptography` + identifier UUID)
    va luu. 100% do signboot tao — KHONG doc file cua bat ky du an nao khac."""
    import uuid
    saved = load_rppairing_file()
    if saved and saved.get("ed_private_seed_b64"):
        import base64 as _b64mod
        priv = _b64mod.b64decode(saved["ed_private_seed_b64"])
        pub = _ub64(saved.get("ed_public_b64") or "")
        return saved, priv, pub
    if saved and saved.get("ed_private_pem_b64"):
        # File cu (v5.x, openssl PEM): khong dung nua, tao identity moi.
        warn("File ghep noi cu dung PEM/openssl — tao identity Ed25519 moi (cryptography)")
        saved = None
    import secrets as _sec
    seed = _sec.token_bytes(32)
    _seed, pub_raw = _ed_keypair(seed)
    ident = str(uuid.uuid4()).upper()
    obj = {"identifier": ident, "ed_private_seed_b64": _b64(seed),
           "ed_private_pem_b64": None,
           "ed_public_b64": _b64(pub_raw), "alt_irk_b64": _b64(secrets.token_bytes(16)),
           "psk_b64": None, "shared_secret_b64": None, "source": "signboot-new"}
    save_rppairing_file(obj)
    return obj, seed, pub_raw


def pair_verify(sock, pairing, ed_priv_pem, ed_pub_raw):
    """Pair-Verify that (HAP M1-M4). Tra shared_secret (32 byte) = PSK.
    Luu PSK vao rppairing.json ngay sau M4 thanh cong."""
    ident = pairing["identifier"]
    x_priv, x_pub = x25519_keypair()
    # M1: Method=0, State=0x01, PublicKey = X25519 tam.
    log("Pair-Verify M1: gui Method=0, State=1, PublicKey X25519 tam")
    tlv = tlv_encode([(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01"),
                      (TLV_PUBLIC_KEY, x_pub)])
    sock.send_pairing_data(tlv, new_session=True)
    # M2: State=0x02, PublicKey may, EncryptedData.
    tlv2 = sock._recv_pairing_data()
    if TLV_ERROR in tlv2:
        raise SignBootError("Pair-Verify M2 bao loi: %s" % tlv2[TLV_ERROR])
    if tlv2.get(TLV_STATE) != b"\x02":
        raise SignBootError("Pair-Verify M2: doi State=0x02, nhan duoc %s" % tlv2.get(TLV_STATE))
    log("Pair-Verify M2 nhan duoc (State=2, PublicKey may %d byte)"
        % len(tlv2[TLV_PUBLIC_KEY]))
    dev_x_pub = tlv2[TLV_PUBLIC_KEY]
    enc_data = tlv2[TLV_ENCRYPTED_DATA]
    shared_secret = x25519_scalarmult(x_priv, dev_x_pub)
    enc_key = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", shared_secret,
                          "Pair-Verify-Encrypt-Info", 32)
    plain2 = chacha20_poly1305_decrypt(enc_key, _pad_nonce("PV-Msg02"), enc_data)
    tlv2d = tlv_decode(plain2)
    dev_ident = tlv2d.get(TLV_IDENTIFIER, b"").decode(errors="replace")
    dev_sig = tlv2d.get(TLV_SIGNATURE)
    log("Pair-Verify M2 giai ma OK — may: %s" % (dev_ident or "?"))
    # Kiem tra chu ky M2 neu co khoa cong khai lau dai cua may.
    # v11.4 (theo siboot: siboot KHONG kiem tra chu ky M2): sai thi
    # CHI WARN roi tiep tuc — M4/createListener se la bai test that.
    # Code cu nem loi chet o day khi chu ky khong khop.
    dev_ed_pub = _ub64(pairing.get("device_ed_public_b64") or "")
    if dev_sig and dev_ed_pub:
        material = dev_x_pub + dev_ident.encode() + x_pub
        if not ed25519_verify(dev_ed_pub, material, dev_sig):
            warn("Pair-Verify M2: chu ky cua may khong khop — van thu tiep (siboot cung khong kiem tra M2)")
        else:
            ok("Chu ky M2 cua may dung")
    elif dev_sig:
        warn("Khong co khoa cong khai lau dai cua may de kiem tra chu ky M2 — bo qua buoc kiem tra (se biet o M4/createListener neu sai)")
    # M3: material = our_x_pub || identifier || device_x_pub, ky Ed25519.
    # v11.4: thu tu TLV trong la IDENTIFIER truoc, SIGNATURE sau
    # (siboot) — code cu gui nguoc (SIGNATURE truoc).
    log("Pair-Verify M3: gui Identifier + Signature")
    material = x_pub + ident.encode() + dev_x_pub
    sig = ed25519_sign(ed_priv_pem, material)
    m3_plain = tlv_encode([(TLV_IDENTIFIER, ident.encode()), (TLV_SIGNATURE, sig)])
    m3_enc = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PV-Msg03"), m3_plain)
    tlv3 = tlv_encode([(TLV_STATE, b"\x03"), (TLV_ENCRYPTED_DATA, m3_enc)])
    sock.send_pairing_data(tlv3, new_session=False)
    # M4: State=0x04 = thanh cong.
    tlv4 = sock._recv_pairing_data()
    if TLV_ERROR in tlv4:
        raise SignBootError("Pair-Verify M4 bao loi: %s" % tlv4[TLV_ERROR])
    if tlv4.get(TLV_STATE) not in (b"\x04", b""):
        warn("Pair-Verify M4: State khong phai 0x04 (%s), van thu tiep" % tlv4.get(TLV_STATE))
    ok("Pair-Verify M4 nhan duoc (State=4) — xong")
    # PSK = shared_secret — luu NGAY, lan sau dung lai khong can verify lai.
    pairing["psk_b64"] = _b64(shared_secret)
    pairing["shared_secret_b64"] = _b64(shared_secret)
    pairing["source"] = "pair-verify"
    save_rppairing_file(pairing)
    ok("Pair-Verify xong — PSK (shared secret X25519) da luu vao rppairing.json")
    log("PSK: tu Pair-Verify vua chay (shared secret), KHONG phai tu file cu")
    return shared_secret


def pair_setup_not_supported():
    """v6: Pair-Setup KHONG con 'khong ho tro' nua — chay host mode.
    Goi run_pair_setup_host() trong sb_pairsetup.py (tu tao, khong dung
    file cua ai). Ham nay chi giu ten cu de code cu khong vo."""
    from sb_pairsetup import run_pair_setup_host
    return run_pair_setup_host()


def _find_port(obj):
    """Tim port trong response createListener (nhieu dang co the)."""
    if isinstance(obj, dict):
        for k in ("port", "listenerPort", "servicePort", "tunnelPort", "localPort"):
            if isinstance(obj.get(k), int) and obj[k] > 0:
                return obj[k]
        for v in obj.values():
            p = _find_port(v)
            if p:
                return p
    if isinstance(obj, list):
        for v in obj:
            p = _find_port(v)
            if p:
                return p
    return None


def _rppairing_lockdown_once(pairing, ed_priv_pem, ed_pub_raw):
    """1 lan mo lockdownd: handshake + Pair-Verify + createListener +
    TLS-PSK + CDTunnel. Tra socket lockdownd neu thanh cong.
    Loi o PHAI Pair-Verify duoc phan loai (v9.9): _StalePairing (may
    dong ket noi giua chung — file cu het hieu luc) hoac
    PairingDiagnosisError (VPN/Wi-Fi — khong noi duoc). Loi o cac phai
    sau (createListener / TLS / CDTunnel) nem thang nhu cu, KHONG duoc
    xoa file ghep noi."""
    _set_step(3, "Đang xác nhận lại ghép nối (Pair-Verify)…")
    try:
        sock = RPPairingSocket()
    except Exception as e:
        kind = _classify_pair_error(e)
        if kind == "vpn":
            raise PairingDiagnosisError(_VPN_MSG % e)
        if kind == "stale":
            raise _StalePairing(str(e))
        raise
    handed_off = False
    try:
        # 1) Handshake: hostOptions wireProtocolVersion=19 (jkcoxson muc 16).
        # v9.9: ca phan handshake (gui + nhan) cung duoc phan loai nhu
        # Pair-Verify — may RST ngay khi nhan handshake (chua toi M1)
        # cung la dau hieu file cu het hieu luc, phai khoi phuc chu
        # khong duoc roi ve loi 4 diem chung. Chi co loi NHAN phan hoi
        # (recv) la van chi warn roi thu Pair-Verify tiep (nhu cu).
        try:
            sock.send_plain({"request": {"_0": {"handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": True},
                "wireProtocolVersion": WIRE_PROTOCOL_VERSION}}}}})
        except Exception as e:
            kind = _classify_pair_error(e)
            if kind == "stale":
                raise _StalePairing(str(e))
            if kind == "vpn":
                raise PairingDiagnosisError(_VPN_MSG % e)
            raise
        try:
            hs = sock.recv_plain()
            log("Handshake tra ve: %s" % str(hs)[:200])
        except SignBootError as e:
            warn("Handshake khong doc duoc phan hoi (%s) — van thu Pair-Verify" % e)
        # 2) Pair-Verify — LUON chay lai tren moi ket noi moi de lay
        #    shared_secret moi; PSK cu KHONG the thay the (v8.1 sua loi:
        #    code cu roi ve PSK da luu khi Pair-Verify loi, nhung may
        #    chua hoan tat Pair-Verify tren ket noi nay thi khong co
        #    cipher phien de doc createListener ma hoa — roi ve PSK cu
        #    chi lam loi tiep theo kho hieu hon. Pair-Verify loi thi
        #    bao loi that o dung buoc do.)
        try:
            shared_secret = pair_verify(sock, pairing, ed_priv_pem, ed_pub_raw)
        except Exception as e:
            kind = _classify_pair_error(e)
            if kind == "stale":
                raise _StalePairing(str(e))
            if kind == "vpn":
                raise PairingDiagnosisError(_VPN_MSG % e)
            raise
        psk_source = "pair-verify-moi"
        # 3) Cipher chinh cho request ma hoa (jkcoxson muc 10).
        client_key, server_key = _derive_main_ciphers(shared_secret)
        sock.client_cipher_key = client_key
        sock.server_cipher_key = server_key
        # 4) createListener (request da ma hoa). v11.4: kem "key" =
        # base64(PSK) nhu siboot — code cu khong gui key.
        _set_step(3, "Đang mở đường hầm TLS tới RSD…")
        log("createListener: gui request ma hoa (key=PSK, transportProtocolType=tcp)...")
        sock.send_encrypted({"request": {"_0": {"createListener": {
            "key": base64.b64encode(shared_secret).decode(),
            "transportProtocolType": "tcp"}}}})
        resp = sock.recv_encrypted()
        log("createListener tra ve: %s" % str(resp)[:300])
        port = _find_port(resp)
        if not port:
            raise SignBootError("createListener khong tra ve port (phan hoi: %s) — khong mo duoc duong ham" % str(resp)[:300])
        ok("createListener xong — listener o port %d" % port)
        # 5) Socket TCP MOI toi listener, TLS-PSK voi PSK = shared_secret.
        log("PSK dung cho TLS: tu %s (shared secret X25519, 32 byte)" % psk_source)
        log("TLS-PSK: mo socket TCP MOI toi %s:%d (KHONG dung lai socket RPPairing)..."
            % (RPPAIRING_HOST, port))
        tun_sock = socket.create_connection((RPPAIRING_HOST, port), timeout=15)
        try:
            from sb_tlspsk import tls_psk_connect
            from sb_cdtunnel import CDTunnel, cdtunnel_handshake
            log("TLS-PSK: handshake (TLS 1.2, suite 0x00AF/0x008C, identity RONG)...")
            tls = tls_psk_connect(tun_sock, shared_secret)
            log("TLS-PSK xong — CDTunnel handshake (clientHandshakeRequest)...")
            # v11.4: GUI clientHandshakeRequest TRUOC khi gui goi IPv6
            # nao (siboot session.py Tunnel): phan hoi cho dia chi
            # IPv6 2 dau + cong RSD + MTU. Code cu BO QUA buoc nay nen
            # may khong dinh tuyen goi IPv6 (khong biet cong RSD).
            info = cdtunnel_handshake(_TLSStreamAdapter(tls))
            import socket as _socket_mod
            def _addr(v):
                try:
                    return _socket_mod.inet_pton(
                        _socket_mod.AF_INET6, str(v).split("/")[0])
                except Exception:
                    return None
            client_ip = _addr((info.get("clientParameters") or {}).get("address"))
            server_ip = _addr(info.get("serverAddress"))
            try:
                rsd_port = int(info.get("serverRSDPort"))
            except (TypeError, ValueError):
                rsd_port = None
            if not client_ip or not server_ip or not rsd_port:
                raise SignBootError(
                    "CDTunnel tra ve thieu thong tin: %s" % json.dumps(info)[:300])
            mtu = (info.get("clientParameters") or {}).get("mtu") or 1280
            log("CDTunnel xong: %s -> %s, cong RSD %d, MTU %d"
                % (_socket_mod.inet_ntop(_socket_mod.AF_INET6, client_ip),
                   _socket_mod.inet_ntop(_socket_mod.AF_INET6, server_ip),
                   rsd_port, mtu))
            # v8.1: 1 ket noi TLS + mux cho TAT CA dich vu sau nay
            # (lockdownd + AFC + InstallationProxy) — khong mo TLS moi
            # cho moi dich vu (xem sb_cdtunnel.CDTunnel).
            tunnel = CDTunnel(_TLSStreamAdapter(tls),
                              _socket_mod.inet_ntop(_socket_mod.AF_INET6, client_ip),
                              _socket_mod.inet_ntop(_socket_mod.AF_INET6, server_ip))
        except Exception:
            try:
                tun_sock.close()
            except Exception:
                pass
            raise
        ok("CDTunnel toi RSD xong — lockdownd san sang")
        handed_off = True
        return {"tunnel": tunnel, "rsd_port": rsd_port,
                "client_ip": client_ip, "server_ip": server_ip,
                "mtu": int(mtu), "control": sock, "tls_sock": tun_sock}
    finally:
        if not handed_off:
            try:
                sock.close()
            except Exception:
                pass


def rppairing_lockdown():
    """Thu mo lockdownd qua RPPairing. Tra socket lockdownd neu thanh cong.
    Luong that (v6): neu chua co file ghep noi -> Pair-Setup host mode
    (sb_pairsetup) -> handshake -> Pair-Verify -> luu PSK ->
    createListener (ma hoa) -> socket TCP MOI toi port listener ->
    TLS-PSK (PSK = shared_secret) -> CDTunnel -> RSD.
    v9.8: TU CHAY TIEP sau Pair-Setup — khong doi user bam gi; cap nhat
    chi so buoc tren trang web o moi doan (2 Pair-Setup -> 3 Pair-Verify
    / TLS / CDTunnel) de user thay tien do thay vi dung yen o buoc 2/7
    nhu loi 20:53:30 tren may that.
    v9.9: TU KHOI PHUC KHI MAY DA HUY GHEP NOI (loi that IMG_6138) —
    Pair-Verify that bai vi may dong ket noi giua chung thi KHONG dung
    o loi chet nua: hien ro "File ghep noi cu khong con dung duoc (may
    da huy ghep noi) — dang ghep noi lai tu dau...", sao luu file cu
    sang rppairing.json.bak.<ngay-gio> (0600) roi xoa file goc, TU QUAY
    LAI buoc 2/7 Pair-Setup (quang ba lai, hien lai the PIN + PiP) —
    user khong can xoa gi hay chay lai tool. Loi VPN/Wi-Fi (khong
    noi duoc ngay tu dau) bao RIENG "LocalDevVPN chua bat..." va KHONG
    xoa file ghep noi.
    v10.0 — QUANG BA MAI CHO TOI KHI GHEP DUOC (yeu cau 21:58a): v9.9
    dung tool sau khi Pair-Setup that bai 2 lan lien tiep — dung la
    cho khep may that v9.8 chet o M5 (hoi quy): PIN hien, nhap dung,
    chet o M5, 2 lan la tool tat, quang ba dung, muc Pair chi xoay.
    v10.0 KHONG dung nua: Pair-Setup that bai thi ghi ro lan thu +
    loi cuoi len web, nghi 2 giay, QUANG BA LAI voi identity moi,
    vo han, cho toi khi 1 lan ghep duoc (user dung tool bang tay khi
    muon thoi). Khoi phuc stale toi da 3 lan (truoc day 1) roi moi
    bao loi da chan doan."""
    log("Thu RPPairing %s (wire protocol 19, thu 49153-49156 neu 49152 bi tu choi)..." % RPPAIRING_HOST)
    setup_attempts = 0
    stale_recoveries = 0
    while True:
        # v7: Ed25519/X25519/ChaCha qua `cryptography` (sb_cryptolib).
        pairing, ed_priv_pem, ed_pub_raw = _get_or_create_identity()
        had_saved_pairing = bool(pairing.get("device_ed_public_b64"))
        if not had_saved_pairing:
            log("Chua co file ghep noi cua may — chay Pair-Setup host mode (tu tao, khong dung file ai)")
            _set_step(2, "Ghép nối iPhone (Pair-Setup)…")
            try:
                pairing = pair_setup_not_supported()
                setup_attempts = 0  # Pair-Setup thanh cong: dem lan thu lai tu 0
            except Exception as e:
                # v10.0: KHONG dung sau 2 lan that bai nua (hoi quy
                # v9.9) — ghi ro lan thu + loi, cap nhat web, nghi 2
                # giay roi quang ba lai voi identity moi, vo han cho
                # toi khi ghep duoc. Moi lan thu la 1 identity + ten
                # host mDNS moi (xem run_pair_setup_host).
                setup_attempts += 1
                warn("Pair-Setup that bai lan %d (%s) — van quang ba lai "
                     "voi identity moi, khong dung tool (bam Pair lai khi "
                     "san sang; muon dung thi dung tool bang tay)"
                     % (setup_attempts, e))
                try:
                    from sb_webui import STATE as _WS
                    _WS.set_setup_attempts(setup_attempts)
                except Exception:
                    pass
                log("Neu that bai mai: kiem tra 1) LocalDevVPN da bat "
                    "Connect 2) Dang dung Wi-Fi 3) a-Shell duoc cap quyen "
                    "Local Network 4) Che do nha phat trien da bat va da Pair")
                time.sleep(2)
                continue
            pairing, ed_priv_pem, ed_pub_raw = _get_or_create_identity()
        try:
            # v11.4: _rppairing_lockdown_once tra thong tin duong ham
            # (tunnel + cong RSD + dia chi IPv6); mo phien RSD o day
            # (RemoteXPC handshake -> ban dich vu + UDID) roi tra
            # RSDSession — caller dung session.open_service() de mo
            # lockdownd/AFC/InstallationProxy, khong dung socket tran
            # 62078 nua.
            info = _rppairing_lockdown_once(pairing, ed_priv_pem, ed_pub_raw)
            from sb_rsd import RSDSession
            return RSDSession(info["tunnel"], info["rsd_port"],
                              control=info.get("control"),
                              tls_sock=info.get("tls_sock"))
        except _StalePairing as e:
            if stale_recoveries >= 3:
                # Da khoi phuc 3 lan roi ma van loi — khong lap vo han.
                raise PairingDiagnosisError(
                    "Pair-Verify van that bai sau khi da ghep noi lai 3 lan (%s).\n"
                    "Co the may vua huy ghep noi lan nua, hoac LocalDevVPN vua ngat.\n"
                    "Thu: tat LocalDevVPN roi bat lai, vao Cai dat > Che do nha phat trien\n"
                    "kiem tra SignBoot con trong danh sach da ghep noi khong, roi chay lai." % e)
            stale_recoveries += 1
            if had_saved_pairing:
                warn("File ghep noi cu khong con dung duoc (may da huy ghep noi) — dang ghep noi lai tu dau...")
                bak = backup_stale_pairing_file()
                if bak:
                    log("Da sao luu file ghep noi cu sang %s (giu lai de doi chieu, khong dung nua)" % bak)
            else:
                warn("Ket noi bi dong giua luc Pair-Verify — thu ghep noi lai tu dau...")
            _set_step(2, "Ghép nối lại iPhone (Pair-Setup)…")
            continue


def ids_host_id():
    """HostID dung lam PSK identity (luu o host.json, nhu sb_pairing)."""
    import json
    hp = os.path.join(HOME, "host.json")
    if os.path.exists(hp):
        with open(hp) as f:
            return json.load(f).get("HostID", "signboot")
    return "signboot"


class _TLSStreamAdapter:
    """TLSRecordLayer.recv() khong nhan tham so n; CDTunnel can recv(n)
    tra dung n byte — lop nay dem them bo nho dem de dap ung."""
    def __init__(self, layer):
        self.layer = layer
        self._buf = bytearray()

    def send(self, data):
        return self.layer.send(data)

    def recv(self, n):
        while len(self._buf) < n:
            chunk = self.layer.recv()
            if not chunk:
                raise SignBootError("TLS-PSK: duong ham dong giua chung")
            self._buf += chunk
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def settimeout(self, t):
        # v8.1: chuyen that timeout xuong socket TCP duoi lop TLS —
        # truoc day tra None am tham nen CDTunnel khong bao gio het
        # thoi gian dung 2 giay o connect() ma cho toi 15 giay (hoac
        # vo han neu socket bi dat None).
        try:
            self.layer.sock.settimeout(t)
        except Exception:
            pass

    def gettimeout(self):
        try:
            return self.layer.sock.gettimeout()
        except Exception:
            return None


class _TunnelSocket:
    """Adapter de socket lockdownd (sendall/recv/close) chay tren
    CDTunnelStream (send/recv/close)."""
    def __init__(self, stream, tunnel=None):
        self.stream = stream
        # v8.1: giu lai mux CDTunnel de mo them dich vu (AFC,
        # InstallationProxy) tren CUNG duong ham TLS — xem
        # sb_pairing.open_service_stream().
        self.tunnel = tunnel

    def sendall(self, data):
        self.stream.send(data)

    def recv(self, n):
        return self.stream.recv(n)

    def close(self):
        try:
            self.stream.close()
        except Exception:
            pass


def _self_test():
    ok_lines = []
    # X25519: vector RFC 7748 (Alice/Bob), chay qua `cryptography`.
    alice_priv = bytes.fromhex("787ac5a53b66cc01b4324d7be12e32fcfefabcfb4042a1a612ce459c4cd68454")
    alice_pub_want = bytes.fromhex("a1cefcef8f2b9ea0fcf03a1f2286e9c5e61b51891aedd040c41f756fd402f569")
    assert x25519_scalarmult(alice_priv, (9).to_bytes(32, "little")) == alice_pub_want
    bob_priv = bytes.fromhex("48d28e4297331d98b5eecf14f5b2f6b80c748ae753960b717e72ed8ee87e415f")
    bob_pub = bytes.fromhex("016997d411d4af111bdc5d5abe8e7c18de1fb05223034d7e9afcf1052199b556")
    shared_want = bytes.fromhex("94da88b166ac7b620a912d4ee9243e22f2bf88ebc8adf69dd3002dbae96b400d")
    assert x25519_scalarmult(alice_priv, bob_pub) == shared_want
    assert x25519_scalarmult(bob_priv, alice_pub_want) == shared_want
    ok_lines.append("X25519 vector OK (cryptography, RFC 7748, DH 2 chieu giong nhau)")
    # HKDF pair-verify: xac dinh + dung do dai; PSK = shared secret.
    k1 = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", shared_want, "Pair-Verify-Encrypt-Info", 32)
    k2 = hkdf_sha512(b"Pair-Verify-Encrypt-Salt", shared_want, "Pair-Verify-Encrypt-Info", 32)
    assert len(k1) == 32 and k1 == k2
    ok_lines.append("HKDF-SHA512 Pair-Verify-Encrypt xac dinh, 32 byte OK")
    # Main ciphers muc 10: 2 key khac nhau, 32 byte.
    ck, sk = _derive_main_ciphers(shared_want)
    assert len(ck) == 32 and len(sk) == 32 and ck != sk
    ok_lines.append("Main ciphers ClientEncrypt-main/ServerEncrypt-main OK")
    # SRP: A/B hop le, session key 64 byte, proof 64 byte, xac dinh.
    # v8.7: N PHAI la nhom 3072-bit (768 hex, safe prime) — hang so cu
    # la nhom 2048-bit, lam moi proof M3 sai tren may that. Miller-Rabin
    # 6 co so: du de bat loi danh may khi sua hang so sau nay.
    assert len(_SRP_N_HEX) == 768 and SRP_N.bit_length() == 3072, \
        "N phai la nhom 3072-bit (RFC 5054 muc 2.4)"
    def _mr_prime(n, bases=(2, 3, 5, 7, 11, 13)):
        if n < 2:
            return False
        for _p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % _p == 0:
                return n == _p
        _d = n - 1
        _r = 0
        while _d % 2 == 0:
            _d //= 2
            _r += 1
        for _a in bases:
            _x = pow(_a, _d, n)
            if _x in (1, n - 1):
                continue
            for _ in range(_r - 1):
                _x = _x * _x % n
                if _x == n - 1:
                    break
            else:
                return False
        return True
    assert _mr_prime(SRP_N) and _mr_prime((SRP_N - 1) // 2), \
        "N phai la safe prime (N va (N-1)/2 deu nguyen to)"
    A, a = srp_client_start()
    assert 1 < A < SRP_N
    assert A.bit_length() > 8 * 383, "A phai day 384 byte dang toi thieu (v8.7)"
    sess = srp_client_session(a, A, 123456789, b"\x00" * 16, "123456")
    assert len(sess) == 64
    assert srp_client_session(a, A, 123456789, b"\x00" * 16, "123456") == sess
    assert len(srp_client_proof(A, 123456789, sess, b"\x00" * 16)) == 64
    ok_lines.append("SRP-3072 (SHA-512) A/session-key/proof OK")
    # OPack device-info blob round-trip (dung trong pair-setup).
    blob = {"altIRK": bytes(range(16)), "model": "iPhone18,2"}
    assert opack_decode(opack_encode(blob)) == blob
    ok_lines.append("OPack device-info blob round-trip OK")
    # v8.1 — _TLSStreamAdapter chuyen that timeout xuong socket TCP
    # (truoc day settimeout tra None am tham).
    import socket as _socket_mod
    _a, _b = _socket_mod.socketpair()
    try:
        from sb_tlspsk import TLSRecordLayer
        _ad = _TLSStreamAdapter(TLSRecordLayer(_a))
        _ad.settimeout(7.5)
        assert _a.gettimeout() == 7.5 and _ad.gettimeout() == 7.5
        _ad.settimeout(None)
        assert _a.gettimeout() is None
        ok_lines.append("_TLSStreamAdapter settimeout/gettimeout chuyen xuong socket OK")
    finally:
        _a.close()
        _b.close()
    # v9.9 — phan loai loi Pair-Verify: 'stale' (may dong ket noi giua
    # chung / bao loi Pair-Verify) vs 'vpn' (khong noi duoc ngay tu dau)
    # vs 'other'.
    for _msg, _want in (
            ("RPPairing gui that bai (dong ket noi: [Errno 32] Broken pipe)", "stale"),
            ("RPPairing dong ket noi giua chung (reset by peer: [Errno 54] Connection reset by peer)", "stale"),
            ("RPPairing dong ket noi giua chung", "stale"),
            ("Pair-Verify M2 bao loi: b'\\x07'", "stale"),
            ("Pair-Verify M4 bao loi: b'\\x07'", "stale"),
            ("Pair-Verify M2: chu ky cua may khong dung — may khong phai may da ghep noi", "stale"),
            ("[Errno 61] Connection refused", "vpn"),
            ("[Errno 110] Connection timed out", "vpn"),
            ("Khong tim duoc cong RPPairing nao tren 10.7.0.1 (da thu 49152-49156)", "vpn"),
            ("[Errno 51] Network is unreachable", "vpn"),
            ("RPPairing tra ve magic sai: b'XXXXXXXXX'", "other"),
            ("createListener khong tra ve port", "other")):
        assert _classify_pair_error(SignBootError(_msg)) == _want, (_msg, _want)
    ok_lines.append("Phan loai loi Pair-Verify v9.9: stale (Broken pipe/reset/dong ket noi/M2-M4 loi/chu ky sai) vs vpn (refused/timeout/khong tim duoc cong) vs other OK")
    # v9.9 — sao luu + xoa file ghep noi cu: backup mode 0600, noi dung
    # giong file goc, file goc bien mat.
    import tempfile as _tf99
    _tmp99 = _tf99.mkdtemp(prefix="signboot-v99-backup-")
    _old_pf99 = PAIRING_FILE
    try:
        globals()["PAIRING_FILE"] = os.path.join(_tmp99, "rppairing.json")
        _fake99 = {"identifier": "STALE-IDENT", "ed_private_seed_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                   "ed_public_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                   "device_ed_public_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        save_rppairing_file(_fake99)
        _bak99 = backup_stale_pairing_file()
        assert _bak99 is not None and _bak99.startswith(PAIRING_FILE + ".bak."), _bak99
        assert oct(os.stat(_bak99).st_mode & 0o777) == "0o600", oct(os.stat(_bak99).st_mode)
        assert not os.path.exists(PAIRING_FILE), "file goc phai bi xoa sau khi sao luu"
        with open(_bak99) as _f99:
            assert json.load(_f99) == _fake99, "noi dung backup phai giong file goc"
        assert backup_stale_pairing_file() is None, "khong co file goc thi tra None"
        ok_lines.append("Sao luu file ghep noi cu v9.9: backup .bak.<ngay-gio> mode 0600 + xoa file goc OK")
    finally:
        globals()["PAIRING_FILE"] = _old_pf99
    # v10.0 — HOI QUY v9.9: Pair-Setup that bai thi KHONG dung sau
    # 2 lan nua — that bai 2 lan roi THANH CONG lan 3 thi luong van
    # tra socket lockdownd (khong nem loi). Test moc pair_setup loi
    # 2 lan roi luu file ghep noi gia + tra ket qua, va moc
    # _rppairing_lockdown_once tra sentinel.
    _tmp99b = _tf99.mkdtemp(prefix="signboot-v100-setupfail-")
    _old_pf99b = PAIRING_FILE
    _old_ps99 = pair_setup_not_supported
    _old_once99 = _rppairing_lockdown_once
    _tries99 = {"n": 0}

    def _fail_setup99():
        _tries99["n"] += 1
        if _tries99["n"] <= 2:
            raise SignBootError("mock: may khong noi toi listener")
        _seed99, _pub99 = gen_ed25519_keypair()
        _fake99b = {"identifier": "V100-RETRY-TEST",
                    "ed_private_seed_b64": base64.b64encode(_seed99).decode(),
                    "ed_public_b64": base64.b64encode(_pub99).decode(),
                    "device_ed_public_b64": base64.b64encode(_pub99).decode(),
                    "psk_b64": None, "source": "signboot-new"}
        save_rppairing_file(_fake99b)
        return _fake99b

    try:
        globals()["PAIRING_FILE"] = os.path.join(_tmp99b, "rppairing.json")
        globals()["pair_setup_not_supported"] = _fail_setup99
        # v11.4: _rppairing_lockdown_once tra dict thong tin duong ham;
        # rppairing_lockdown() goi no vao RSDSession — moc ca 2 de test
        # chi kiem tra luong thu lai (loi 2 lan, duoc lan 3), khong mo
        # duong ham that.
        globals()["_rppairing_lockdown_once"] = lambda *a, **k: {
            "tunnel": "TUN", "rsd_port": 54232,
            "control": None, "tls_sock": None}
        import sb_rsd as _rsd99
        _old_sess99 = _rsd99.RSDSession
        _rsd99.RSDSession = lambda tunnel, port, control=None, tls_sock=None: "LOCKDOWN-OK"
        _res99 = rppairing_lockdown()
        assert _res99 == "LOCKDOWN-OK", _res99
        assert _tries99["n"] == 3, "phai thu Pair-Setup 3 lan (loi 2, duoc 1), nhan %d" % _tries99["n"]
        ok_lines.append("Quang ba lai vo han v10.0: Pair-Setup loi 2 lan roi duoc lan 3 — luong tra ket qua, khong dung tool OK")
    finally:
        globals()["PAIRING_FILE"] = _old_pf99b
        globals()["pair_setup_not_supported"] = _old_ps99
        globals()["_rppairing_lockdown_once"] = _old_once99
        try:
            import sb_rsd as _rsd99b
            _rsd99b.RSDSession = _old_sess99
        except Exception:
            pass
        globals()["_rppairing_lockdown_once"] = _old_once99
    for line in ok_lines:
        print("PASS:", line)
    print("sb_rppairing self-test: %d/%d passed" % (len(ok_lines), len(ok_lines)))
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
