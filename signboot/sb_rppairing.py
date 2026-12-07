# sb_rppairing.py — signboot v4: RPPairing (iOS 17+, wire protocol 19/26).
#
# Luong theo spec cong khai (jkcoxson RPPairing spec, idevice):
#   TCP 10.7.0.1:49152 -> RPPairing socket (magic "RPPairing" + do dai
#   BE 16-bit + JSON) -> Pair-Setup (SRP-3072, ma 6 so) / Pair-Verify
#   (Ed25519 + X25519) -> createListener -> TLS-PSK 1.2
#   (AES-256-CBC-SHA384) -> CDTunnel (IPv6) -> userspace TCP -> RSD
#   -> lockdownd moi chap nhan QueryType.
#
# HONEST LIMIT (v4): Python stdlib KHONG co Ed25519/X25519/ChaCha20-
# Poly1305/SRP, va ssl KHONG lam duoc TLS-PSK. v4 lam that cac buoc
# co the lam bang stdlib + openssl CLI, va BAO LOI RO RANG o buoc
# khong lam duoc (TLS-PSK + CDTunnel + userspace TCP), KHONG gia vo
# thanh cong. Dung siboot (thu vien idevice) de cai SignDev lan dau
# van la duong chac nhat hom nay.
import base64, hashlib, hmac, json, os, secrets, socket, struct, subprocess
from sb_common import HOME, RPPAIRING_HOST, RPPAIRING_PORT, SignBootError, log, ok, warn

MAGIC = b"RPPairing"
PAIRING_FILE = os.path.join(HOME, "rppairing.json")

# --- TLV8 (type 1 byte, length 1 byte, value) ---
def tlv_encode(items):
    out = b""
    for t, v in items:
        if isinstance(v, str): v = v.encode()
        while len(v) > 255:
            out += bytes([t, 255]) + v[:255]; v = v[255:]
        out += bytes([t, len(v)]) + v
    return out

def tlv_decode(data):
    out, i = {}, 0
    while i + 2 <= len(data):
        t, n = data[i], data[i+1]; i += 2
        out.setdefault(t, b""); out[t] += data[i:i+n]; i += n
    return out

# --- HKDF-SHA512 (stdlib: hashlib + hmac) ---
def hkdf_sha512(salt, ikm, info, length=32):
    if salt is None: salt = b"\x00" * 64
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    out, t, c = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha512).digest()
        out += t; c += 1
    return out[:length]

# --- SRP-3072 (pure python, RFC 5054, N 3072-bit, g=5) ---
_SRP_N_HEX = ("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF")
SRP_N = int(_SRP_N_HEX, 16); SRP_G = 5
def _srp_k():
    return int.from_bytes(hashlib.sha256(SRP_N.to_bytes(384, "big") + SRP_G.to_bytes(1, "big")).digest(), "big")
def srp_client_start(username, pin):
    """Tra (A, a, x) — A gui cho server, a/x giu lai de tinh S."""
    salt = secrets.token_bytes(16)
    x = int.from_bytes(hashlib.sha256(salt + b":" + username.encode() + b":" + pin.encode()).digest(), "big")
    a = secrets.randbelow(SRP_N - 2) + 2
    return pow(SRP_G, a, SRP_N), a, x, salt
def srp_client_session(a, x, B, salt):
    k = _srp_k(); u = int.from_bytes(hashlib.sha256(
        pow(SRP_G, a, SRP_N).to_bytes(384, "big") + B.to_bytes(384, "big")).digest(), "big")
    S = pow((B - k * pow(SRP_G, x, SRP_N)) % SRP_N, a + u * x, SRP_N)
    return hashlib.sha512(S.to_bytes(384, "big")).digest()

# --- openssl CLI (Ed25519 / X25519) — co thi dung, khong thi bao loi that ---
def openssl_available():
    try:
        subprocess.run(["openssl", "version"], capture_output=True, timeout=10, check=True); return True
    except Exception: return False

def _run_openssl(args, inp=None):
    r = subprocess.run(["openssl"] + args, input=inp, capture_output=True, timeout=30)
    if r.returncode != 0: raise SignBootError("openssl that bai (%s): %s" % (" ".join(args), r.stderr.decode(errors="replace")[:200]))
    return r.stdout

def gen_ed25519_keypair():
    if not openssl_available(): raise SignBootError("Can openssl de tao khoa Ed25519, nhung a-Shell khong co openssl")
    priv = _run_openssl(["genpkey", "-algorithm", "ED25519"])
    der = _run_openssl(["pkey", "-pubout", "-outform", "DER"], inp=priv)
    return priv, der[-32:]  # 32 byte cuoi cua DER = raw public key

def ed25519_sign(priv_pem, data):
    if not openssl_available(): raise SignBootError("Can openssl de ky Ed25519, nhung a-Shell khong co openssl")
    with open(os.path.join(HOME, "_ed_tmp.pem"), "wb") as f: f.write(priv_pem)
    try: return _run_openssl(["pkeyutl", "-sign", "-inkey", os.path.join(HOME, "_ed_tmp.pem"), "-rawin", "-in", "/dev/stdin"], inp=data)
    finally:
        try: os.remove(os.path.join(HOME, "_ed_tmp.pem"))
        except Exception: pass

def x25519_derive(priv_pem, peer_pub_raw):
    raise SignBootError("X25519 derive qua openssl CLI chua du tin cay trong a-Shell (can peer key dang PEM) — dung o buoc Pair-Verify, xem README v4")

def chacha20_poly1305_encrypt(key, nonce, plaintext, aad=b""):
    raise SignBootError("ChaCha20-Poly1305 KHONG co trong Python stdlib; openssl enc khong ho tro AEAD tag — khong the ma hoa tin RPPairing mot cach dung. Dung o buoc Pair-Verify.")

# --- RPPairing socket: magic + BE16 len + JSON ---
class RPPairingSocket:
    def __init__(self, timeout=15):
        self.sock = socket.create_connection((RPPAIRING_HOST, RPPAIRING_PORT), timeout=timeout)
    def send(self, obj):
        data = json.dumps(obj).encode()
        self.sock.sendall(MAGIC + struct.pack(">H", len(data)) + data)
    def recv(self):
        hdr = self._exact(11)
        if hdr[:9] != MAGIC: raise SignBootError("RPPairing tra ve magic sai: %r" % hdr[:9])
        n = struct.unpack(">H", hdr[9:11])[0]
        return json.loads(self._exact(n).decode())
    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            c = self.sock.recv(n - len(buf))
            if not c: raise SignBootError("RPPairing dong ket noi giua chung")
            buf += c
        return buf
    def close(self):
        try: self.sock.close()
        except Exception: pass

def load_rppairing_file():
    if os.path.exists(PAIRING_FILE):
        with open(PAIRING_FILE) as f: return json.load(f)
    return None

def save_rppairing_file(obj):
    with open(PAIRING_FILE, "w") as f: json.dump(obj, f)
    os.chmod(PAIRING_FILE, 0o600)

def rppairing_lockdown():
    """Thu mo lockdownd qua RPPairing. Tra socket lockdownd neu thanh cong.
    Hien tai DUNG o buoc TLS-PSK/CDTunnel — bao loi ro buoc do."""
    log("Thu RPPairing %s:%d (wire protocol 19)..." % (RPPAIRING_HOST, RPPAIRING_PORT))
    if not openssl_available():
        raise SignBootError("RPPairing can openssl (Ed25519/X25519), nhung a-Shell khong co openssl — khong the ghep noi RPPairing")
    saved = load_rppairing_file()
    sock = RPPairingSocket()
    try:
        if saved:
            log("Co file RPPairing cu — thu Pair-Verify...")
            sock.send({"method": "pairVerify", "pairingFile": saved})
            resp = sock.recv()
            if resp.get("error"): raise SignBootError("Pair-Verify that bai: %s" % resp.get("error"))
        else:
            log("Chua co file RPPairing — can Pair-Setup (SRP-3072, ma 6 so trong Cai Dat)")
            raise SignBootError("Pair-Setup can SRP-3072 + ChaCha20-Poly1305 de doi ma 6 so — ChaCha20-Poly1305 khong lam duoc bang stdlib/openssl CLI (xem sb_rppairing.py: chacha20_poly1305_encrypt). Hay ghep noi lan dau bang siboot, roi dung lai file RPPairing do.")
        sock.send({"method": "createListener"})
        resp = sock.recv()
        if resp.get("error"): raise SignBootError("createListener that bai: %s" % resp.get("error"))
        # Buoc tiep theo: TLS-PSK 1.2 + CDTunnel + userspace TCP -> RSD.
        raise SignBootError("RPPairing da xac thuc, nhung buoc tiep theo KHONG lam duoc o day: TLS-PSK (Python ssl khong ho tro PSK) + CDTunnel (IPv6) + userspace TCP toi RSD. Day la phan kho nhat cua v4 — can thu vien idevice (nhu siboot) hoac dich vu ngoai. Khong gia vo thanh cong.")
    finally:
        sock.close()
