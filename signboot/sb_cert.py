# sb_cert.py — SignBoot v12: RSA-2048 + CSR (PKCS#10) + P12.
#
# Uu tien 1: lenh `openssl` (co san trong a-Shell va tren Linux/Mac).
# Uu tien 2: Python thuan (khong can thu vien ngoai) — tao so nguyen to
# Miller-Rabin, ky RSA PKCS#1 v1.5 bang pow(), ma hoa DER tay.
# Khoa rieng LUON nam trong file co quyen 0600 duoi HOME, khong gui di
# dau ngoai CSR (chi chua khoa cong khai) va P12 do user tu dat mat khau.
# P12 chi lam duoc bang openssl (PBES2/AES-256-CBC + HMAC-SHA256); neu
# khong co openssl thi luu cert+key dang PEM va BAO LOI RO, khong gia
# vo da xuat P12.

import base64
import hashlib
import os
import secrets
import shutil
import subprocess

try:
    from .sb_common import SignBootError, home_dir
except ImportError:  # chay doc lap khi test
    from sb_common import SignBootError, home_dir

HOME = home_dir()
KEY_PATH = os.path.join(HOME, "signdev.key.pem")
CERT_PATH = os.path.join(HOME, "signdev.cert.der")
CERT_PEM_PATH = os.path.join(HOME, "signdev.cert.pem")
CSR_PATH = os.path.join(HOME, "signdev.csr.pem")
P12_PATH = os.path.join(HOME, "signdev.p12")


def has_openssl():
    return shutil.which("openssl") is not None


def _run(cmd, input_data=None):
    r = subprocess.run(cmd, input=input_data, capture_output=True)
    if r.returncode != 0:
        raise SignBootError("Lenh that bai: %s\n%s"
                            % (" ".join(cmd),
                               r.stderr.decode("utf-8", "replace")[:300]))
    return r.stdout


# ---------- DER (dung chung cho ca 2 duong) ----------
def _der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, content):
    return bytes([tag]) + _der_len(len(content)) + content


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _set(*parts):
    return _tlv(0x31, b"".join(parts))


def _oid(oid_str):
    nums = [int(x) for x in oid_str.split(".")]
    out = bytes([nums[0] * 40 + nums[1]])
    for n in nums[2:]:
        stack = [n & 0x7F]
        n >>= 7
        while n:
            stack.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(stack))
    return _tlv(0x06, out)


def _int(v):
    if v == 0:
        return _tlv(0x02, b"\x00")
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def _utf8(s):
    return _tlv(0x0C, s.encode())


def _null():
    return b"\x05\x00"


def _bitstring(content):
    return _tlv(0x03, b"\x00" + content)


# ---------- RSA thuan Python (fallback khi khong co openssl) ----------
def _is_probable_prime(n, rounds=20):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits):
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(cand):
            return cand


def _pure_rsa_keypair(bits=2048):
    # Cham hon openssl nhieu (vai giay den vai chuc giay) — chi dung
    # khi khong co openssl. e = 65537.
    p = _gen_prime(bits // 2)
    q = _gen_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = pow(e, -1, phi)
    return {"n": n, "e": e, "d": d, "p": p, "q": q}


def _rsa_spki(n, e):
    pub = _seq(_int(n), _int(e))
    alg = _seq(_oid("1.2.840.113549.1.1.1"), _null())
    return _seq(alg, _bitstring(pub))


def _pkcs1_sign(private, data):
    # DigestInfo SHA-256 + PKCS#1 v1.5, ky bang pow().
    digest = hashlib.sha256(data).digest()
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    t = prefix + digest
    k = (private["n"].bit_length() + 7) // 8
    ps = b"\xff" * (k - len(t) - 3)
    em = b"\x00\x01" + ps + b"\x00" + t
    m = int.from_bytes(em, "big")
    s = pow(m, private["d"], private["n"])
    return s.to_bytes(k, "big")


def build_csr_pure(common_name):
    """Tra (csr_pem, key_dict) — CSR PKCS#10 ky bang khoa RSA vua tao."""
    key = _pure_rsa_keypair()
    subject = _seq(_set(_seq(_oid("2.5.4.3"), _utf8(common_name))))
    spki = _rsa_spki(key["n"], key["e"])
    cri = _seq(_int(0), subject, spki, _tlv(0xA0, b""))
    sig = _pkcs1_sign(key, cri)
    alg = _seq(_oid("1.2.840.113549.1.1.11"), _null())
    csr_der = _seq(cri, alg, _bitstring(sig))
    b64 = base64.encodebytes(csr_der).decode()
    pem = ("-----BEGIN CERTIFICATE REQUEST-----\n%s"
           "-----END CERTIFICATE REQUEST-----\n" % b64)
    return pem, key


def _pure_key_to_pem(key):
    # PKCS#1 RSAPrivateKey DER -> PEM.
    body = _seq(_int(0), _int(key["n"]), _int(key["e"]), _int(key["d"]),
                _int(key["p"]), _int(key["q"]),
                _int(key["d"] % (key["p"] - 1)),
                _int(key["d"] % (key["q"] - 1)),
                _int(pow(key["q"], -1, key["p"])))
    b64 = base64.encodebytes(body).decode()
    return ("-----BEGIN RSA PRIVATE KEY-----\n%s"
            "-----END RSA PRIVATE KEY-----\n" % b64)


# ---------- API chinh ----------
def make_key_and_csr(common_name):
    """Tao khoa RSA-2048 + CSR, tra csr_pem. Uu tien openssl."""
    if has_openssl():
        _run(["openssl", "genrsa", "-out", KEY_PATH, "2048"])
        os.chmod(KEY_PATH, 0o600)
        _run(["openssl", "req", "-new", "-key", KEY_PATH, "-out",
              CSR_PATH, "-subj", "/CN=%s" % common_name])
        with open(CSR_PATH) as f:
            return f.read()
    csr_pem, key = build_csr_pure(common_name)
    with open(KEY_PATH, "w") as f:
        f.write(_pure_key_to_pem(key))
    os.chmod(KEY_PATH, 0o600)
    with open(CSR_PATH, "w") as f:
        f.write(csr_pem)
    return csr_pem


def save_cert_der(cert_der):
    """Luu chung chi dang DER + PEM (PEM chi la base64 cua DER nen
    luon viet duoc, khong can openssl). Tra duong dan file DER."""
    with open(CERT_PATH, "wb") as f:
        f.write(cert_der)
    b64 = base64.encodebytes(cert_der).decode()
    with open(CERT_PEM_PATH, "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\n%s"
                "-----END CERTIFICATE-----\n" % b64)
    return CERT_PATH


def export_p12(p12_password):
    """Xuat P12 tu key + cert. BAT BUOC co openssl; khong co thi bao
    loi ro. Tu kiem tra lai ngay bang pkcs12 -info. Tra P12_PATH."""
    if not has_openssl():
        raise SignBootError(
            "Khong co lenh openssl trong a-Shell nen khong xuat duoc P12. "
            "Chung chi + khoa rieng da luu dang PEM o %s — hay cai "
            "openssl (pkg install openssl) roi chay lai." % HOME)
    if not os.path.exists(CERT_PATH) or not os.path.exists(KEY_PATH):
        raise SignBootError("Chua co chung chi/khoa rieng — chay buoc "
                            "tao chung chi truoc khi xuat P12.")
    _run(["openssl", "pkcs12", "-export", "-inkey", KEY_PATH,
          "-in", CERT_PEM_PATH, "-out", P12_PATH,
          "-passout", "pass:%s" % p12_password])
    os.chmod(P12_PATH, 0o600)
    _run(["openssl", "pkcs12", "-info", "-in", P12_PATH,
          "-passin", "pass:%s" % p12_password, "-nokeys"])
    return P12_PATH


def _self_test():
    """Test offline trong thu muc tam (khong dong vao khoa that):
    tao key+CSR, luu cert, xuat P12 (neu co openssl)."""
    import shutil as _shutil
    import tempfile
    global HOME, KEY_PATH, CERT_PATH, CERT_PEM_PATH, CSR_PATH, P12_PATH
    old = (HOME, KEY_PATH, CERT_PATH, CERT_PEM_PATH, CSR_PATH, P12_PATH)
    tmp = tempfile.mkdtemp(prefix="sb_cert_test_")
    try:
        HOME = tmp
        KEY_PATH = os.path.join(tmp, "signdev.key.pem")
        CERT_PATH = os.path.join(tmp, "signdev.cert.der")
        CERT_PEM_PATH = os.path.join(tmp, "signdev.cert.pem")
        CSR_PATH = os.path.join(tmp, "signdev.csr.pem")
        P12_PATH = os.path.join(tmp, "signdev.p12")
        csr = make_key_and_csr("test@icloud.com")
        assert "BEGIN CERTIFICATE REQUEST" in csr
        assert os.path.exists(KEY_PATH)
        assert save_cert_der(b"\x30\x03\x02\x01\x05") == CERT_PATH
        assert os.path.exists(CERT_PEM_PATH)
        if has_openssl():
            _run(["openssl", "req", "-x509", "-new", "-key", KEY_PATH,
                  "-out", CERT_PEM_PATH, "-days", "1", "-subj", "/CN=test"])
            der = _run(["openssl", "x509", "-in", CERT_PEM_PATH,
                        "-outform", "DER"])
            save_cert_der(der)
            assert export_p12("123456") == P12_PATH
            assert os.path.exists(P12_PATH)
            print("sb_cert self-test: key+CSR + luu cert + xuat P12 OK")
        else:
            print("sb_cert self-test: key+CSR + luu cert OK "
                  "(khong co openssl nen bo qua xuat P12)")
        return 0
    finally:
        (HOME, KEY_PATH, CERT_PATH, CERT_PEM_PATH, CSR_PATH,
         P12_PATH) = old
        _shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(_self_test())
