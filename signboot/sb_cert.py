# sb_cert.py — SignBoot v12.2: RSA-2048 + CSR (PKCS#10) + P12.
#
# Khoa rieng DUOC DUNG LAI (load_or_create_key): tao khoa moi moi lan
# chay se lam chung chi cu vo dung — giong siboot portal
# load_or_create_key. CSR subject C=US, O=SignBoot, CN=<email>.
# P12 KHONG truyen mat khau tren dong lenh argv (ps hien duoc) — ghi
# vao file tam 0600 roi dung -passout/-passin file:, xoa ngay sau.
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
import tempfile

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


def _subject(common_name):
    """Subject CSR: C=US, O=SignBoot, CN=<common_name>."""
    return _seq(
        _set(_seq(_oid("2.5.4.6"), _utf8("US"))),
        _set(_seq(_oid("2.5.4.10"), _utf8("SignBoot"))),
        _set(_seq(_oid("2.5.4.3"), _utf8(common_name))))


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
    subject = _subject(common_name)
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


def _der_read_ints(data):
    """Doc cac INTEGER trong 1 SEQ DER — tra list int (ho None)."""
    try:
        if not data or data[0] != 0x30:
            return None
        i = 1
        ln = data[i]
        i += 1
        if ln & 0x80:
            nbytes = ln & 0x7F
            i += nbytes
        out = []
        while i < len(data):
            if data[i] != 0x02:
                return None
            i += 1
            ln = data[i]
            i += 1
            if ln & 0x80:
                nbytes = ln & 0x7F
                ln = int.from_bytes(data[i:i + nbytes], "big")
                i += nbytes
            out.append(int.from_bytes(data[i:i + ln], "big"))
            i += ln
        return out
    except Exception:
        return None


def _load_pure_key():
    """Doc khoa RSA PEM da luu (PKCS#1 hoac PKCS#8 don gian): tra
    dict khoa hoac None neu khong doc duoc."""
    try:
        with open(KEY_PATH) as f:
            pem = f.read()
    except OSError:
        return None
    try:
        b64 = "".join(l.strip() for l in pem.splitlines()
                      if l and not l.startswith("-----"))
        der = base64.b64decode(b64)
    except Exception:
        return None
    if "RSA PRIVATE KEY" in pem:
        ints = _der_read_ints(der)
        if not ints or len(ints) < 9:
            return None
        _ver, n, e, d, p, q = ints[:6]
        return {"n": n, "e": e, "d": d, "p": p, "q": q}
    if "PRIVATE KEY" in pem:
        # PKCS#8: SEQ{ver, alg SEQ, OCTET STRING{PKCS#1}} — boc tach.
        try:
            idx = der.find(b"\x04")
            if idx < 0:
                return None
            j = idx + 1
            ln = der[j]
            j += 1
            if ln & 0x80:
                nb = ln & 0x7F
                ln = int.from_bytes(der[j:j + nb], "big")
                j += nb
            ints = _der_read_ints(der[j:j + ln])
            if not ints or len(ints) < 9:
                return None
            _ver, n, e, d, p, q = ints[:6]
            return {"n": n, "e": e, "d": d, "p": p, "q": q}
        except Exception:
            return None
    return None


# ---------- API chinh ----------
def _key_valid():
    """Khoa da luu con dung duoc khong (openssl kiem tra, neu khong
    co openssl thi thu doc bang cryptography / DER tay)."""
    if not os.path.exists(KEY_PATH) or os.path.getsize(KEY_PATH) == 0:
        return False
    if has_openssl():
        r = subprocess.run(["openssl", "pkey", "-in", KEY_PATH,
                            "-noout"], capture_output=True)
        return r.returncode == 0
    try:
        from cryptography.hazmat.primitives import serialization
        with open(KEY_PATH, "rb") as f:
            serialization.load_pem_private_key(f.read(), password=None)
        return True
    except Exception:
        return _load_pure_key() is not None


def load_or_create_key():
    """DUNG LAI khoa da luu neu con dung duoc; chi tao moi khi chua
    co hoac khoa hong. Tra KEY_PATH."""
    if _key_valid():
        return KEY_PATH
    if has_openssl():
        _run(["openssl", "genrsa", "-out", KEY_PATH, "2048"])
    else:
        _pure, key = build_csr_pure("temp")
        with open(KEY_PATH, "w") as f:
            f.write(_pure_key_to_pem(key))
    os.chmod(KEY_PATH, 0o600)
    return KEY_PATH


def _clean_cn(common_name):
    """CN cho -subj: bo '/' va xuong dong (tranh pha cu phap subj)."""
    return " ".join(str(common_name).replace("/", " ").split()) \
        or "SignBoot"


def make_key_and_csr(common_name):
    """Tao (hoac DUNG LAI) khoa RSA-2048 + CSR, tra csr_pem.
    Khoa cu duoc giu nguyen — chung chi cu van dung duoc."""
    cn = _clean_cn(common_name)
    load_or_create_key()
    if has_openssl():
        _run(["openssl", "req", "-new", "-key", KEY_PATH, "-out",
              CSR_PATH, "-subj", "/C=US/O=SignBoot/CN=%s" % cn])
        with open(CSR_PATH) as f:
            return f.read()
    key = _load_pure_key()
    if key is None:
        csr_pem, key = build_csr_pure(cn)
        with open(KEY_PATH, "w") as f:
            f.write(_pure_key_to_pem(key))
        os.chmod(KEY_PATH, 0o600)
    else:
        subject = _subject(cn)
        spki = _rsa_spki(key["n"], key["e"])
        cri = _seq(_int(0), subject, spki, _tlv(0xA0, b""))
        sig = _pkcs1_sign(key, cri)
        alg = _seq(_oid("1.2.840.113549.1.1.11"), _null())
        csr_der = _seq(cri, alg, _bitstring(sig))
        b64 = base64.encodebytes(csr_der).decode()
        csr_pem = ("-----BEGIN CERTIFICATE REQUEST-----\n%s"
                   "-----END CERTIFICATE REQUEST-----\n" % b64)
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
    loi ro. Mat khau KHONG truyen qua argv — ghi vao file tam 0600
    roi dung -passout/-passin file:, xoa ngay sau khi xong.
    Tu kiem tra lai ngay bang pkcs12 -info. Tra P12_PATH."""
    if not has_openssl():
        raise SignBootError(
            "Khong co lenh openssl trong a-Shell nen khong xuat duoc P12. "
            "Chung chi + khoa rieng da luu dang PEM o %s — hay cai "
            "openssl (pkg install openssl) roi chay lai." % HOME)
    if not os.path.exists(CERT_PATH) or not os.path.exists(KEY_PATH):
        raise SignBootError("Chua co chung chi/khoa rieng — chay buoc "
                            "tao chung chi truoc khi xuat P12.")
    fd, pw_path = tempfile.mkstemp(prefix="sb_p12pw_", dir=HOME)
    try:
        os.write(fd, str(p12_password).encode())
        os.close(fd)
        os.chmod(pw_path, 0o600)
        _run(["openssl", "pkcs12", "-export", "-inkey", KEY_PATH,
              "-in", CERT_PEM_PATH, "-out", P12_PATH,
              "-passout", "file:%s" % pw_path])
        os.chmod(P12_PATH, 0o600)
        _run(["openssl", "pkcs12", "-info", "-in", P12_PATH,
              "-passin", "file:%s" % pw_path, "-nokeys"])
    finally:
        try:
            os.remove(pw_path)
        except OSError:
            pass
    return P12_PATH


def _self_test():
    """Test offline trong thu muc tam (khong dong vao khoa that):
    tao key+CSR, goi lai phai DUNG LAI khoa cu, luu cert, xuat P12
    (neu co openssl)."""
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
        csr1 = make_key_and_csr("test@icloud.com")
        assert "BEGIN CERTIFICATE REQUEST" in csr1
        assert os.path.exists(KEY_PATH)
        with open(KEY_PATH, "rb") as f:
            key1 = f.read()
        # Goi lai: khoa phai DUOC DUNG LAI (file khoa khong doi).
        csr2 = make_key_and_csr("test@icloud.com")
        with open(KEY_PATH, "rb") as f:
            key2 = f.read()
        assert key1 == key2, "khoa bi tao lai — chung chi cu se hong"
        assert csr1 == csr2, "CSR tu cung khoa phai giong nhau"
        if has_openssl():
            subj = _run(["openssl", "req", "-in", CSR_PATH, "-subject",
                         "-noout"]).decode()
            assert "C = US" in subj and "O = SignBoot" in subj, subj
            assert "CN = test@icloud.com" in subj, subj
            pub1 = _run(["openssl", "req", "-in", CSR_PATH, "-pubkey",
                         "-noout"])
            assert save_cert_der(b"\x30\x03\x02\x01\x05") == CERT_PATH
            assert os.path.exists(CERT_PEM_PATH)
            _run(["openssl", "req", "-x509", "-new", "-key", KEY_PATH,
                  "-out", CERT_PEM_PATH, "-days", "1",
                  "-subj", "/C=US/O=SignBoot/CN=test"])
            der = _run(["openssl", "x509", "-in", CERT_PEM_PATH,
                        "-outform", "DER"])
            save_cert_der(der)
            assert export_p12("123456") == P12_PATH
            assert os.path.exists(P12_PATH)
            # Mat khau khong nam trong argv: file tam mat khau phai
            # duoc xoa het sau khi xuat.
            leftovers = [n for n in os.listdir(tmp)
                         if n.startswith("sb_p12pw_")]
            assert not leftovers, "file mat khau tam bi sot: %s" \
                % leftovers
            print("sb_cert self-test: key+CSR (dung lai) + luu cert + "
                  "xuat P12 OK")
        else:
            assert save_cert_der(b"\x30\x03\x02\x01\x05") == CERT_PATH
            print("sb_cert self-test: key+CSR (dung lai) + luu cert OK "
                  "(khong co openssl nen bo qua xuat P12)")
        return 0
    finally:
        (HOME, KEY_PATH, CERT_PATH, CERT_PEM_PATH, CSR_PATH,
         P12_PATH) = old
        _shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(_self_test())
