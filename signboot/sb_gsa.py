# sb_gsa.py — SignBoot v12.2: dang nhap Apple ID kieu AltStore/SideStore.
#
# Phuong phap theo siboot apple/gsa.py + srp.py (chi hoc phuong phap,
# code viet lai): bag tu gsa.apple.com/grandslam/GsService2/lookup,
# SRP-6a nhom Apple 2048-bit (KHONG phai nhom RFC 5054), init gui
# "A2k" + "ps": ["s2k", "s2k_fo"], salt la "s", "sp" la protocol,
# "i" so vong PBKDF2, "c" session id; x = PBKDF2-HMAC-SHA256(
# SHA256(password) [hex neu s2k_fo], salt, i, 32) roi x_without_user;
# complete gui {"M1": ..., "c": c}; kiem tra "M2"; spd giai ma
# AES-CBC (khoa HMAC(S, "extra data key:/iv:")); apptokens lay token
# Xcode that (AES-GCM mo token "XYZ").
# 2FA: Status.au = trustedDeviceSecondaryAuth / secondaryAuth /
# repair hoac hsc == 409; ma di qua thiet bi tin cay hoac so dien
# thoai (sms/voice). Mat khau CHI gui cho Apple, KHONG ghi log.
# Chi tinh la thanh cong khi Apple tra ve token + team THAT.

import base64
import hashlib
import hmac
import json
import plistlib
import secrets
import time
import urllib.error
import urllib.request
import uuid

try:
    from .sb_common import (SignBootError, log, ok, plist_decode,
                            plist_encode, warn)
except ImportError:  # chay doc lap khi test
    from sb_common import (SignBootError, log, ok, plist_decode,
                           plist_encode, warn)

try:
    from cryptography.hazmat.primitives.ciphers import (
        Cipher, algorithms, modes)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _CRYPTO = True
except ImportError:
    _CRYPTO = False

GSA_URL = "https://gsa.apple.com/grandslam/GsService2"
BAG_URL = "https://gsa.apple.com/grandslam/GsService2/lookup"
IDMSA_AUTH = "https://gsa.apple.com/auth"
DEV_SERVICES = "https://developerservices2.apple.com"
APP_ID = "com.apple.gs.xcode.auth"
CLIENT_INFO = ("<MacBookPro18,3> <Mac OS X;26.6;25F84> "
               "<com.apple.AuthKit/1 (com.apple.akd/1.0)>")
USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
XCODE_VERSION = "14.2 (14C18)"

# Nhom SRP 2048-bit RIENG cua Apple (siboot srp.py) — khac nhom RFC.
_N_HEX = (
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73")
N = int(_N_HEX, 16)
G = 2
_NLEN = (N.bit_length() + 7) // 8  # 256

# Phien 2FA dang cho (spd + khoa phien) — verify_2fa dung lai.
_PENDING = {}
_LAST_RESP_HEADERS = {}


class WrongPassword(SignBootError):
    """-20101 / -20970 / -22406 (sai mat khau; -22406 cung co the la
    Apple gioi han dang nhap hoac khong tin anisette)."""
    pass


class IdentityRefused(SignBootError):
    """Apple tu choi identity anisette (-80045/-80046/-23782/-22410)."""
    pass


class ServiceRefused(SignBootError):
    """Apple tra HTTP 503: tu choi client dang khai."""
    pass


class Stop(SignBootError):
    """Dung lai ngay: 429 hoac tai khoan bi khoa (-20209)."""
    pass


class Other(SignBootError):
    pass


class Needs2FA(SignBootError):
    """Apple doi ma 2FA. Mang theo session headers (X-Apple-ID-
    Session-Id, scnt) + spd/khoa phien de verify_2fa dung lai."""
    def __init__(self, msg, session_id=None, scnt=None, spd=None,
                 session_key=b"", c=b"", au="", sent=False):
        super().__init__(msg)
        self.session_id = session_id
        self.scnt = scnt
        self.spd = spd or {}
        self.session_key = session_key
        self.c = c
        self.au = au
        self.sent = sent


def _sha256(data):
    return hashlib.sha256(data).digest()


def _min(v):
    return v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")


def _pad(v):
    return v.to_bytes(_NLEN, "big")


def _k():
    return int.from_bytes(_sha256(_min(N) + _pad(G)), "big")


def _m1(user, salt, a_int, b_bytes, key):
    """M1 = H(H(N) xor H(g pad) | H(user) | salt | A toi thieu |
    B nhu Apple gui | K)."""
    xor = bytes(x ^ y for x, y in zip(_sha256(_min(N)),
                                      _sha256(_pad(G))))
    return _sha256(xor + _sha256(user.encode()) + salt + _min(a_int)
                   + b_bytes + key)


def _srp_process(user, password, salt, b_bytes, a_secret, a_bytes,
                 iterations, protocol):
    """Tinh M1/M2/S tu a/A CHO TRUOC (a cua init). Tra
    (M1, M2_cho_doi, premaster_S_toi_thieu)."""
    digest = _sha256(password.encode())
    pin = digest.hex().encode() if protocol == "s2k_fo" else digest
    derived = hashlib.pbkdf2_hmac("sha256", pin, salt, iterations, 32)
    # x_without_user: x = H(salt | H(":" + derived)).
    x = int.from_bytes(
        _sha256(salt + _sha256(b":" + derived)), "big")
    B = int.from_bytes(b_bytes, "big")
    if B % N == 0:
        raise SignBootError("GSA tra B khong hop le")
    # u = H(pad(A) | pad(B)); a_bytes da la A pad 256 byte.
    u = int.from_bytes(_sha256(a_bytes + _pad(B)), "big")
    gx = pow(G, x, N)
    S = pow((B - _k() * gx) % N, a_secret + u * x, N)
    premaster = _min(S)
    K = _sha256(premaster)
    m1 = _m1(user, salt, pow(G, a_secret, N), b_bytes, K)
    m2 = _sha256(_min(pow(G, a_secret, N)) + m1 + K)
    return m1, m2, premaster


def _base_headers(as_json=False):
    kind = "application/json" if as_json else "text/x-xml-plist"
    return {"Content-Type": kind, "Accept": kind,
            "X-Mme-Client-Info": CLIENT_INFO, "User-Agent": USER_AGENT,
            "X-Xcode-Version": XCODE_VERSION,
            "X-Apple-App-Info": APP_ID}


def _anisette_pairs(anisette):
    """Chi 3 cap anisette GSA can (khong gui ca dict)."""
    out = {}
    for k in ("X-Mme-Device-Id", "X-Apple-I-MD", "X-Apple-I-MD-M"):
        if anisette.get(k):
            out[k] = anisette[k]
    return out


def _cpd(anisette):
    """cpd: gia tri CHUOI, khoa 'icscrec' + cac cap anisette."""
    d = {"bootstrap": "true", "icscrec": "true", "loc": "en_US",
         "pbe": "false", "prkgen": "true", "svct": "iCloud"}
    d.update(_anisette_pairs(anisette))
    return d


def _bare_plist(data):
    """Plist dict, ke ca khi Apple gui <dict> tran khong co root."""
    try:
        text = data.decode("utf-8").strip()
        if text.startswith("<dict"):
            data = ('<plist version="1.0">%s</plist>'
                    % text).encode()
    except UnicodeDecodeError:
        pass
    try:
        d = plistlib.loads(data)
    except Exception:
        return None
    return d if isinstance(d, dict) else None


def check(resp):
    """Phan loai loi Apple theo Status.ec (giong siboot gsa.check)."""
    st = resp.get("Status") if isinstance(resp.get("Status"), dict) \
        else {}
    code = st.get("ec", 0) if isinstance(st.get("ec", 0), int) else 0
    if code == 0:
        return
    what = "%d %s" % (code, st.get("em") or "")
    log("GSA: Apple tra %s" % what)
    if code in (-20101, -20970, -22406):
        raise WrongPassword(what)
    if code in (-80045, -80046, -23782, -22410):
        raise IdentityRefused(what)
    if code == -20209:
        raise Stop("Apple khoa tai khoan vi ly do bao mat (%s); mo khoa "
                   "o iforgot.apple.com" % what)
    raise Other("Loi Apple %s" % what)


def _resync_sim(resp):
    """Du lieu resync (base64) khi Status doi hsc 434."""
    st = resp.get("Status")
    if not isinstance(st, dict) or st.get("hsc") != 434:
        return None
    v = st.get("X-Apple-I-MD-DATA")
    if isinstance(v, str):
        return v
    if isinstance(v, bytes):
        return base64.b64encode(v).decode()
    return None


def _fetch_bag():
    """Lay bag GSA; that bai thi dung URL mac dinh."""
    try:
        req = urllib.request.Request(BAG_URL, method="GET")
        for k, v in _base_headers(False).items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=30) as r:
            bag = plist_decode(r.read())
        urls = bag.get("urls") if isinstance(bag, dict) else None
        if isinstance(urls, dict) and urls.get("gsService"):
            return urls
    except Exception as e:
        warn("Khong lay duoc bag GSA (%s) — dung URL mac dinh" % e)
    return {"gsService": GSA_URL}


def _gsa_post(url, body_obj, anisette, extra=None):
    """POST plist len GSA, tra dict Response. 429 hoi lai 2s, 5s;
    503 -> ServiceRefused, 429 con lai -> Stop."""
    data = plist_encode({"Header": {"Version": "1.0.1"},
                         "Request": body_obj})
    headers = _base_headers(False)
    headers.update(_anisette_pairs(anisette))
    if extra:
        headers.update(extra)
    last_err = None
    for delay in (2, 5, None):
        req = urllib.request.Request(url, data=data, method="POST")
        for k, v in headers.items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                _LAST_RESP_HEADERS.clear()
                _LAST_RESP_HEADERS.update(dict(r.headers))
                d = _bare_plist(r.read())
        except urllib.error.HTTPError as e:
            raw = e.read()
            _LAST_RESP_HEADERS.clear()
            _LAST_RESP_HEADERS.update(dict(e.headers or {}))
            d = _bare_plist(raw)
            if d and isinstance(d.get("Response"), dict) \
                    and "Status" in d["Response"]:
                return d["Response"]
            if e.code == 503:
                raise ServiceRefused("HTTP 503")
            if e.code == 429:
                if delay is not None:
                    log("GSA: 429, hoi lai sau %d giay" % delay)
                    time.sleep(delay)
                    continue
                raise Stop("Apple gioi han dang nhap (429) — cho mot "
                           "luc roi thu lai, moi lan thu co the keo "
                           "dai thoi gian cho")
            raise SignBootError("GSA HTTP %d: %s"
                                % (e.code,
                                   raw[:200].decode("utf-8", "replace")))
        except ServiceRefused:
            raise
        except Exception as e:
            last_err = e
            raise SignBootError("Khong ket noi duoc GSA: %s" % e)
        if d is None:
            raise SignBootError("Apple tra ve khong phai plist")
        return d.get("Response") if isinstance(d.get("Response"), dict) \
            else d
    raise last_err or SignBootError("GSA khong tra loi")


def _resync_headers(sim):
    """Lay header anisette moi voi du lieu resync (hsc 434)."""
    try:
        from .sb_anisette import get_headers
    except ImportError:
        from sb_anisette import get_headers
    return get_headers(sim=sim)


def _session_hmac(key, label):
    return hmac.new(key, label.encode(), hashlib.sha256).digest()


def _aes_cbc_decrypt(key, iv, data):
    if not _CRYPTO:
        raise SignBootError("Thieu thu vien cryptography — cai dat "
                            "cryptography roi chay lai")
    c = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return c.update(data) + c.finalize()


def _pkcs7_unpad(data):
    n = data[-1] if data else 0
    if not 1 <= n <= 16 or data[-n:] != bytes((n,)) * n:
        raise ValueError("bad padding")
    return data[:-n]


def _decrypt_spd(sealed, premaster):
    """Giai ma spd: thu khoa tu S roi H(S) (isideload / pysrp)."""
    for base in (premaster, _sha256(premaster)):
        try:
            key = _session_hmac(base, "extra data key:")
            iv = _session_hmac(base, "extra data iv:")[:16]
            plain = _pkcs7_unpad(_aes_cbc_decrypt(key, iv, sealed))
            spd = _bare_plist(plain)
            if spd is not None:
                return spd
        except ValueError:
            continue
    raise Other("Khong giai ma duoc du lieu phien (spd) cua Apple")


def _store_pending(spd, session_key, c_bytes, au, sent, session_id):
    """Luu phien 2FA dang cho de verify_2fa dung lai."""
    entry = {"spd": spd, "session_key": session_key, "c": c_bytes,
             "au": au, "sent": sent}
    _PENDING["last"] = entry
    if session_id:
        _PENDING[session_id] = entry


def _2fa_headers(anisette, spd, session_id=None, scnt=None):
    """Header xac minh 2FA: base + cap anisette + Identity-Token
    base64(adsid:GsIdmsToken) + X-Apple-I-MD-RINFO."""
    h = _base_headers(False)
    h.update(_anisette_pairs(anisette))
    adsid = spd.get("adsid") if isinstance(spd.get("adsid"), str) \
        else ""
    token = spd.get("GsIdmsToken") \
        if isinstance(spd.get("GsIdmsToken"), str) else ""
    h["X-Apple-Identity-Token"] = base64.b64encode(
        ("%s:%s" % (adsid, token)).encode()).decode()
    if anisette.get("X-Apple-I-MD-RINFO"):
        h["X-Apple-I-MD-RINFO"] = anisette["X-Apple-I-MD-RINFO"]
    if session_id:
        h["X-Apple-ID-Session-Id"] = session_id
    if scnt:
        h["scnt"] = scnt
    return h


def _http_get(url, headers):
    req = urllib.request.Request(url, method="GET")
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _http_json(method, url, headers, obj):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except ValueError:
            return e.code, {}
    try:
        return r.status, json.loads(body or b"{}")
    except ValueError:
        return r.status, {}


def _app_token(gs_url, anisette, spd, session_key):
    """Lay token Xcode that: apptokens + AES-GCM mo token 'XYZ'."""
    adsid = spd.get("adsid") if isinstance(spd.get("adsid"), str) \
        else ""
    idms = spd.get("GsIdmsToken") \
        if isinstance(spd.get("GsIdmsToken"), str) else ""
    c = spd.get("c") if isinstance(spd.get("c"), bytes) else b""
    checksum = hmac.new(session_key,
                        b"apptokens" + adsid.encode() + APP_ID.encode(),
                        hashlib.sha256).digest()
    reply = _gsa_post(gs_url, {"app": [APP_ID], "c": c,
                               "checksum": checksum,
                               "cpd": _cpd(anisette), "o": "apptokens",
                               "u": adsid, "t": idms}, anisette)
    check(reply)
    sealed = reply.get("et")
    if not isinstance(sealed, bytes) or len(sealed) < 35 \
            or sealed[:3] != b"XYZ":
        raise Other("Apple tra token app sai dinh dang")
    if not _CRYPTO:
        raise SignBootError("Thieu thu vien cryptography — cai dat "
                            "cryptography roi chay lai")
    try:
        opened = AESGCM(session_key).decrypt(sealed[3:19], sealed[19:],
                                             sealed[:3])
    except Exception:
        raise Other("Khong giai ma duoc token app cua Apple")
    token = _bare_plist(opened)
    if token is None:
        raise Other("Token app khong phai plist")
    if token.get("status-code") != 200:
        raise Other("Apple tu choi token app: %r" % (token,))
    entry = (token.get("t") or {}).get(APP_ID) \
        if isinstance(token.get("t"), dict) else None
    if isinstance(entry, str):
        return entry, 0
    if not isinstance(entry, dict):
        raise Other("Khong co token Xcode trong phan hoi")
    xcode = entry.get("token") or entry.get("gsToken") \
        or entry.get("value") or ""
    expiry = entry.get("expiry") if isinstance(entry.get("expiry"),
                                               int) else 0
    if not xcode:
        raise Other("Khong co token Xcode trong phan hoi")
    return xcode, expiry


def is_free(team):
    """Team mien phi theo AltSign: Company/Organization/In-House la
    tra phi; khong co membership hoac chi 1 membership 'free' la
    mien phi."""
    typ = team.get("type") if isinstance(team.get("type"), str) else ""
    if typ in ("Company/Organization", "In-House"):
        return False
    names = []
    mem = team.get("memberships")
    if isinstance(mem, list):
        names = [m.get("name").lower() for m in mem
                 if isinstance(m, dict)
                 and isinstance(m.get("name"), str)]
    return not names or (len(names) == 1 and "free" in names[0])


def sign_in(email, password, anisette):
    """Tra session dict {email, dsid/adsid, gs_token_b64 (token Xcode
    THAT, giu ten khoa cu de portal dung duoc), xcode_token,
    team_id, team_name, is_paid, ...}."""
    user = email.strip().lower()
    bag = _fetch_bag()
    gs_url = bag.get("gsService") or GSA_URL
    # Tao a/A 1 LAN — dung chung cho init + M1 (khong double-a).
    # A phai du rong (256 byte) de dang pad/minimal khop nhau.
    while True:
        a_secret = secrets.randbits(256)
        a_bytes = _pad(pow(G, a_secret, N))
        if len(_min(pow(G, a_secret, N))) == _NLEN:
            break
    headers = anisette
    init_body = {"A2k": _min(pow(G, a_secret, N)),
                 "cpd": _cpd(headers), "o": "init",
                 "ps": ["s2k", "s2k_fo"], "u": user}
    r1 = _gsa_post(gs_url, init_body, headers)
    sim = _resync_sim(r1)
    if sim is not None:
        log("GSA: Apple doi resync anisette (hsc 434)")
        headers = _resync_headers(sim)
        r1 = _gsa_post(gs_url, init_body, headers)
    check(r1)
    salt, b_bytes = r1.get("s"), r1.get("B")
    iterations, c = r1.get("i"), r1.get("c")
    if not isinstance(salt, bytes) or not isinstance(b_bytes, bytes):
        raise Other("Apple tra init thieu salt/B")
    if not isinstance(iterations, int) or not isinstance(c, str):
        raise Other("Apple tra init thieu so vong PBKDF2 / c")
    protocol = r1.get("sp") if isinstance(r1.get("sp"), str) else "s2k"
    if protocol not in ("s2k", "s2k_fo"):
        raise Other("Apple doi protocol SRP khong ho tro: %s" % protocol)
    m1, m2_expected, premaster = _srp_process(
        user, password, salt, b_bytes, a_secret, a_bytes,
        iterations, protocol)
    r2 = _gsa_post(gs_url, {"M1": m1, "c": c, "cpd": _cpd(headers),
                            "o": "complete", "u": user}, headers)
    check(r2)
    m2 = r2.get("M2")
    if not isinstance(m2, bytes) or not hmac.compare_digest(m2,
                                                            m2_expected):
        raise Other("Apple tra M2 khong khop — khong xac minh duoc may "
                    "chu Apple")
    sealed = r2.get("spd")
    if not isinstance(sealed, bytes):
        raise Other("Apple tra complete thieu spd")
    spd = _decrypt_spd(sealed, premaster)
    st = r2.get("Status") if isinstance(r2.get("Status"), dict) else {}
    au = st.get("au") if isinstance(st.get("au"), str) else ""
    sess_id = scnt = None
    for k, v in _LAST_RESP_HEADERS.items():
        if k.lower() == "x-apple-id-session-id" and not sess_id:
            sess_id = v
        elif k.lower() == "scnt" and not scnt:
            scnt = v
    sk = spd.get("sk") if isinstance(spd.get("sk"), bytes) else b""
    c_bytes = spd.get("c") if isinstance(spd.get("c"), bytes) else b""
    if au == "trustedDeviceSecondaryAuth":
        log("GSA: Apple doi ma tu thiet bi tin cay")
        _store_pending(spd, sk, c_bytes, au, False, sess_id)
        raise Needs2FA("Apple yeu cau ma 2FA (6 so, gui ve thiet bi "
                       "tin cay)", session_id=sess_id, scnt=scnt,
                       spd=spd, session_key=sk, c=c_bytes,
                       au=au, sent=False)
    if au == "secondaryAuth":
        log("GSA: Apple doi ma qua so dien thoai")
        _store_pending(spd, sk, c_bytes, au, False, sess_id)
        raise Needs2FA("Apple yeu cau ma 2FA (6 so, gui ve so dien "
                       "thoai tin cay)", session_id=sess_id, scnt=scnt,
                       spd=spd, session_key=sk, c=c_bytes,
                       au=au, sent=False)
    if au == "repair":
        log("GSA: Apple ID nay chua bat 2FA (repair) — dang nhap tiep")
    elif au:
        log("GSA: buoc phu khong ro %s — dang nhap tiep" % au)
    elif st.get("hsc") == 409:
        log("GSA: Apple da gui ma ve thiet bi tin cay (hsc 409)")
        _store_pending(spd, sk, c_bytes, "trustedDeviceSecondaryAuth",
                       True, sess_id)
        raise Needs2FA("Apple yeu cau ma 2FA (6 so, da gui ve thiet bi "
                       "tin cay)", session_id=sess_id, scnt=scnt,
                       spd=spd, session_key=sk, c=c_bytes,
                       au="trustedDeviceSecondaryAuth", sent=True)
    _PENDING.clear()
    adsid = spd.get("adsid") if isinstance(spd.get("adsid"), str) \
        else ""
    xcode, expiry = _app_token(gs_url, headers, spd, sk or premaster)
    session = {"email": user, "dsid": adsid, "adsid": adsid,
               "gs_token_b64": xcode, "xcode_token": xcode,
               "xcode_expiry_ms": expiry,
               "idms_token": spd.get("GsIdmsToken", ""),
               "sk_b64": base64.b64encode(sk).decode(),
               "c_b64": base64.b64encode(c_bytes).decode(),
               "first_name": spd.get("fn", ""),
               "last_name": spd.get("ln", ""),
               "cookies": []}
    team_id, team_name, paid = list_teams(session, anisette)
    session.update({"team_id": team_id, "team_name": team_name,
                    "is_paid": paid})
    ok("Dang nhap Apple ID OK • team %s (%s)"
       % (team_name, "tra phi" if paid else "mien phi"))
    return session


def _ways_of(reply):
    """(so dien thoai tin cay, co thiet bi tin cay khong) tu GET /auth."""
    numbers = []
    listed = reply.get("trustedPhoneNumbers") \
        if isinstance(reply, dict) else None
    for n in listed if isinstance(listed, list) else []:
        if isinstance(n, dict) and isinstance(n.get("id"), int) \
                and n["id"] >= 0:
            shown = n.get("numberWithDialCode") \
                if isinstance(n.get("numberWithDialCode"), str) \
                else "so tin cay"
            numbers.append((n["id"], shown,
                            n.get("pushMode") == "voice"))
    return numbers, reply.get("noTrustedDevices") is True \
        if isinstance(reply, dict) else False


def verify_2fa(code, email, password, anisette, session_id=None,
               scnt=None):
    """Xac minh ma 2FA (thiet bi tin cay hoac SMS/cuoc goi) roi chay
    lai GSA de lay token day du."""
    code = "".join(ch for ch in str(code or "")
                   if ch.isascii() and ch.isdigit())
    if len(code) != 6:
        raise SignBootError("Ma 2FA phai du 6 so")
    pending = _PENDING.get(session_id) if session_id else None
    pending = pending or _PENDING.get("last")
    if not pending:
        raise SignBootError("Phien 2FA da het — dang nhap lai tu dau")
    spd = pending["spd"]
    headers = _2fa_headers(anisette, spd, session_id, scnt)
    bag = _fetch_bag()
    if pending["au"] == "secondaryAuth":
        # Duong dien thoai: GET /auth -> PUT verify/phone -> POST
        # verify/phone/securitycode (sms mac dinh).
        _st, raw = _http_get(IDMSA_AUTH, _base_headers(True))
        try:
            reply = json.loads(raw or b"{}")
        except ValueError:
            reply = {}
        numbers, _no_dev = _ways_of(reply)
        if not numbers:
            raise SignBootError("Apple ID nay khong co so dien thoai "
                                "tin cay de gui ma")
        num = next((n for n in numbers if not n[2]), numbers[0])[0]
        st, _r = _http_json("PUT", IDMSA_AUTH + "/verify/phone",
                            _2fa_headers(anisette, spd, session_id,
                                         scnt),
                            {"phoneNumber": {"id": num}, "mode": "sms"})
        if st not in (200, 201, 204):
            raise SignBootError("Apple khong gui duoc ma SMS (HTTP %d)"
                                % st)
        st, reply = _http_json(
            "POST", IDMSA_AUTH + "/verify/phone/securitycode",
            _2fa_headers(anisette, spd, session_id, scnt),
            {"securityCode": {"code": code},
             "phoneNumber": {"id": num}, "mode": "sms"})
        if st not in (200, 201, 204):
            errs = reply.get("serviceErrors") \
                if isinstance(reply, dict) else None
            code_err = errs[0].get("code") if errs else ""
            if code_err == "-21669":
                raise SignBootError("Ma 2FA sai — nhap lai ma moi")
            raise SignBootError("Apple tu choi ma 2FA (HTTP %d)" % st)
    else:
        # Duong thiet bi tin cay: xin gui ma (neu chua gui) roi GET
        # validateCode voi header security-code.
        if not pending["sent"]:
            url = bag.get("trustedDeviceSecondaryAuth")
            if url:
                _http_get(url, headers)
        url = bag.get("validateCode")
        if not url:
            raise SignBootError("Bag GSA thieu validateCode — khong "
                                "xac minh duoc ma 2FA")
        h2 = dict(headers)
        h2["security-code"] = code
        st, raw = _http_get(url, h2)
        if st not in (200, 204):
            raise SignBootError("Ma 2FA sai hoac het han (HTTP %d) — "
                                "nhap lai ma moi" % st)
        if raw:
            d = _bare_plist(raw) or {}
            try:
                check(d.get("Response", d))
            except Other as e:
                if "-21669" in str(e):
                    raise SignBootError("Ma 2FA sai — nhap lai ma moi")
                raise
    _PENDING.clear()
    return sign_in(email, password, anisette)


def list_teams(session, anisette):
    """Tra (team_id, team_name, is_paid) — team dau tien cua Apple ID.
    clientId dung 'XABBG36SBA' ca trong body lan query (?clientId=)."""
    url = (DEV_SERVICES + "/services/QH65B2/listTeams.action"
           "?clientId=XABBG36SBA")
    body_obj = {"clientId": "XABBG36SBA", "protocolVersion": "QH65B2",
                "requestId": str(uuid.uuid4()).upper(),
                "userLocale": ["en_US"]}
    data = plist_encode(body_obj)
    req = urllib.request.Request(url, data=data, method="POST")
    for k, v in _base_headers(False).items():
        req.add_header(k, v)
    for k, v in _anisette_pairs(anisette).items():
        req.add_header(k, v)
    req.add_header("X-Apple-GS-Token", session["gs_token_b64"])
    req.add_header("X-Apple-I-Identity-Id", session.get("dsid", ""))
    if session.get("cookies"):
        req.add_header("Cookie", "; ".join(session["cookies"]))
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            if r.status != 200:
                raise SignBootError("listTeams HTTP %d" % r.status)
            plist = plist_decode(r.read())
    except urllib.error.HTTPError as e:
        raise SignBootError("listTeams HTTP %d" % e.code)
    teams = plist.get("teams") or []
    if not teams:
        raise SignBootError("Apple ID nay khong co team nao")
    first = teams[0]
    team_id = first.get("teamId")
    name = first.get("name") or team_id
    return team_id, name, not is_free(first)


def _self_test():
    """Test offline voi server GSA gia (mock _gsa_post/_fetch_bag/
    list_teams/_http_*): SRP dung nhom Apple + PBKDF2, spd giai ma,
    token Xcode that, 2FA (thiet bi + dien thoai), phan loai loi."""
    import base64 as _b64
    global _gsa_post, _fetch_bag, list_teams, _http_get, _http_json
    global _resync_headers, _LAST_RESP_HEADERS
    old = (_gsa_post, _fetch_bag, list_teams, _http_get, _http_json,
           _resync_headers)
    # --- server GSA gia (tinh SRP phia server theo siboot) ---
    pw = "MatKhau123"
    salt = bytes(range(16))
    iters, c_val = 10000, "C-GIA"
    proto = "s2k_fo"
    digest = _sha256(pw.encode())
    derived = hashlib.pbkdf2_hmac("sha256", digest.hex().encode(),
                                  salt, iters, 32)
    x_srv = int.from_bytes(
        _sha256(salt + _sha256(b":" + derived)), "big")
    v_srv = pow(G, x_srv, N)
    b_srv = int.from_bytes(bytes.fromhex("33" * 32), "big")
    while True:
        B_srv = (_k() * v_srv + pow(G, b_srv, N)) % N
        if len(_min(B_srv)) == _NLEN:
            break
        b_srv += 1
    sk, c_bytes = b"SK-GIA-16-BYTE!!", b"C-BYTE-GIA"
    spd_plain = plist_encode(
        {"adsid": "ADSID1", "GsIdmsToken": "GSIDMS1", "sk": sk,
         "c": c_bytes, "fn": "Hoang", "ln": "Nguyen"})
    state = {"mode": "ok", "calls": [], "resync": 0}

    def _srv_spd(premaster):
        key = _session_hmac(premaster, "extra data key:")
        iv = _session_hmac(premaster, "extra data iv:")[:16]
        pad = 16 - len(spd_plain) % 16
        data = spd_plain + bytes((pad,)) * pad
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return enc.update(data) + enc.finalize()

    def _srv_token():
        inner = plist_encode({"status-code": 200,
                              "t": {APP_ID: {"token": "XCODE-TOKEN-1",
                                             "expiry": 9999999999999}}})
        nonce = b"NONCE-16-BYTES!!"
        sealed = b"XYZ" + nonce + AESGCM(sk).encrypt(
            nonce, inner, b"XYZ")
        return sealed

    def _fake_post(url, body_obj, anisette, extra=None):
        o = body_obj.get("o")
        state["calls"].append(o)
        if o == "init":
            if state["mode"] == "wrongpw":
                return {"Status": {"ec": -20101, "em": "sai mat khau"}}
            if state["mode"] == "resync" and state["calls"].count(
                    "init") == 1:
                return {"Status": {"hsc": 434,
                                   "X-Apple-I-MD-DATA": "U0lNLUdJQQ=="}}
            return {"s": salt, "B": _pad(B_srv), "i": iters,
                    "c": c_val, "sp": proto, "Status": {"ec": 0}}
        if o == "complete":
            m1 = body_obj["M1"]
            # Tinh lai S phia server tu A trong init.
            A_int = _srv_a[0]
            u = int.from_bytes(
                _sha256(_pad(A_int) + _pad(B_srv)), "big")
            S = pow((A_int * pow(v_srv, u, N)) % N, b_srv, N)
            premaster = _min(S)
            K = _sha256(premaster)
            m1_exp = _m1("test@icloud.com", salt, A_int,
                         _pad(B_srv), K)
            assert bytes(m1) == m1_exp, "M1 client khac server"
            m2 = _sha256(_min(A_int) + m1_exp + K)
            resp = {"M2": m2, "spd": _srv_spd(premaster),
                    "Status": {"ec": 0}}
            if state["mode"] == "2fa-devices":
                resp["Status"] = {"ec": 0,
                                  "au": "trustedDeviceSecondaryAuth"}
            if state["mode"] == "2fa-phone":
                resp["Status"] = {"ec": 0, "au": "secondaryAuth"}
            if state["mode"] == "2fa-sent":
                resp["Status"] = {"ec": 0, "hsc": 409}
            return resp
        if o == "apptokens":
            chk = hmac.new(sk, b"apptokens" + b"ADSID1"
                           + APP_ID.encode(), hashlib.sha256).digest()
            assert bytes(body_obj["checksum"]) == chk, "checksum sai"
            assert body_obj["u"] == "ADSID1" and body_obj["c"] == c_bytes
            return {"et": _srv_token(), "Status": {"ec": 0}}
        raise AssertionError("o la: %s" % o)

    # A cua client duoc luu khi init chay (mock can biet A de tinh S).
    _srv_a = [0]
    _real_fake = _fake_post

    def _fake_post_a(url, body_obj, anisette, extra=None):
        if body_obj.get("o") == "init":
            assert "A2k" in body_obj and "A" not in body_obj, body_obj
            assert body_obj["ps"] == ["s2k", "s2k_fo"], body_obj
            cpd = body_obj["cpd"]
            assert cpd["icscrec"] == "true" and "icscre" not in cpd
            assert all(isinstance(v, str) for v in cpd.values()), cpd
            _srv_a[0] = int.from_bytes(body_obj["A2k"], "big")
        return _real_fake(url, body_obj, anisette, extra)

    _fetch_bag = lambda: {"gsService": GSA_URL,
                          "trustedDeviceSecondaryAuth": GSA_URL + "/td",
                          "validateCode": GSA_URL + "/vc"}
    _ANI = {"X-Apple-I-MD": "QUJD", "X-Apple-I-MD-M": "eA==",
            "X-Apple-I-MD-RINFO": "17106176",
            "X-Mme-Device-Id": "DEV-1"}
    _gsa_post = _fake_post_a
    list_teams = lambda s, a: ("TEAM1", "Team Test", False)

    def _fake_resync(sim):
        state["resync"] += 1
        assert sim == "U0lNLUdJQQ==", sim
        return {"X-Apple-I-MD": "QUJD", "X-Apple-I-MD-M": "eA==",
                "X-Apple-I-MD-RINFO": "17106176",
                "X-Mme-Device-Id": "DEV-1"}

    _resync_headers = _fake_resync
    try:
        # 1) Dang nhap day du: SRP + spd + token Xcode that.
        sess = sign_in("test@icloud.com", pw, {})
        assert sess["dsid"] == "ADSID1", sess
        assert sess["gs_token_b64"] == "XCODE-TOKEN-1", sess
        assert sess["xcode_token"] == "XCODE-TOKEN-1"
        assert sess["team_id"] == "TEAM1" and sess["is_paid"] is False
        assert state["calls"] == ["init", "complete", "apptokens"], \
            state["calls"]
        # 2) Sai mat khau -> WrongPassword (ec -20101).
        state["mode"] = "wrongpw"
        try:
            sign_in("test@icloud.com", "sai", {})
            raise AssertionError("sai mat khau ma khong loi")
        except WrongPassword:
            pass
        state["mode"] = "ok"
        # 3) hsc 434 -> resync 1 lan roi dang nhap tiep.
        state["mode"] = "resync"
        state["calls"] = []
        sess = sign_in("test@icloud.com", pw, {})
        assert state["resync"] == 1 and sess["dsid"] == "ADSID1"
        assert state["calls"].count("init") == 2, state["calls"]
        state["mode"] = "ok"
        # 4) 2FA thiet bi: Needs2FA mang spd; verify_2fa qua
        #    validateCode roi dang nhap lai.
        state["mode"] = "2fa-devices"
        _LAST_RESP_HEADERS.clear()
        _LAST_RESP_HEADERS.update(
            {"X-Apple-ID-Session-Id": "SID-1", "scnt": "SCNT-1"})
        try:
            sign_in("test@icloud.com", pw, {})
            raise AssertionError("doi 2FA ma khong raise Needs2FA")
        except Needs2FA as need:
            assert need.session_id == "SID-1" and need.scnt == "SCNT-1"
            assert need.au == "trustedDeviceSecondaryAuth"
            assert need.spd.get("adsid") == "ADSID1"
        got = {}

        def _fake_get(url, headers):
            got["url"] = url
            if url.endswith("/td"):
                return 200, b""
            assert headers.get("security-code") == "123456", headers
            assert headers.get("X-Apple-Identity-Token"), headers
            assert headers.get("X-Apple-I-MD-RINFO") == "17106176"
            return 200, plist_encode({"Status": {"ec": 0}})

        _http_get = _fake_get
        state["mode"] = "ok"
        sess = verify_2fa("123456", "test@icloud.com", pw, _ANI,
                          session_id="SID-1", scnt="SCNT-1")
        assert sess["dsid"] == "ADSID1" and got["url"].endswith("/vc")
        # 5) 2FA dien thoai: GET /auth -> PUT sms -> POST code.
        state["mode"] = "2fa-phone"
        try:
            sign_in("test@icloud.com", pw, {})
            raise AssertionError("doi 2FA phone ma khong raise")
        except Needs2FA as need:
            assert need.au == "secondaryAuth"
        _http_get = lambda url, headers: (200, json.dumps(
            {"trustedPhoneNumbers": [
                {"id": 1, "numberWithDialCode": "+84 900 000 000",
                 "pushMode": "sms"}]}).encode())
        seen = {}

        def _fake_json(method, url, headers, obj):
            seen[method + " " + url.split("/")[-1]] = obj
            return 200, {}

        _http_json = _fake_json
        state["mode"] = "ok"
        sess = verify_2fa("654321", "test@icloud.com", pw, _ANI)
        assert sess["dsid"] == "ADSID1", sess
        assert "PUT phone" in seen and "POST securitycode" in seen, seen
        assert seen["POST securitycode"]["securityCode"]["code"] \
            == "654321"
        # 6) is_free + phan loai loi.
        assert is_free({"type": "Company/Organization"}) is False
        assert is_free({"type": "Individual", "memberships": []}) is True
        assert is_free({"type": "Individual", "memberships": [
            {"name": "Free"}]}) is True
        assert is_free({"type": "Individual", "memberships": [
            {"name": "Developer Program"}]}) is False
        for ec, cls in ((-20101, WrongPassword), (-20970, WrongPassword),
                        (-22406, WrongPassword), (-80046, IdentityRefused),
                        (-23782, IdentityRefused), (-20209, Stop)):
            try:
                check({"Status": {"ec": ec}})
                raise AssertionError("ec %d ma khong loi" % ec)
            except cls:
                pass
        check({"Status": {"ec": 0}})
    finally:
        (_gsa_post, _fetch_bag, list_teams, _http_get, _http_json,
         _resync_headers) = old
        _PENDING.clear()
    print("sb_gsa self-test: SRP Apple + spd + token Xcode + 2FA "
          "(thiet bi/dien thoai) + phan loai loi OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
