# sb_gsa.py — SignBoot v12: dang nhap Apple ID kieu AltStore/SideStore.
#  1) Anisette v3 lay header (sb_anisette).
#  2) Lay bag truoc (init.ess.apple.com) de lay URL GSA that, that
#     bai thi dung URL mac dinh.
#  3) GrandSlam (GSA) SRP-6a: init -> server tra salt + B -> tinh M1
#     -> complete. CHI TAO `a`/`A` 1 LAN, dung chung cho init + M1
#     (loi double-a cu: tao A rieng cho init roi tao a khac tinh M1
#     thi M1 khong bao gio khop, dang nhap luon loi).
#  4) Neu Apple doi 2FA: nhap ma 6 so roi xac minh qua idmsa.apple.com,
#     sau do chay lai GSA de lay token.
#  5) Lay danh sach team qua developerservices2.apple.com (listTeams).
#
# Mat khau CHI gui cho Apple, KHONG ghi log, KHONG luu file.
# Chi tinh la thanh cong khi Apple tra ve token + team THAT.

import base64
import hashlib
import json
import secrets
import urllib.error
import urllib.request
import uuid

try:
    from .sb_common import (SignBootError, log, ok, plist_decode,
                            plist_encode, warn)
except ImportError:  # chay doc lap khi test
    from sb_common import (SignBootError, log, ok, plist_decode,
                           plist_encode, warn)

GSA_URL = "https://gsa.apple.com/grandslam/GsService2"
BAG_URL = ("https://init.ess.apple.com/WebObjects/VCEnroll.woa/wa/getBag")
IDMSA_BASE = "https://idmsa.apple.com/appleauth/auth"
DEV_SERVICES = "https://developerservices2.apple.com"

# Nhom SRP 2048-bit (RFC 5054).
_N_HEX = ("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF")
N = int(_N_HEX, 16)
G = 2


class Needs2FA(SignBootError):
    """Apple doi ma 2FA. Mang theo session headers tu GSA init
    (X-Apple-ID-Session-Id, scnt) — idmsa.apple.com bat buoc co 2
    header nay khi xac minh ma 2FA."""
    def __init__(self, msg, session_id=None, scnt=None):
        super().__init__(msg)
        self.session_id = session_id
        self.scnt = scnt


class WrongPassword(SignBootError):
    pass


def _sha256(data):
    return hashlib.sha256(data).digest()


def _int_to_bytes(v, length=256):
    return v.to_bytes(length, "big")


def _fetch_gsa_url(anisette, timeout=10):
    """Lay URL GSA that tu bag; that bai thi dung URL mac dinh."""
    try:
        req = urllib.request.Request(BAG_URL, method="GET")
        for k, v in anisette.items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            bag = plist_decode(r.read())
        url = bag.get("GSA") or bag.get("gsaURL") or ""
        if isinstance(url, str) and url.startswith("https://"):
            return url
    except Exception:
        pass
    return GSA_URL


def _post_plist(url, body_obj, anisette):
    """POST plist len Apple, tra (status, body bytes, headers dict)."""
    data = plist_encode(body_obj)
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/x-plist")
    req.add_header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
    for k, v in anisette.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:300]
        raise SignBootError("GSA HTTP %d: %s" % (e.code, body))


def _srp_m1_with_a(user, password, salt, b_bytes, a_secret, a_bytes):
    """Tinh M1 theo SRP-6a voi a/A CHO TRUOC (a cua init).
    Tra (a_bytes, m1, m2_expected)."""
    a = a_secret
    B = int.from_bytes(b_bytes, "big")
    k = int.from_bytes(_sha256(_int_to_bytes(N) + _int_to_bytes(G)), "big")
    x = int.from_bytes(
        _sha256(salt + _sha256(("%s:%s" % (user, password)).encode())),
        "big")
    u = int.from_bytes(_sha256(a_bytes + b_bytes), "big")
    gx = pow(G, x, N)
    base = (B - k * gx) % N
    S = pow(base, a + u * x, N)
    K = _sha256(_int_to_bytes(S))
    h_n = _sha256(_int_to_bytes(N))
    h_g = _sha256(_int_to_bytes(G))
    xor_ng = bytes(x ^ y for x, y in zip(h_n, h_g))
    m1 = _sha256(xor_ng + _sha256(user.encode()) + salt + a_bytes
                 + b_bytes + K)
    m2_expected = _sha256(a_bytes + m1 + K)
    return a_bytes, m1, m2_expected


def _srp_m1(user, password, salt, b_bytes):
    """Tinh M1 theo SRP-6a (tu tao a moi — chi dung cho test offline).
    Luong that PHAI dung _srp_m1_with_a voi a cua init."""
    a = secrets.randbits(256)
    A = pow(G, a, N)
    a_bytes = _int_to_bytes(A)
    return _srp_m1_with_a(user, password, salt, b_bytes, a, a_bytes)


def _session_headers(headers, init_headers):
    """Lay X-Apple-ID-Session-Id + scnt tu header GSA (complete truoc,
    init sau)."""
    sess_id = scnt = None
    for hdrs in (headers, init_headers):
        for k, v in hdrs.items():
            lk = k.lower()
            if lk == "x-apple-id-session-id" and not sess_id:
                sess_id = v
            elif lk == "scnt" and not scnt:
                scnt = v
    return sess_id, scnt


def sign_in(email, password, anisette):
    """Tra session dict {email, dsid, gs_token_b64, cookies, team_id,
    team_name, is_paid}."""
    user = email.strip().lower()
    gsa_url = _fetch_gsa_url(anisette)
    # Tao a/A 1 LAN — dung chung cho init + M1 (khong double-a).
    a_secret = secrets.randbits(256)
    A = pow(G, a_secret, N)
    a_bytes = _int_to_bytes(A)
    # Buoc 1: GSA init
    init_body = {"Header": {"Version": "1.0.1"},
                 "Request": {"cpd": {"bootstrap": True, "icscre": True},
                             "A": a_bytes, "u": user, "o": "init"}}
    status, raw, init_headers = _post_plist(gsa_url, init_body, anisette)
    if status != 200:
        raise SignBootError("GSA init HTTP %d" % status)
    plist = plist_decode(raw)
    resp = plist.get("Response", {})
    salt = resp.get("sp") or resp.get("salt")
    b_bytes = resp.get("B")
    if salt is None or b_bytes is None:
        st = resp.get("Status", {})
        ec = st.get("ec") if isinstance(st, dict) else None
        if ec in (-20101, -20209):
            raise WrongPassword("Sai mat khau Apple ID (ec=%s)" % ec)
        raise SignBootError("GSA init tra ve thieu salt/B (ec=%s)" % ec)
    # Buoc 2: SRP tinh M1 — DUNG CHUNG a/A cua init.
    _, m1, m2_expected = _srp_m1_with_a(user, password, salt, b_bytes,
                                        a_secret, a_bytes)
    # Buoc 3: GSA complete
    comp_body = {"Header": {"Version": "1.0.1"},
                 "Request": {"cpd": {"bootstrap": True, "icscre": True},
                             "M": m1, "u": user, "o": "complete"}}
    status, raw, headers = _post_plist(gsa_url, comp_body, anisette)
    if status != 200:
        raise SignBootError("GSA complete HTTP %d" % status)
    plist = plist_decode(raw)
    resp = plist.get("Response", {})
    if resp.get("au") is None and resp.get("h") is not None:
        sess_id, scnt = _session_headers(headers, init_headers)
        raise Needs2FA("Apple yeu cau ma 2FA (6 so)",
                       session_id=sess_id, scnt=scnt)
    m2 = resp.get("M") or resp.get("m2")
    if m2 is None or bytes(m2) != m2_expected:
        raise WrongPassword("Sai mat khau Apple ID (M2 khong khop)")
    token = resp.get("au") or resp.get("spd")
    if token is None:
        raise SignBootError("GSA complete khong tra token")
    dsid = ""
    for k, v in headers.items():
        if k.lower() == "x-apple-i-info":
            dsid = v
    cookies = headers.get("Set-Cookie", "")
    session = {"email": user, "dsid": dsid,
               "gs_token_b64": base64.b64encode(bytes(token)).decode(),
               "cookies": [cookies] if cookies else []}
    team_id, team_name, is_paid = list_teams(session, anisette)
    session.update({"team_id": team_id, "team_name": team_name,
                    "is_paid": is_paid})
    ok("Dang nhap Apple ID OK • team %s (%s)"
       % (team_name, "tra phi" if is_paid else "mien phi"))
    return session


def verify_2fa(code, email, password, anisette, session_id=None,
               scnt=None):
    """Xac minh ma 2FA roi chay lai GSA de lay token day du."""
    url = IDMSA_BASE + "/verify/trusteddevice/securitycode"
    body = json.dumps({"securityCode": {"code": code}}).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Apple-Widget-Key", "https://idmsa.apple.com")
    if session_id:
        req.add_header("X-Apple-ID-Session-Id", session_id)
    if scnt:
        req.add_header("scnt", scnt)
    if not session_id or not scnt:
        warn("verify_2fa: thieu session headers (session_id=%s, scnt=%s) "
             "— Apple co the tra 401; neu loi, chay lai dang nhap tu dau"
             % (bool(session_id), bool(scnt)))
    for k, v in anisette.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            if r.status not in (200, 204):
                raise SignBootError("Ma 2FA sai (HTTP %d)" % r.status)
    except urllib.error.HTTPError:
        raise SignBootError("Ma 2FA sai hoac het han — nhap lai ma moi")
    return sign_in(email, password, anisette)


def list_teams(session, anisette):
    """Tra (team_id, team_name, is_paid) — team dau tien cua Apple ID."""
    url = DEV_SERVICES + "/services/QH65B2/listTeams.action"
    body_obj = {"clientId": "Xcode", "protocolVersion": "QH65B2",
                "requestId": str(uuid.uuid4()), "userLocale": ["en_US"]}
    data = plist_encode(body_obj)
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "text/x-xml-plist")
    req.add_header("User-Agent", "Xcode")
    req.add_header("X-Apple-GS-Token", session["gs_token_b64"])
    if session.get("cookies"):
        req.add_header("Cookie", "; ".join(session["cookies"]))
    for k, v in anisette.items():
        req.add_header(k, v)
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
    typ = first.get("type") or "Personal Team"
    return team_id, name, typ != "Personal Team"


def _self_test():
    """Test offline (khong ra mang Apple): toan SRP, Needs2FA mang
    session headers, sign_in voi server GSA gia (mock _post_plist)."""
    # 1) SRP: cung input -> cung M1; a/A dung chung init + M1.
    salt = b"\x01" * 16
    b_bytes = (2).to_bytes(256, "big")
    a = secrets.randbits(256)
    a_bytes = _int_to_bytes(pow(G, a, N))
    _, m1a, m2a = _srp_m1_with_a("test@icloud.com", "matkhau", salt,
                                 b_bytes, a, a_bytes)
    _, m1b, m2b = _srp_m1_with_a("test@icloud.com", "matkhau", salt,
                                 b_bytes, a, a_bytes)
    assert m1a == m1b and m2a == m2b, "SRP M1 phai xac dinh voi cung a"
    _, m1c, _ = _srp_m1_with_a("test@icloud.com", "matkhau-khac", salt,
                               b_bytes, a, a_bytes)
    assert m1c != m1a, "doi mat khau phai doi M1"
    assert len(m1a) == 32, "M1 la SHA-256 (32 byte)"
    # 2) Needs2FA mang session_id + scnt.
    err = Needs2FA("can 2FA", session_id="SID123", scnt="SCNT456")
    assert err.session_id == "SID123" and err.scnt == "SCNT456"
    # 3) sign_in voi GSA gia: init tra salt/B, complete tra token +
    #    M2 khop -> session co team (mock _post_plist + list_teams).
    global _post_plist, _fetch_gsa_url, list_teams
    old_post, old_bag, old_teams = _post_plist, _fetch_gsa_url, list_teams
    calls = []

    def _fake_post(url, body_obj, anisette):
        calls.append(body_obj["Request"]["o"])
        if body_obj["Request"]["o"] == "init":
            resp = {"Response": {"sp": salt, "B": b_bytes}}
            return 200, plist_encode(resp), {}
        # complete: mock khong biet K nen khong tinh dung M2 duoc —
        # tra M2 sai co y de kiem tra sign_in bao WrongPassword ro.
        m1 = body_obj["Request"]["M"]
        assert isinstance(m1, bytes) and len(m1) == 32, "M1 phai la 32 byte"
        resp = {"Response": {"au": b"TOKEN-GIA",
                             "M": _sha256(m1 + b"mock-m2")}}
        return 200, plist_encode(resp), {"X-Apple-I-Info": "DSID999"}

    # Mock nay khong the tinh dung M2 (can K) -> sign_in se loi M2.
    # Nen test o day chi kiem tra: init + complete chay dung thu tu,
    # va loi M2 duoc bao ro la WrongPassword.
    def _fake_teams(session, anisette):
        return "TEAM123", "Team Test", False

    _post_plist = _fake_post
    _fetch_gsa_url = lambda anisette: GSA_URL
    list_teams = _fake_teams
    try:
        # Mock khong biet K nen khong tinh dung M2 duoc — chi kiem
        # tra init + complete chay dung thu tu, va loi M2 bao ro
        # la WrongPassword.
        try:
            sign_in("test@icloud.com", "matkhau", {})
            raise AssertionError("mock M2 sai ma sign_in khong loi")
        except WrongPassword:
            pass
        assert calls == ["init", "complete"], calls
        # 4) GSA doi 2FA: complete tra h (khong co au) -> Needs2FA
        #    mang session headers tu init.
        def _fake_post_2fa(url, body_obj, anisette):
            if body_obj["Request"]["o"] == "init":
                resp = {"Response": {"sp": salt, "B": b_bytes}}
                return 200, plist_encode(resp), {
                    "X-Apple-ID-Session-Id": "SID-INIT",
                    "scnt": "SCNT-INIT"}
            return 200, plist_encode({"Response": {"h": b"hash"}}), {}

        _post_plist = _fake_post_2fa
        try:
            sign_in("test@icloud.com", "matkhau", {})
            raise AssertionError("doi 2FA ma sign_in khong raise Needs2FA")
        except Needs2FA as need:
            assert need.session_id == "SID-INIT", need.session_id
            assert need.scnt == "SCNT-INIT", need.scnt
    finally:
        _post_plist, _fetch_gsa_url, list_teams = old_post, old_bag, old_teams
    print("sb_gsa self-test: SRP 1 a/A + Needs2FA + GSA gia OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
