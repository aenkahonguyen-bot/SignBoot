# sb_gsa.py — signboot: dang nhap Apple ID kieu AltStore/SideStore (AltKit).
#  1) Anisette v3 lay header (sb_anisette).
#  2) GrandSlam (GSA) SRP-6a: init -> server tra salt + B -> tinh M1 -> complete.
#  3) Neu Apple doi 2FA: nhap ma 6 so roi xac minh qua idmsa.apple.com,
#     sau do chay lai GSA de lay token.
#  4) Lay danh sach team qua developerservices2.apple.com (listTeams.action).
#
# Mat khau CHI gui cho Apple, KHONG ghi log, KHONG luu file (chi luu trong
# bien luc chay; neu user chon "luu" thi luu vao file rieng co quyen 0600).
# Ten truong plist/JSON theo AltKit — CHUA test tren iPhone that.
# Chi tinh la thanh cong khi Apple tra ve token + team THAT.

import hashlib
import json
import os
import secrets
import urllib.error
import urllib.request
import uuid

from sb_common import SignBootError, log, ok, plist_decode, plist_encode

GSA_URL = "https://gsa.apple.com/grandslam/GsService2"
IDMSA_BASE = "https://idmsa.apple.com/appleauth/auth"
DEV_SERVICES = "https://developerservices2.apple.com"

# Nhom SRP 2048-bit (RFC 5054) — giong het SignDev v2.
_N_HEX = ("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF")
N = int(_N_HEX, 16)
G = 2


class Needs2FA(SignBootError):
    """Apple doi ma 2FA. Mang theo session headers tu GSA init
    (X-Apple-ID-Session-Id, scnt) — idmsa.apple.com bat buoc co 2
    header nay khi xac minh ma 2FA (AltKit gui kem); v8.1 sua loi
    verify_2fa cu: gui ma ma khong kem session headers nen Apple
    co the tra 401."""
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


def _post_plist(url, body_obj, anisette):
    data = plist_encode(body_obj)
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/x-plist")
    for k, v in anisette.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        # v8.1: kem than body (chua ma loi ec cua Apple) thay vi chi
        # ma HTTP — sai mat khau / khoa tai khoan nam o day.
        body = e.read().decode("utf-8", "replace")[:300]
        raise SignBootError("GSA HTTP %d: %s" % (e.code, body))


def _srp_m1_with_a(user, password, salt, b_bytes, a_secret, a_bytes):
    """Tinh M1 theo SRP-6a voi a/A CHO TRUOC (a cua init). Tra (a_bytes, m1, m2_expected, s_key)."""
    a = a_secret
    B = int.from_bytes(b_bytes, "big")
    k = int.from_bytes(_sha256(_int_to_bytes(N) + _int_to_bytes(G)), "big")
    x = int.from_bytes(_sha256(salt + _sha256(("%s:%s" % (user, password)).encode())), "big")
    u = int.from_bytes(_sha256(a_bytes + b_bytes), "big")
    gx = pow(G, x, N)
    base = (B - k * gx) % N
    S = pow(base, a + u * x, N)
    s_bytes = _int_to_bytes(S)
    K = _sha256(s_bytes)
    h_n = _sha256(_int_to_bytes(N))
    h_g = _sha256(_int_to_bytes(G))
    xor_ng = bytes(x ^ y for x, y in zip(h_n, h_g))
    m1 = _sha256(xor_ng + _sha256(user.encode()) + salt + a_bytes + b_bytes + K)
    m2_expected = _sha256(a_bytes + m1 + K)
    return a_bytes, m1, m2_expected


def _srp_m1(user, password, salt, b_bytes):
    """Tinh M1 theo SRP-6a (tu tao a moi — chi dung cho test offline).
    Luong that PHAI dung _srp_m1_with_a voi a cua init."""
    a = secrets.randbits(256)
    A = pow(G, a, N)
    a_bytes = _int_to_bytes(A)
    return _srp_m1_with_a(user, password, salt, b_bytes, a, a_bytes)


def sign_in(email, password, anisette):
    """Tra session dict {email, dsid, gs_token_b64, cookies, team_id, team_name, is_paid}."""
    user = email.strip().lower()
    # v11.4 — SUA LOI NANG (double-a): code cu tao A RIENG cho init
    # (a_secret) roi _srp_m1 lai tao a KHAC de tinh M1 — server tinh B
    # tu A cua init, M1 tinh tu a khac thi khong bao gio khop, dang
    # nhap luon loi M2/sai mat khau. Gio: tao a 1 LAN, dung chung cho
    # init + M1.
    a_secret = secrets.randbits(256)
    A = pow(G, a_secret, N)
    a_bytes = _int_to_bytes(A)
    # Buoc 1: GSA init
    init_body = {"Header": {"Version": "1.0.1"},
                 "Request": {"cpd": {"bootstrap": True, "icscre": True},
                             "A": a_bytes, "u": user, "o": "init"}}
    status, raw, init_headers = _post_plist(GSA_URL, init_body, anisette)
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
    _, m1, m2_expected = _srp_m1_with_a(user, password, salt, b_bytes, a_secret, a_bytes)
    # Buoc 3: GSA complete
    comp_body = {"Header": {"Version": "1.0.1"},
                 "Request": {"cpd": {"bootstrap": True, "icscre": True},
                             "M": m1, "u": user, "o": "complete"}}
    status, raw, headers = _post_plist(GSA_URL, comp_body, anisette)
    if status != 200:
        raise SignBootError("GSA complete HTTP %d" % status)
    plist = plist_decode(raw)
    resp = plist.get("Response", {})
    if resp.get("au") is None and resp.get("h") is not None:
        # v8.1: lay session headers tu phan hoi GSA complete (va init
        # neu complete khong co) de verify_2fa gui kem.
        sess_id = scnt = None
        for hdrs in (headers, init_headers):
            for k, v in hdrs.items():
                lk = k.lower()
                if lk == "x-apple-id-session-id" and not sess_id:
                    sess_id = v
                elif lk == "scnt" and not scnt:
                    scnt = v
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
               "gs_token_b64": __import__("base64").b64encode(bytes(token)).decode(),
               "cookies": [cookies] if cookies else []}
    team_id, team_name, is_paid = list_teams(session, anisette)
    session.update({"team_id": team_id, "team_name": team_name, "is_paid": is_paid})
    ok("Dang nhap Apple ID OK • team %s (%s)" % (team_name, "tra phi" if is_paid else "mien phi"))
    return session


def verify_2fa(code, email, password, anisette, session_id=None, scnt=None):
    """Xac minh ma 2FA. session_id/scnt: lay tu Needs2FA (GSA init/
    complete) — idmsa bat buoc co 2 header nay; khong co thi van thu
    (Apple co the chap nhan nho cookie anisette) nhung ghi warn ro."""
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
        from sb_common import warn as _warn
        _warn("verify_2fa: thieu session headers (session_id=%s, scnt=%s) — "
              "Apple co the tra 401; neu loi, chay lai dang nhap tu dau"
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
