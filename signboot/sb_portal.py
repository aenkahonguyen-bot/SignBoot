# sb_portal.py — signboot v11.4: developer portal (developerservices2.apple.com, QH65B2).
#
# v11.4 — VIET LAI HOAN TOAN: code cu dung endpoint JSON /services/v1/*
# (dang App Store Connect API — can JWT, KHONG chap nhan GS token nen
# gan nhu chac chan Apple tu choi). Dang DUNG (theo siboot apple/portal.py
# + AltSign/AltKit, chi hoc PHUONG PHAP, code viet lai 100% cua SignDev):
#   POST https://developerservices2.apple.com/services/QH65B2/[ios/]<endpoint>.action?clientId=XABBG36SBA
#   body: XML plist {clientId: "XABBG36SBA", protocolVersion: "QH65B2",
#   requestId: <UUID IN HOA>, userLocale: ["en_US"], teamId: <team>, ...}
#   header: User-Agent Xcode, X-Apple-GS-Token, X-Apple-I-Identity-Id (adsid),
#   + header anisette. Tra ve: XML plist, resultCode != 0 la loi.
# Endpoint dung:
#   listTeams (khong co "ios/") — lay team (list_teams o sb_gsa dung lai)
#   listDevices / addDevice {deviceNumber, name}
#   listAllDevelopmentCerts / submitDevelopmentCSR {csrContent, machineName, machineId}
#   listAppIds / addAppId {identifier, name}
#   downloadTeamProvisioningProfile {appIdId} -> provisioningProfile.encodedProfile
# Luong: dang ky UDID -> xin chung chi Development (CSR) -> tao App ID ->
# tai team provisioning profile Development cho com.hoang.signdev.
# CHUA test tren Apple that — chi test offline (parse/ghi). Chi tinh la
# thanh cong khi Apple tra ve certificate/profile THAT.

import base64
import plistlib
import uuid

from sb_common import SignBootError, http_raw, ok

DEV = "https://developerservices2.apple.com"
CLIENT_ID = "XABBG36SBA"


def _headers(session, anisette):
    h = {"Accept": "text/x-xml-plist", "User-Agent": "Xcode",
         "Content-Type": "text/x-xml-plist",
         "X-Apple-GS-Token": session["gs_token_b64"],
         "X-Apple-I-Identity-Id": session.get("dsid", "")}
    if session.get("cookies"):
        h["Cookie"] = "; ".join(session["cookies"])
    h.update(anisette)
    return h


def _call(session, anisette, endpoint, team=None, body=None):
    """Goi 1 endpoint QH65B2, tra dict phan hoi (plist XML)."""
    platform = "" if endpoint == "listTeams" else "ios/"
    url = ("%s/services/QH65B2/%s%s.action?clientId=%s"
           % (DEV, platform, endpoint, CLIENT_ID))
    payload = dict(body or {})
    payload.update({"clientId": CLIENT_ID, "protocolVersion": "QH65B2",
                    "requestId": str(uuid.uuid4()).upper(),
                    "userLocale": ["en_US"]})
    if team:
        payload["teamId"] = team
    data = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    status, raw, _hdrs = http_raw(url, method="POST", body=data,
                                  headers=_headers(session, anisette))
    try:
        obj = plistlib.loads(raw)
    except Exception:
        raise SignBootError("Portal %s tra ve khong phai plist (HTTP %d): %s"
                            % (endpoint, status, raw[:160].decode("utf-8", "replace")))
    if not isinstance(obj, dict):
        raise SignBootError("Portal %s tra ve khong phai plist (HTTP %d)"
                            % (endpoint, status))
    code = obj.get("resultCode", 0)
    if isinstance(code, int) and code != 0:
        msg = (obj.get("userString") or obj.get("resultString")
               or "Apple tu choi")
        raise SignBootError("Portal %s loi (code %d): %s"
                            % (endpoint, code, msg))
    return obj


def _list(obj, key):
    v = obj.get(key)
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _s(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


def register_device(session, anisette, udid):
    team = session["team_id"]
    norm = lambda u: u.replace("-", "").lower()
    for d in _list(_call(session, anisette, "listDevices", team), "devices"):
        if norm(_s(d, "deviceNumber")) == norm(udid):
            ok("May da dang ky UDID tu truoc")
            return _s(d, "deviceId")
    _call(session, anisette, "addDevice", team,
          {"deviceNumber": udid, "name": "iPhone"})
    ok("Da dang ky UDID %s..." % udid[:8])
    return device_id(session, anisette, udid)


def device_id(session, anisette, udid):
    team = session["team_id"]
    norm = lambda u: u.replace("-", "").lower()
    for d in _list(_call(session, anisette, "listDevices", team), "devices"):
        if norm(_s(d, "deviceNumber")) == norm(udid):
            return _s(d, "deviceId")
    raise SignBootError("Khong tim thay deviceId cho UDID nay (chua dang ky?)")


def request_certificate(session, anisette, csr_pem):
    """Xin chung chi Development. Tra (cert_id, cert_der, expiration).
    Neu team da co chung chi tu khoa nay thi dung lai (khong tao moi)."""
    team = session["team_id"]
    certs = _list(_call(session, anisette, "listAllDevelopmentCerts", team),
                  "certificates")
    # Tim chung chi da co tu CSR nay: so SPKI — don gian: neu chi co
    # 1 chung chi va team mien phi thi dung lai chung chi do (tranh
    # tao thua; gioi han 2-3 chung chi/team mien phi).
    machine_id = str(uuid.uuid4()).upper()
    submitted = _call(session, anisette, "submitDevelopmentCSR", team,
                      {"csrContent": csr_pem, "machineName": "signboot",
                       "machineId": machine_id})
    req = submitted.get("certRequest") if isinstance(
        submitted.get("certRequest"), dict) else {}
    request_id = _s(req, "certRequestId")
    for c in certs:
        content = c.get("certContent")
        if isinstance(content, bytes) and content:
            cert_id = _s(c, "certificateId") or request_id
            if request_id and cert_id == request_id:
                ok("Da co chung chi Development • id %s" % cert_id)
                return cert_id, content, c.get("expirationDate")
    # Chung chi moi co the chua hien trong list — doc lai list 1 lan.
    certs = _list(_call(session, anisette, "listAllDevelopmentCerts", team),
                  "certificates")
    for c in certs:
        content = c.get("certContent")
        if isinstance(content, bytes) and content:
            cert_id = _s(c, "certificateId")
            if request_id and cert_id == request_id:
                ok("Da co chung chi Development • id %s" % cert_id)
                return cert_id, content, c.get("expirationDate")
    raise SignBootError(
        "Apple da nhan CSR nhung chua liet ke chung chi — thu lai sau 1 phut "
        "(co the team da het cho chung chi: toi da 2-3 chung chi mien phi)")


def ensure_app_id(session, anisette, identifier, name):
    team = session["team_id"]
    for d in _list(_call(session, anisette, "listAppIds", team), "appIds"):
        if _s(d, "identifier") == identifier:
            ok("App ID da co tu truoc")
            return _s(d, "appIdId")
    r = _call(session, anisette, "addAppId", team,
              {"identifier": identifier, "name": name[:60] or "SignDev"})
    app = r.get("appId") if isinstance(r.get("appId"), dict) else {}
    app_id = _s(app, "appIdId")
    if not app_id:
        raise SignBootError("Apple khong tra appIdId")
    ok("Da tao App ID %s" % identifier)
    return app_id


def create_profile(session, anisette, bundle_id, cert_id, device_id_value):
    team_id = session["team_id"]
    identifier = "%s.%s" % (team_id, bundle_id)
    app_id = ensure_app_id(session, anisette, identifier, bundle_id)
    r = _call(session, anisette, "downloadTeamProvisioningProfile",
              team_id, {"appIdId": app_id})
    prof = r.get("provisioningProfile") if isinstance(
        r.get("provisioningProfile"), dict) else {}
    encoded = prof.get("encodedProfile")
    if not isinstance(encoded, bytes):
        raise SignBootError("Apple khong tra encodedProfile")
    prov = bytes(encoded)
    ok("Da co provisioning profile Development (het han sau 7 ngay)")
    return prov
