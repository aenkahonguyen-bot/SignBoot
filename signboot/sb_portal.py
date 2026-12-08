# sb_portal.py — SignBoot v12: developer portal
# (developerservices2.apple.com, QH65B2).
#
# Dang DUNG (theo siboot apple/portal.py + AltSign/AltKit, chi hoc
# PHUONG PHAP, code viet lai 100% cua SignDev):
#   POST https://developerservices2.apple.com/services/QH65B2/[ios/]<endpoint>.action?clientId=XABBG36SBA
#   body: XML plist {clientId: "XABBG36SBA", protocolVersion: "QH65B2",
#   requestId: <UUID IN HOA>, userLocale: ["en_US"], teamId: <team>, ...}
#   header: User-Agent Xcode, X-Apple-GS-Token, X-Apple-I-Identity-Id
#   (dsid), + header anisette. Tra ve: XML plist, resultCode != 0 la loi.
# Endpoint dung:
#   listTeams (khong co "ios/") — lay team (list_teams o sb_gsa)
#   listDevices / addDevice {deviceNumber, name}
#   listAllDevelopmentCerts / submitDevelopmentCSR {csrContent,
#     machineName, machineId}
#   listAppIds / addAppId {identifier, name}
#   downloadTeamProvisioningProfile {appIdId} -> provisioningProfile.encodedProfile
# Luong: dang ky UDID -> xin chung chi Development (CSR) -> tao App ID ->
# tai team provisioning profile Development cho com.hoang.signdev.
# CHUA test tren Apple that — chi test offline (parse/ghi). Chi tinh la
# thanh cong khi Apple tra ve certificate/profile THAT.

import plistlib
import urllib.error
import urllib.request
import uuid

try:
    from .sb_common import SignBootError, ok
except ImportError:  # chay doc lap khi test
    from sb_common import SignBootError, ok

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


def _http_raw(url, body, headers, timeout=30):
    """POST bytes, tra (status, raw bytes). Loi mang -> SignBootError."""
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        raise SignBootError("Portal HTTP %d tu %s" % (e.code, url))
    except Exception as e:
        raise SignBootError("Khong ket noi duoc %s: %s" % (url, e))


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
    status, raw = _http_raw(url, data, _headers(session, anisette))
    try:
        obj = plistlib.loads(raw)
    except Exception:
        raise SignBootError(
            "Portal %s tra ve khong phai plist (HTTP %d): %s"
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


def _norm_udid(u):
    return u.replace("-", "").lower()


def register_device(session, anisette, udid):
    """Dang ky UDID (neu co roi thi dung lai), tra device_id."""
    team = session["team_id"]
    for d in _list(_call(session, anisette, "listDevices", team),
                   "devices"):
        if _norm_udid(_s(d, "deviceNumber")) == _norm_udid(udid):
            ok("May da dang ky UDID tu truoc")
            return _s(d, "deviceId")
    _call(session, anisette, "addDevice", team,
          {"deviceNumber": udid, "name": "iPhone"})
    ok("Da dang ky UDID %s..." % udid[:8])
    return device_id(session, anisette, udid)


def device_id(session, anisette, udid):
    team = session["team_id"]
    for d in _list(_call(session, anisette, "listDevices", team),
                   "devices"):
        if _norm_udid(_s(d, "deviceNumber")) == _norm_udid(udid):
            return _s(d, "deviceId")
    raise SignBootError("Khong tim thay deviceId cho UDID nay "
                        "(chua dang ky?)")


def request_certificate(session, anisette, csr_pem):
    """Xin chung chi Development. Tra (cert_id, cert_der, expiration).
    Neu team da co chung chi tu CSR nay thi dung lai (khong tao moi)."""
    team = session["team_id"]
    machine_id = str(uuid.uuid4()).upper()
    submitted = _call(session, anisette, "submitDevelopmentCSR", team,
                      {"csrContent": csr_pem, "machineName": "signboot",
                       "machineId": machine_id})
    req = submitted.get("certRequest") if isinstance(
        submitted.get("certRequest"), dict) else {}
    request_id = _s(req, "certRequestId")
    # Chung chi moi co the chua hien trong list ngay — doc lai list.
    certs = _list(_call(session, anisette, "listAllDevelopmentCerts",
                        team), "certificates")
    for c in certs:
        content = c.get("certContent")
        if isinstance(content, bytes) and content:
            cert_id = _s(c, "certificateId") or request_id
            if request_id and cert_id == request_id:
                ok("Da co chung chi Development • id %s" % cert_id)
                return cert_id, content, c.get("expirationDate")
    raise SignBootError(
        "Apple da nhan CSR nhung chua liet ke chung chi — thu lai sau "
        "1 phut (co the team da het cho chung chi: toi da 2-3 chung "
        "chi mien phi)")


def ensure_app_id(session, anisette, identifier, name):
    """Tao App ID neu chua co, tra appIdId."""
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
    """Tai team provisioning profile Development cho bundle ID.
    Tra bytes cua profile (file .mobileprovision)."""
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
    ok("Da co provisioning profile Development (het han sau 7 ngay)")
    return bytes(encoded)


def _self_test():
    """Test offline voi portal gia (mock _http_raw): dang ky UDID,
    xin cert, tao App ID, tai profile — khong ra mang Apple that."""
    global _http_raw
    old_http = _http_raw
    seen = []

    def _fake_http(url, body, headers, timeout=30):
        seen.append(url.split("/")[-1].split(".")[0])
        req = plistlib.loads(body)
        assert req.get("clientId") == CLIENT_ID, req
        assert req.get("protocolVersion") == "QH65B2", req
        assert req.get("requestId") == req["requestId"].upper(), req
        if "listDevices" in url:
            if seen.count("listDevices") == 1:
                return 200, plistlib.dumps({"resultCode": 0,
                                            "devices": []},
                                           fmt=plistlib.FMT_XML)
            return 200, plistlib.dumps(
                {"resultCode": 0, "devices": [
                    {"deviceId": "DEV-1",
                     "deviceNumber": "AABBCCDD" * 5}]},
                fmt=plistlib.FMT_XML)
        if "addDevice" in url:
            return 200, plistlib.dumps({"resultCode": 0},
                                       fmt=plistlib.FMT_XML)
        if "submitDevelopmentCSR" in url:
            return 200, plistlib.dumps(
                {"resultCode": 0,
                 "certRequest": {"certRequestId": "CERT-9"}},
                fmt=plistlib.FMT_XML)
        if "listAllDevelopmentCerts" in url:
            return 200, plistlib.dumps(
                {"resultCode": 0, "certificates": [
                    {"certificateId": "CERT-9",
                     "certContent": b"\x30\x03\x02\x01\x05",
                     "expirationDate": "2026-12-15"}]},
                fmt=plistlib.FMT_XML)
        if "listAppIds" in url:
            return 200, plistlib.dumps({"resultCode": 0, "appIds": []},
                                       fmt=plistlib.FMT_XML)
        if "addAppId" in url:
            return 200, plistlib.dumps(
                {"resultCode": 0, "appId": {"appIdId": "APP-7"}},
                fmt=plistlib.FMT_XML)
        if "downloadTeamProvisioningProfile" in url:
            return 200, plistlib.dumps(
                {"resultCode": 0, "provisioningProfile": {
                    "encodedProfile": b"FAKE-PROFILE"}},
                fmt=plistlib.FMT_XML)
        raise AssertionError("endpoint khong biet: %s" % url)

    session = {"team_id": "TEAM123", "gs_token_b64": "R1NUb2tlbg==",
               "dsid": "DSID999", "cookies": []}
    _http_raw = _fake_http
    try:
        did = register_device(session, {}, "AABBCCDD" * 5)
        assert did == "DEV-1", did
        cert_id, der, exp = request_certificate(
            session, {}, "-----BEGIN CERTIFICATE REQUEST-----\nX\n"
                         "-----END CERTIFICATE REQUEST-----\n")
        assert cert_id == "CERT-9" and der == b"\x30\x03\x02\x01\x05", \
            (cert_id, der)
        assert exp == "2026-12-15", exp
        prov = create_profile(session, {}, "com.hoang.signdev",
                              cert_id, did)
        assert prov == b"FAKE-PROFILE", prov
        # resultCode != 0 -> loi ro.
        def _fake_err(url, body, headers, timeout=30):
            return 200, plistlib.dumps(
                {"resultCode": 9000, "userString": "het cho cert"},
                fmt=plistlib.FMT_XML)

        _http_raw = _fake_err
        try:
            register_device(session, {}, "AABBCCDD" * 5)
            raise AssertionError("resultCode 9000 ma khong loi")
        except SignBootError as e:
            assert "9000" in str(e), str(e)
    finally:
        _http_raw = old_http
    print("sb_portal self-test: UDID + cert + App ID + profile (gia) OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
