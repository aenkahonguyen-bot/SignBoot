# sb_portal.py — signboot: developer portal v1 (developerservices2.apple.com).
# Luong: dang ky UDID -> xin chung chi Development (CSR) -> tao App ID
# -> tao provisioning profile Development cho com.hoang.signdev.
# Endpoint + ten truong theo SignDev v2 / AltKit — CHUA test tren iPhone that.
# Chi tinh la thanh cong khi Apple tra ve certificate/profile THAT.

import base64
import json

from sb_common import SignBootError, http_json, ok

DEV = "https://developerservices2.apple.com"


def _headers(session, anisette):
    h = {"Accept": "application/json", "User-Agent": "Xcode",
         "X-Apple-GS-Token": session["gs_token_b64"]}
    if session.get("cookies"):
        h["Cookie"] = "; ".join(session["cookies"])
    h.update(anisette)
    return h


def _req(session, anisette, method, path, body=None):
    return http_json(DEV + path, method=method, body=body,
                     headers=_headers(session, anisette))


def register_device(session, anisette, udid):
    status, obj = _req(session, anisette, "GET", "/services/v1/devices")
    items = obj.get("data") or []
    for it in items:
        if str(it.get("udid", "")).upper() == udid.upper():
            ok("May da dang ky UDID tu truoc")
            return it.get("deviceId")
    status, obj = _req(session, anisette, "POST", "/services/v1/devices",
                       {"name": "iPhone", "platform": "IOS", "udid": udid})
    if status not in range(200, 300):
        raise SignBootError("Dang ky UDID that bai (HTTP %d)" % status)
    data = obj.get("data") or {}
    ok("Da dang ky UDID %s..." % udid[:8])
    return data.get("deviceId")


def request_certificate(session, anisette, csr_pem):
    status, obj = _req(session, anisette, "POST", "/services/v1/certificates",
                       {"certificateType": "DEVELOPMENT", "csrContent": csr_pem})
    if status not in range(200, 300):
        raise SignBootError("Xin chung chi that bai (HTTP %d)" % status)
    data = obj.get("data") or {}
    cert_id = data.get("certificateId")
    content = data.get("certificateContent")
    if not cert_id or not content:
        raise SignBootError("Apple khong tra chung chi (thieu certificateId/content)")
    cert_der = base64.b64decode(content)
    ok("Da co chung chi Development • id %s" % cert_id)
    return cert_id, cert_der, data.get("expirationDate")


def ensure_app_id(session, anisette, identifier, name):
    status, obj = _req(session, anisette, "GET", "/services/v1/appIds")
    for it in obj.get("data") or []:
        if it.get("identifier") == identifier:
            ok("App ID da co tu truoc")
            return it.get("appIdId")
    status, obj = _req(session, anisette, "POST", "/services/v1/appIds",
                       {"name": name, "identifier": identifier, "type": "EXPLICIT"})
    if status not in range(200, 300):
        raise SignBootError("Tao App ID that bai (HTTP %d)" % status)
    app_id = (obj.get("data") or {}).get("appIdId")
    if not app_id:
        raise SignBootError("Apple khong tra appIdId")
    ok("Da tao App ID %s" % identifier)
    return app_id


def device_id(session, anisette, udid):
    status, obj = _req(session, anisette, "GET", "/services/v1/devices")
    for it in obj.get("data") or []:
        if str(it.get("udid", "")).upper() == udid.upper():
            return it.get("deviceId")
    raise SignBootError("Khong tim thay deviceId cho UDID nay (chua dang ky?)")


def create_profile(session, anisette, bundle_id, cert_id, device_id_value):
    team_id = session["team_id"]
    identifier = "%s.%s" % (team_id, bundle_id)
    app_id = ensure_app_id(session, anisette, identifier, bundle_id)
    status, obj = _req(session, anisette, "POST", "/services/v1/provisioningProfiles",
                       {"name": "SignDev %s" % bundle_id, "appIdId": app_id,
                        "certificateIds": [cert_id], "deviceIds": [device_id_value],
                        "provisioningProfileType": "IOS_APP_DEVELOPMENT"})
    if status not in range(200, 300):
        raise SignBootError("Tao profile that bai (HTTP %d)" % status)
    data = obj.get("data") or {}
    encoded = data.get("encodedProfile")
    if not encoded:
        raise SignBootError("Apple khong tra encodedProfile")
    prov = base64.b64decode(encoded)
    ok("Da co provisioning profile Development (het han sau 7 ngay)")
    return prov
