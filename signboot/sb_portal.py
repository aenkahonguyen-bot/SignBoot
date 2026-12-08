# sb_portal.py — SignBoot v12.2: developer portal
# (developerservices2.apple.com, QH65B2).
#
# Phuong phap theo siboot apple/portal.py (chi hoc phuong phap, code
# viet lai): POST .../services/QH65B2/[ios/]<endpoint>.action
# ?clientId=XABBG36SBA, body XML plist {clientId: "XABBG36SBA",
# protocolVersion: "QH65B2", requestId: <UUID IN HOA>, userLocale:
# ["en_US"], teamId: <team>, ...}; header: base GSA + cap anisette +
# X-Apple-GS-Token (token Xcode THAT) + X-Apple-I-Identity-Id (dsid).
# App ID dung bundle id TRAN (khong ghep team_id. + bundle_id).
# Chung chi: liet ke truoc, DUNG LAI cert khop SPKI cua khoa local;
# het cho (7460) thi bao ro, khong tu thu hoai.
# Luong: dang ky UDID -> xin chung chi Development (CSR) -> tao App
# ID -> tai team provisioning profile Development cho bundle ID.
# CHUA test tren Apple that — chi test offline (mock HTTP).

import plistlib
import subprocess
import urllib.error
import urllib.request
import uuid

try:
    from .sb_common import STATE, SignBootError, ok
except ImportError:  # chay doc lap khi test
    from sb_common import STATE, SignBootError, ok

try:
    from .sb_cert import KEY_PATH
except ImportError:
    try:
        from sb_cert import KEY_PATH
    except ImportError:
        KEY_PATH = ""

DEV = "https://developerservices2.apple.com"
CLIENT_ID = "XABBG36SBA"
MACHINE_NAME = "signboot"
CERTS_FULL = 7460  # submitDevelopmentCSR: team het cho chung chi
FREE_APP_IDS = 10  # App ID toi da cua team mien phi (het han sau 7 ngay)
CLIENT_INFO = ("<MacBookPro18,3> <Mac OS X;26.6;25F84> "
               "<com.apple.AuthKit/1 (com.apple.akd/1.0)>")
USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
XCODE_VERSION = "14.2 (14C18)"
APP_ID = "com.apple.gs.xcode.auth"


class PortalError(SignBootError):
    """Loi portal, mang theo ma Apple (vd 7460 = het cho cert)."""
    def __init__(self, message, code=0):
        super().__init__(message)
        self.message, self.code = message, code

    def __str__(self):
        return self.message if self.code == 0 else \
            "%s (Apple code %d)" % (self.message, self.code)


def _headers(session, anisette):
    """Header portal: base GSA + cap anisette + token Xcode + dsid."""
    h = {"Accept": "text/x-xml-plist",
         "Content-Type": "text/x-xml-plist",
         "X-Mme-Client-Info": CLIENT_INFO, "User-Agent": USER_AGENT,
         "X-Xcode-Version": XCODE_VERSION,
         "X-Apple-App-Info": APP_ID,
         "X-Apple-GS-Token": session["gs_token_b64"],
         "X-Apple-I-Identity-Id": session.get("dsid", "")}
    for k in ("X-Mme-Device-Id", "X-Apple-I-MD", "X-Apple-I-MD-M"):
        if anisette.get(k):
            h[k] = anisette[k]
    if session.get("cookies"):
        h["Cookie"] = "; ".join(session["cookies"])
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
        if code == CERTS_FULL:
            raise PortalError(
                "Team het cho chung chi Development (7460): hay thu "
                "hoi chung chi cu khong dung nua trong Xcode hoac "
                "developer.apple.com roi chay lai", code)
        raise PortalError("Portal %s loi: %s" % (endpoint, msg), code)
    return obj


def _list(obj, key):
    v = obj.get(key)
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _s(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


def _norm_udid(u):
    return u.replace("-", "").lower()


def is_free(team):
    """Team mien phi theo AltSign (giong sb_gsa.is_free)."""
    if _s(team, "type") in ("Company/Organization", "In-House"):
        return False
    names = [_s(m, "name").lower() for m in _list(team, "memberships")]
    return not names or (len(names) == 1 and "free" in names[0])


def clean_name(name):
    """Ten App ID: Apple chi chap chu cai, chu so va khoang trang."""
    cleaned = "".join(c if (c.isascii() and c.isalnum()) or c == " "
                      else " " for c in name)
    trimmed = " ".join(cleaned.split())
    return trimmed[:60] if trimmed else "SignDev App"


def _device_name(session):
    """Ten may that de dang ky UDID: session > STATE (lockdown
    GetValue) > 'iPhone' (chi khi khong biet ten that)."""
    if session.get("device_name"):
        return session["device_name"]
    try:
        name = (STATE.device_info or {}).get("DeviceName")
    except Exception:
        name = None
    return name or "iPhone"


def register_device(session, anisette, udid, device_name=None):
    """Dang ky UDID (neu co roi thi dung lai), tra device_id."""
    team = session["team_id"]
    for d in _list(_call(session, anisette, "listDevices", team),
                   "devices"):
        if _norm_udid(_s(d, "deviceNumber")) == _norm_udid(udid):
            ok("May da dang ky UDID tu truoc")
            return _s(d, "deviceId")
    name = device_name or _device_name(session)
    _call(session, anisette, "addDevice", team,
          {"deviceNumber": udid, "name": name})
    ok("Da dang ky UDID %s (%s)..." % (udid[:8], name))
    return device_id(session, anisette, udid)


def device_id(session, anisette, udid):
    team = session["team_id"]
    for d in _list(_call(session, anisette, "listDevices", team),
                   "devices"):
        if _norm_udid(_s(d, "deviceNumber")) == _norm_udid(udid):
            return _s(d, "deviceId")
    raise SignBootError("Khong tim thay deviceId cho UDID nay "
                        "(chua dang ky?)")


# ---------- SPKI: khop chung chi voi khoa local ----------
def _local_spki():
    """SPKI DER cua khoa rieng local (KEY_PATH); None neu khong co
    khoa hoac khong doc duoc."""
    if not KEY_PATH:
        return None
    try:
        from cryptography.hazmat.primitives import serialization
        with open(KEY_PATH, "rb") as f:
            key = serialization.load_pem_private_key(f.read(),
                                                     password=None)
        return key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:
        pass
    try:
        r = subprocess.run(["openssl", "pkey", "-in", KEY_PATH,
                            "-pubout", "-outform", "DER"],
                           capture_output=True, timeout=30)
        return r.stdout if r.returncode == 0 and r.stdout else None
    except Exception:
        return None


def _spki_of_cert(cert_der):
    """SPKI DER trich tu chung chi DER; None neu khong doc duoc."""
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(cert_der)
        from cryptography.hazmat.primitives import serialization
        return cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:
        pass
    try:
        r = subprocess.run(["openssl", "x509", "-inform", "DER",
                            "-pubkey", "-outform", "DER"],
                           input=cert_der, capture_output=True,
                           timeout=30)
        return r.stdout if r.returncode == 0 and r.stdout else None
    except Exception:
        return None


def _certs(session, anisette, team):
    return _list(_call(session, anisette, "listAllDevelopmentCerts",
                       team), "certificates")


def _cert_match(certs, spki, request_id=""):
    """Cert trong list khop SPKI khoa local (uu tien) hoac request_id."""
    for c in certs:
        content = c.get("certContent")
        if not isinstance(content, bytes) or not content:
            continue
        cert_id = _s(c, "certificateId")
        if request_id and cert_id == request_id:
            return cert_id, content, c.get("expirationDate")
        if spki and _spki_of_cert(content) == spki:
            return cert_id, content, c.get("expirationDate")
    return None


def request_certificate(session, anisette, csr_pem):
    """Xin chung chi Development. Tra (cert_id, cert_der, expiration).
    LIET KE TRUOC: neu team da co cert tu khoa local thi dung lai,
    khong tao moi (tao moi khi het cho se loi 7460)."""
    team = session["team_id"]
    spki = _local_spki()
    hit = _cert_match(_certs(session, anisette, team), spki)
    if hit:
        ok("Da co chung chi Development tu khoa nay • id %s" % hit[0])
        return hit
    machine_id = str(uuid.uuid4()).upper()
    submitted = _call(session, anisette, "submitDevelopmentCSR", team,
                      {"csrContent": csr_pem, "machineName": MACHINE_NAME,
                       "machineId": machine_id})
    req = submitted.get("certRequest") if isinstance(
        submitted.get("certRequest"), dict) else {}
    request_id = _s(req, "certRequestId")
    # Chung chi moi co the chua hien trong list ngay — doc lai list.
    hit = _cert_match(_certs(session, anisette, team), spki, request_id)
    if hit:
        ok("Da co chung chi Development • id %s" % hit[0])
        return hit
    raise SignBootError(
        "Apple da nhan CSR nhung chua liet ke chung chi — thu lai sau "
        "1 phut (co the team da het cho chung chi: toi da 2-3 chung "
        "chi mien phi)")


def ensure_app_id(session, anisette, identifier, name):
    """Tao App ID neu chua co, tra appIdId. Team mien phi toi da
    FREE_APP_IDS (10) App ID — het thi bao ro truoc khi goi Apple."""
    team = session["team_id"]
    app_ids = _list(_call(session, anisette, "listAppIds", team),
                    "appIds")
    for d in app_ids:
        if _s(d, "identifier") == identifier:
            ok("App ID da co tu truoc")
            return _s(d, "appIdId")
    if session.get("is_paid") is False and len(app_ids) >= FREE_APP_IDS:
        raise PortalError(
            "Team mien phi da co du %d App ID — xoa bot App ID cu "
            "(het han sau 7 ngay) roi chay lai" % FREE_APP_IDS)
    r = _call(session, anisette, "addAppId", team,
              {"identifier": identifier, "name": clean_name(name)})
    app = r.get("appId") if isinstance(r.get("appId"), dict) else {}
    app_id = _s(app, "appIdId")
    if not app_id:
        raise SignBootError("Apple khong tra appIdId")
    ok("Da tao App ID %s" % identifier)
    return app_id


def create_profile(session, anisette, bundle_id, cert_id, device_id_value):
    """Tai team provisioning profile Development cho bundle ID.
    App ID dung bundle id TRAN — khong ghep team_id. Tra bytes cua
    profile (file .mobileprovision)."""
    team_id = session["team_id"]
    app_id = ensure_app_id(session, anisette, bundle_id, bundle_id)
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
    """Test offline voi portal gia (mock _http_raw + SPKI):
    dang ky UDID, dung lai cert khop SPKI, het cho 7460, tao App ID,
    tai profile — khong ra mang Apple that."""
    global _http_raw, _local_spki, _spki_of_cert
    old_http, old_local, old_cert_spki = \
        _http_raw, _local_spki, _spki_of_cert
    seen = []

    def _fake_http(url, body, headers, timeout=30):
        seen.append(url.split("/")[-1].split(".")[0])
        req = plistlib.loads(body)
        assert req.get("clientId") == CLIENT_ID, req
        assert req.get("protocolVersion") == "QH65B2", req
        assert req.get("requestId") == req["requestId"].upper(), req
        assert "clientId=XABBG36SBA" in url, url
        assert headers.get("X-Apple-GS-Token") == "XCODE-TOKEN-1", \
            headers
        assert headers.get("X-Apple-I-Identity-Id") == "DSID999", headers
        assert headers.get("X-Xcode-Version") == XCODE_VERSION, headers
        assert headers.get("X-Mme-Client-Info") == CLIENT_INFO, headers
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
            assert req.get("name") == "iPhone Cua Hoang", req
            return 200, plistlib.dumps({"resultCode": 0},
                                       fmt=plistlib.FMT_XML)
        if "submitDevelopmentCSR" in url:
            if _fake_http.mode == "full":
                return 200, plistlib.dumps(
                    {"resultCode": CERTS_FULL,
                     "userString": "het cho cert"},
                    fmt=plistlib.FMT_XML)
            return 200, plistlib.dumps(
                {"resultCode": 0,
                 "certRequest": {"certRequestId": "CERT-9"}},
                fmt=plistlib.FMT_XML)
        if "listAllDevelopmentCerts" in url:
            if _fake_http.mode == "reuse":
                return 200, plistlib.dumps(
                    {"resultCode": 0, "certificates": [
                        {"certificateId": "CERT-OLD",
                         "certContent": b"\x30\x03\x02\x01\x05",
                         "expirationDate": "2026-12-15"}]},
                    fmt=plistlib.FMT_XML)
            if seen.count("listAllDevelopmentCerts") == 1:
                return 200, plistlib.dumps(
                    {"resultCode": 0, "certificates": []},
                    fmt=plistlib.FMT_XML)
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
            # Bundle id TRAN — khong ghep team_id.
            assert req.get("identifier") == "com.hoang.signdev", req
            assert req.get("name") == "com hoang signdev", req
            return 200, plistlib.dumps(
                {"resultCode": 0, "appId": {"appIdId": "APP-7"}},
                fmt=plistlib.FMT_XML)
        if "downloadTeamProvisioningProfile" in url:
            return 200, plistlib.dumps(
                {"resultCode": 0, "provisioningProfile": {
                    "encodedProfile": b"FAKE-PROFILE"}},
                fmt=plistlib.FMT_XML)
        raise AssertionError("endpoint khong biet: %s" % url)

    _fake_http.mode = "ok"
    session = {"team_id": "TEAM123", "gs_token_b64": "XCODE-TOKEN-1",
               "dsid": "DSID999", "cookies": [],
               "device_name": "iPhone Cua Hoang", "is_paid": False}
    anisette = {"X-Apple-I-MD": "QUJD", "X-Apple-I-MD-M": "eA==",
                "X-Mme-Device-Id": "DEV-1"}
    _http_raw = _fake_http
    _local_spki = lambda: b"SPKI-KHAC"
    _spki_of_cert = lambda der: b"SPKI-CERT"
    try:
        did = register_device(session, anisette, "AABBCCDD" * 5)
        assert did == "DEV-1", did
        cert_id, der, exp = request_certificate(
            session, anisette, "-----BEGIN CERTIFICATE REQUEST-----\nX\n"
                               "-----END CERTIFICATE REQUEST-----\n")
        assert cert_id == "CERT-9" and der == b"\x30\x03\x02\x01\x05", \
            (cert_id, der)
        assert exp == "2026-12-15", exp
        prov = create_profile(session, anisette, "com.hoang.signdev",
                              cert_id, did)
        assert prov == b"FAKE-PROFILE", prov
        # Dung lai cert khop SPKI: khong goi submitDevelopmentCSR.
        _fake_http.mode = "reuse"
        _local_spki = lambda: b"SPKI-GIA"
        _spki_of_cert = lambda der: b"SPKI-GIA"
        calls_before = list(seen)
        cert_id, _der, _exp = request_certificate(session, anisette, "X")
        assert cert_id == "CERT-OLD", cert_id
        assert "submitDevelopmentCSR" not in \
            seen[len(calls_before):], seen
        # Het cho cert (7460) -> loi ro co ma 7460.
        _fake_http.mode = "full"
        _local_spki = lambda: b"SPKI-KHAC"
        try:
            request_certificate(session, anisette, "X")
            raise AssertionError("het cho 7460 ma khong loi")
        except PortalError as e:
            assert e.code == CERTS_FULL and "7460" in str(e), str(e)
        # clean_name + is_free.
        assert clean_name("SignDev! @# 2027") == "SignDev 2027"
        assert clean_name("!!!") == "SignDev App"
        assert is_free({"type": "Company/Organization"}) is False
        assert is_free({"type": "Individual", "memberships": []}) is True
        # resultCode != 0 -> loi ro.
        def _fake_err(url, body, headers, timeout=30):
            return 200, plistlib.dumps(
                {"resultCode": 9000, "userString": "het cho cert"},
                fmt=plistlib.FMT_XML)

        _http_raw = _fake_err
        try:
            register_device(session, anisette, "AABBCCDD" * 5)
            raise AssertionError("resultCode 9000 ma khong loi")
        except SignBootError as e:
            assert "9000" in str(e), str(e)
    finally:
        _http_raw, _local_spki, _spki_of_cert = \
            old_http, old_local, old_cert_spki
    print("sb_portal self-test: UDID + cert (SPKI/7460) + App ID tran "
          "+ profile (gia) OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
