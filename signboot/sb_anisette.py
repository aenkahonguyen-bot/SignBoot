# sb_anisette.py — SignBoot v12: header Anisette v3 cho GSA.
#
# Anisette la du lieu dinh danh may ma Apple doi khi dang nhap GSA.
# Mat khau Apple ID KHONG BAO GIO gui cho server anisette, chi gui
# cho Apple (gsa.apple.com / idmsa.apple.com).
# CHI dung server Mac-based (Apple chap nhan sau dot siet 10/2026):
#   mac-ani.jkcoxson.com, ani.iloader.app, new.ani.sidestore.io
# Server dung thu vien Android bi Apple tu choi voi -80045 / 503 / 401.
# CHUA test tren iPhone that: neu server doi dia chi/giao thuc, ham
# nay se bao loi that thay vi gia vo thanh cong.

import json
import os
import urllib.error
import urllib.request
import uuid

try:
    from .sb_common import (SignBootError, home_dir, load_json, log, ok,
                            save_json, warn)
except ImportError:  # chay doc lap khi test
    from sb_common import (SignBootError, home_dir, load_json, log, ok,
                           save_json, warn)

ANISSETTE_SERVERS = [
    "mac-ani.jkcoxson.com",
    "ani.iloader.app",
    "new.ani.sidestore.io",
]

_STATE_PATH = os.path.join(home_dir(), "anisette.json")


class AnisetteRejected(SignBootError):
    pass


def machine_id():
    """ID may co dinh cua ban — luu 1 lan, dung mai (0600)."""
    state = load_json(_STATE_PATH, {}) or {}
    if state.get("machine_id"):
        return state["machine_id"]
    mid = str(uuid.uuid4())
    state["machine_id"] = mid
    save_json(_STATE_PATH, state)
    return mid


def _headers_from_json(obj):
    """Loc dict header X-Apple-I-* tu phan hoi cua server anisette."""
    if isinstance(obj, dict) and isinstance(obj.get("headers"), dict):
        obj = obj["headers"]
    if isinstance(obj, dict) and "80045" in str(obj.get("error", "")):
        raise AnisetteRejected("Server anisette bi Apple tu choi (-80045)")
    if not isinstance(obj, dict):
        raise SignBootError("Server anisette tra ve sai dinh dang")
    fields = {k: v for k, v in obj.items()
              if isinstance(v, str)
              and (k.startswith("X-Apple-I-") or k == "X-Apple-I-TimeZone")}
    if "X-Apple-I-MD" not in fields:
        raise SignBootError("Server anisette khong tra X-Apple-I-MD")
    return fields


def _post_json(url, body, timeout=30):
    """POST JSON, tra (status, dict). Loi mang/HTTP -> SignBootError."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        raise SignBootError("HTTP %d tu %s" % (e.code, url))
    except Exception as e:
        raise SignBootError("Khong ket noi duoc %s: %s" % (url, e))


def _get_json(url, timeout=30):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        raise SignBootError("HTTP %d tu %s" % (e.code, url))
    except Exception as e:
        raise SignBootError("Khong ket noi duoc %s: %s" % (url, e))


def fetch_v3_http(host, timeout=30):
    url = "https://%s/v3/get_headers" % host
    status, obj = _post_json(url, {"identifier": machine_id()},
                             timeout=timeout)
    if status in (401, 503):
        raise AnisetteRejected(
            "Server %s tra HTTP %d (bi Apple tu choi)" % (host, status))
    if status != 200:
        raise SignBootError("Server %s tra HTTP %d" % (host, status))
    return _headers_from_json(obj)


def fetch_v1_http(host, timeout=30):
    url = "https://%s/anisette/headers?user_id=%s" % (host, machine_id())
    status, obj = _get_json(url, timeout=timeout)
    if status != 200:
        raise SignBootError("Server %s tra HTTP %d" % (host, status))
    return _headers_from_json(obj)


def get_headers(preferred=None):
    """Thu lan luot cac server Mac-based, tra dict header X-Apple-I-*."""
    hosts = []
    if preferred:
        hosts.append(preferred)
    hosts += [h for h in ANISSETTE_SERVERS if h not in hosts]
    last = SignBootError("Khong co server anisette")
    for host in hosts:
        for fetch in (fetch_v3_http, fetch_v1_http):
            try:
                fields = fetch(host)
                ok("Anisette OK • %s • MD:%s..."
                   % (host, fields["X-Apple-I-MD"][:12]))
                return fields
            except AnisetteRejected as e:
                last = e
                warn(str(e) + " -> doi server khac")
                break
            except Exception as e:
                last = e
                continue
    raise last


def _self_test():
    """Test offline: loc header, machine_id on dinh, loi -80045,
    server tu choi (mock _post_json/_get_json, khong ra mang that)."""
    # 1) Loc header dung dang.
    h = _headers_from_json(
        {"headers": {"X-Apple-I-MD": "QUJD", "X-Apple-I-MD-M": "eA==",
                     "X-Apple-I-TimeZone": "Asia/Ho_Chi_Minh",
                     "Content-Type": "application/json"}})
    assert h["X-Apple-I-MD"] == "QUJD" and "Content-Type" not in h, h
    # 2) Thieu X-Apple-I-MD -> loi ro.
    try:
        _headers_from_json({"X-Apple-I-MD-M": "eA=="})
        raise AssertionError("thieu X-Apple-I-MD ma khong loi")
    except SignBootError:
        pass
    # 3) Loi -80045 -> AnisetteRejected.
    try:
        _headers_from_json({"error": "80045"})
        raise AssertionError("loi -80045 ma khong bi tu choi")
    except AnisetteRejected:
        pass
    # 4) machine_id on dinh qua 2 lan goi.
    assert machine_id() == machine_id()
    # 5) get_headers doi het server khi tat ca loi (mock, offline).
    global fetch_v3_http, fetch_v1_http
    old_v3, old_v1 = fetch_v3_http, fetch_v1_http

    def _fail(*a, **k):
        raise SignBootError("mock: mang loi")

    fetch_v3_http = fetch_v1_http = _fail
    try:
        get_headers()
        raise AssertionError("tat ca server loi ma get_headers khong loi")
    except SignBootError:
        pass
    finally:
        fetch_v3_http, fetch_v1_http = old_v3, old_v1
    print("sb_anisette self-test: loc header + machine_id + doi server OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
