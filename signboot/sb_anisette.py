# sb_anisette.py — signboot: lay header Anisette v3 (giong SignDev v2).
# Anisette la du lieu dinh danh may ma Apple doi khi dang nhap GSA.
# CHU Y BAO MAT: mat khau Apple ID KHONG BAO GIO gui cho server anisette,
# chi gui cho Apple (gsa.apple.com / idmsa.apple.com).
# CHI dung server Mac-based (Apple chap nhan sau dot siet 10/2026):
#   mac-ani.jkcoxson.com, ani.iloader.app, new.ani.sidestore.io
# Server dung thu vien Android bi Apple tu choi voi -80045 / 503 / 401.
# CHUA TEST tren iPhone that: neu server doi dia chi/giao thuc, ham nay
# se bao loi that thay vi gia vo thanh cong.

import json
import uuid

from sb_common import ANISSETTE_SERVERS, SignBootError, http_json, load_json, log, ok, save_json, warn


class AnisetteRejected(SignBootError):
    pass


def machine_id():
    state = load_json("anisette.json", {}) or {}
    if state.get("machine_id"):
        return state["machine_id"]
    mid = str(uuid.uuid4())
    state["machine_id"] = mid
    save_json("anisette.json", state)
    return mid


def _headers_from_json(obj):
    if isinstance(obj, dict) and isinstance(obj.get("headers"), dict):
        obj = obj["headers"]
    if isinstance(obj, dict) and "80045" in str(obj.get("error", "")):
        raise AnisetteRejected("Server anisette bi Apple tu choi (-80045)")
    if not isinstance(obj, dict):
        raise SignBootError("Server anisette tra ve sai dinh dang")
    fields = {k: v for k, v in obj.items()
              if isinstance(v, str) and (k.startswith("X-Apple-I-") or k == "X-Apple-I-TimeZone")}
    if "X-Apple-I-MD" not in fields:
        raise SignBootError("Server anisette khong tra X-Apple-I-MD")
    return fields


def fetch_v3_http(host, timeout=30):
    url = "https://%s/v3/get_headers" % host
    status, obj = http_json(url, method="POST",
                            body={"identifier": machine_id()}, timeout=timeout)
    if status in (401, 503):
        raise AnisetteRejected("Server %s tra HTTP %d (bi Apple tu choi)" % (host, status))
    if status != 200:
        raise SignBootError("Server %s tra HTTP %d" % (host, status))
    return _headers_from_json(obj)


def fetch_v1_http(host, timeout=30):
    url = "https://%s/anisette/headers?user_id=%s" % (host, machine_id())
    status, obj = http_json(url, timeout=timeout)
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
                ok("Anisette OK • %s • MD:%s..." % (host, fields["X-Apple-I-MD"][:12]))
                return fields
            except AnisetteRejected as e:
                last = e
                warn(str(e) + " -> doi server khac")
                break
            except Exception as e:
                last = e
                continue
    raise last
