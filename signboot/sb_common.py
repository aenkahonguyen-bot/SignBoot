# sb_common.py — signboot: dung chung (log, cau hinh, HTTP, plist)
# signboot la tool RIENG cua SignDev, viet moi tu dau (Python stdlib only).
# KHONG dung code/file cua bat ky du an nao khac. Chi dung lai cac giao thuc cong khai
# da duoc dung trong SignDev v2 (Anisette v3, GSA SRP-6a, portal v1) va
# libimobiledevice (usbmux/lockdownd).
# Chay bang python3 co san trong a-Shell / a-Shell mini (native, co socket).
# Python 3.8+.

import getpass
import json
import os
import plistlib
import sys
import time
import urllib.error
import urllib.request

SIGNBOOT_VERSION = "6.3.0"
TARGET_BUNDLE_ID = "com.hoang.signdev"
TARGET_APP_NAME = "SignDev"

# Dia chi iPhone tu nhin thay qua LocalDevVPN (loopback).
# LocalDevVPN chi phan xa goi tin: noi toi 10.7.0.1:<cong> se toi
# chinh dich vu do cua iPhone, nhu the tu 1 may khac tren mang.
#   - 10.7.0.1:49152 = RPPairing (remotepairingd, wire protocol 26, XPC),
#     KHONG phai lockdownd — gui plist lockdownd vao day bi reset ngay
#     (loi v2: ConnectionResetError [Errno 54] o QueryType).
#   - 10.7.0.1:62078 = lockdownd (cong chuan, tra loi QueryType).
#   - usbmuxd (cong chuan 27015): o tren may tinh thi chay o 127.0.0.1:27015;
#     tren iPhone khong co usbmuxd chay san, nen v3 thu usbmuxd truoc,
#     khong duoc thi noi thang lockdownd 10.7.0.1:62078 (xem sb_pairing.py).
DEVICE_HOST = "10.7.0.1"
RPPAIRING_HOST = "10.7.0.1"
RPPAIRING_PORT = 49152          # RPPairing (remotepairingd) — v4 dung sb_rppairing.py
LOCKDOWN_HOST = "10.7.0.1"
LOCKDOWN_PORT = 62078           # lockdownd
USBMUXD_PORT = 27015            # cong chuan cua usbmuxd
USBMUXD_HOSTS = [("10.7.0.1", USBMUXD_PORT), ("127.0.0.1", USBMUXD_PORT)]

ANISSETTE_SERVERS = [
    "mac-ani.jkcoxson.com",
    "ani.iloader.app",
    "new.ani.sidestore.io",
]


class SignBootError(Exception):
    """Loi co thong bao tieng Viet hien cho user, khong gia vo thanh cong."""
    pass


def _resolve_home():
    """Tim thu muc luu file cua signboot (pairing.plist, P12...).
    v2 dung ~/.signboot va tao ngay khi import — trong a-Shell, ~ la goc
    container cua app, iOS khong cho tao thu muc o do nen loi
    PermissionError truoc ca khi chay. v3: thu ~/.signboot truoc, neu
    khong tao/ghi duoc thi tu doi sang ~/Documents/.signboot (cho ma
    a-Shell duoc phep ghi), khong can user export HOME bang tay.
    Co the ep bang bien moi truong SIGNBOOT_HOME."""
    override = os.environ.get("SIGNBOOT_HOME")
    candidates = []
    if override:
        candidates.append(os.path.expanduser(override))
    candidates.append(os.path.expanduser("~/.signboot"))
    candidates.append(os.path.expanduser("~/Documents/.signboot"))
    errors = []
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, ".write-test")
            with open(probe, "w") as f:
                f.write("ok")
            os.remove(probe)
            return path
        except Exception as e:
            errors.append("%s (%s)" % (path, e))
    raise SignBootError(
        "Khong tao duoc thu muc luu file signboot. Da thu: %s"
        % "; ".join(errors))


HOME = _resolve_home()


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def step(n, total, title):
    print("\n=== [%d/%d] %s ===" % (n, total, title), flush=True)


def ok(msg):
    print("  ✓ %s" % msg, flush=True)


def warn(msg):
    print("  ! %s" % msg, flush=True)


def fail(msg):
    raise SignBootError(msg)


def ask(prompt, default=None, secret=False):
    suffix = (" [%s]" % default) if default else ""
    text = "%s%s: " % (prompt, suffix)
    if secret:
        v = getpass.getpass(text).strip()
    else:
        v = input(text).strip()
    return v or (default or "")


def ask_yes(prompt, default=True):
    d = "Y/n" if default else "y/N"
    v = input("%s [%s]: " % (prompt, d)).strip().lower()
    if not v:
        return default
    return v in ("y", "yes", "co", "có")


def save_json(name, obj):
    path = os.path.join(HOME, name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    return path


def load_json(name, default=None):
    path = os.path.join(HOME, name)
    if not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def http_json(url, method="GET", body=None, headers=None, timeout=30):
    """POST/GET JSON, tra (status, dict). Loi HTTP -> SignBootError ro rang."""
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, json.loads(raw.decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        raise SignBootError("HTTP %d tu %s: %s" % (e.code, url, raw[:300]))
    except Exception as e:
        raise SignBootError("Khong ket noi duoc %s: %s" % (url, e))


def http_raw(url, method="GET", body=None, headers=None, timeout=30):
    hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        raise SignBootError("HTTP %d tu %s" % (e.code, url))
    except Exception as e:
        raise SignBootError("Khong ket noi duoc %s: %s" % (url, e))


def plist_encode(obj):
    return plistlib.dumps(obj, fmt=plistlib.FMT_XML)


def plist_decode(data):
    return plistlib.loads(data)
