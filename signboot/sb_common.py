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

SIGNBOOT_VERSION = "11.3.0"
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


class PairingDiagnosisError(SignBootError):
    """v9.9 — Loi Pair-Verify / Pair-Setup da duoc chan doan RO nguyen
    nhan (vd "LocalDevVPN chua bat" hay "Pair-Setup that bai 2 lan").
    Caller (sb_pairing.connect_lockdown) KHONG duoc ghi de thong bao
    nay bang checklist 4 diem chung chung nua — hien dung no cho user."""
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


def _emit(msg):
    """Gui 1 dong log toi cac sink da dang ky (v8: trang web).
    Khong bao gio lam crash log chinh."""
    for sink in list(_log_sinks):
        try:
            sink(msg)
        except Exception:
            pass


_log_sinks = []

# v11.0 — CHE DO DEBUG GOI TIN (mac dinh TAT): luong khach chi log
# 1 dong ngan moi buoc ra man hinh; hex day du cua goi tin chi ghi ra
# FILE pairing.log (xem _packet_log). Bat bang `python3 signboot.py
# --debug` hoac bien moi truong SIGNBOOT_DEBUG=1 — luc do man hinh
# moi in them hex 200 byte dau + JSON day du cua handshake/envelope.
DEBUG_PACKET_LOG = False


def set_debug_packet_log(on=True):
    """Bat/tat che do debug goi tin (in hex + JSON day du ra man hinh)."""
    global DEBUG_PACKET_LOG
    DEBUG_PACKET_LOG = bool(on)
    return DEBUG_PACKET_LOG


def debug_packet_log():
    """True neu che do debug goi tin dang bat (--debug)."""
    return DEBUG_PACKET_LOG


def register_log_sink(fn):
    """v8: dang ky ham nhan moi dong log (WebUIState.add_log).
    sb_common KHONG import sb_webui (tranh vong tron)."""
    if fn not in _log_sinks:
        _log_sinks.append(fn)


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)
    _emit(msg)


def step(n, total, title):
    print("\n=== [%d/%d] %s ===" % (n, total, title), flush=True)
    _emit("=== [%d/%d] %s ===" % (n, total, title))


def ok(msg):
    print("  ✓ %s" % msg, flush=True)
    _emit("✓ %s" % msg)


def warn(msg):
    print("  ! %s" % msg, flush=True)
    _emit("! %s" % msg)


def fail(msg):
    raise SignBootError(msg)


def stdin_is_tty():
    """True neu stdin la terminal that (user go phim duoc).
    Khi chay qua `curl ... | sh`, stdin la pipe, khong phai tty:
    input() se gap EOF ngay lap tuc — do la loi v7.1 (IMG_6078)."""
    try:
        return sys.stdin.isatty()
    except Exception:
        return False


def ask(prompt, default=None, secret=False):
    suffix = (" [%s]" % default) if default else ""
    text = "%s%s: " % (prompt, suffix)
    try:
        if secret:
            v = getpass.getpass(text).strip()
        else:
            v = input(text).strip()
    except (EOFError, KeyboardInterrupt):
        # v7.2: stdin khong con du lieu (chay qua pipe) hoac user Ctrl-C.
        # Khong crash: tra gia tri mac dinh (hoac "") de code phia tren
        # tu quyet dinh tiep theo thay vi vo traceback.
        warn("ask: khong doc duoc dong nhap (stdin EOF) — dung gia tri mac dinh")
        return default or ""
    return v or (default or "")


def ask_yes(prompt, default=True):
    d = "Y/n" if default else "y/N"
    if not stdin_is_tty():
        # v7.2: stdin khong phai terminal (vi du: chay qua `curl | sh`
        # ma install.sh chua gan lai /dev/tty). Khong hoi — hoi cung
        # chi nhan EOF. Tra gia tri mac dinh, khong bao gio crash.
        warn("ask_yes: stdin khong phai terminal — dung gia tri mac dinh (%s)"
             % ("Y" if default else "N"))
        return default
    try:
        v = input("%s [%s]: " % (prompt, d)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        warn("ask_yes: stdin EOF — dung gia tri mac dinh (%s)"
             % ("Y" if default else "N"))
        return default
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


def _self_test():
    """v7.2: ask_yes/ask KHONG DUOC crash khi stdin EOF / khong phai tty.
    Gia lap stdin EOF bang io.StringIO('') (input() se raise EOFError)
    va stdin khong phai tty (isatty() == False)."""
    import io

    class TtyStdin(io.StringIO):
        def isatty(self):
            return True

    class FakeStdin(io.StringIO):
        def isatty(self):
            return False

    real_stdin = sys.stdin
    try:
        # 1) stdin la tty NHUNG het du lieu: input() raise EOFError.
        #    ask_yes phai tra default, khong raise (loi v7.1, IMG_6078).
        sys.stdin = TtyStdin("")
        assert ask_yes("Tiep tuc?", default=False) is False
        sys.stdin = TtyStdin("")
        assert ask_yes("Tiep tuc?", default=True) is True
        # 2) stdin khong phai tty (chay qua pipe): tra default, khong goi input().
        sys.stdin = FakeStdin("y\n")
        assert ask_yes("Tiep tuc?", default=False) is False
        # 3) stdin la tty + go "y" / Enter: duong binh thuong.
        sys.stdin = TtyStdin("y\n")
        assert ask_yes("Tiep tuc?", default=False) is True
        sys.stdin = TtyStdin("\n")
        assert ask_yes("Tiep tuc?", default=False) is False
        # 4) ask() tren stdin EOF: tra default, khong raise.
        sys.stdin = TtyStdin("")
        assert ask("Email", default="mac-dinh@vd") == "mac-dinh@vd"
        print("sb_common self-test: ask_yes/ask EOF-safe + tra default OK")
        return 0
    finally:
        sys.stdin = real_stdin


if __name__ == "__main__":
    raise SystemExit(_self_test())
