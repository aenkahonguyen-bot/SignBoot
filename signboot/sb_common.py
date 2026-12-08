"""sb_common.py — SignBoot 12.0: cau hinh, log, trang thai, JSON, plist, base64.

Chay bang python3 co san trong a-Shell (iOS 27+). Python 3.8+, stdlib only.
"""

import base64
import json
import os
import plistlib
import threading
import time

VERSION = "12.1.0"
TARGET_BUNDLE_ID = "com.hoang.signdev"
TARGET_APP_NAME = "SignDev"

# iPhone tu nhin thay qua LocalDevVPN (loopback):
#   10.7.0.1:49152 = RPPairing (remotepairingd), KHONG phai lockdownd.
#   10.7.0.1:62078 = lockdownd (cong chuan).
RPPAIRING_HOST = "10.7.0.1"
RPPAIRING_PORT = 49152
LOCKDOWN_PORT = 62078


class SignBootError(Exception):
    """Loi co thong bao tieng Viet hien cho user, khong gia vo thanh cong."""
    pass


def home_dir():
    """Thu muc luu file cua signboot (pairing, P12...).
    Uu tien bien SIGNBOOT_HOME, roi ~/Documents/.signboot (neu co
    Documents), cuoi cung ~/.signboot. Chi nhan thu muc nao ghi duoc
    that (thu bang file .write-test)."""
    override = os.environ.get("SIGNBOOT_HOME")
    candidates = []
    if override:
        candidates.append(os.path.expanduser(override))
    docs = os.path.expanduser("~/Documents")
    if os.path.isdir(docs):
        candidates.append(os.path.join(docs, ".signboot"))
    candidates.append(os.path.expanduser("~/.signboot"))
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


def _now():
    return time.strftime("%H:%M:%S")


def log(msg):
    print("[%s] %s" % (_now(), msg), flush=True)


def step(n, title):
    print("\n=== [%d] %s ===" % (n, title), flush=True)


def ok(msg):
    print("[%s] ✓ %s" % (_now(), msg), flush=True)


def warn(msg):
    print("[%s] ! %s" % (_now(), msg), flush=True)


def fail(msg):
    raise SignBootError(msg)


def save_json(path, obj):
    """Luu JSON, file luon quyen 0600 (co the chua thong tin nhay cam)."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.chmod(path, 0o600)
    return path


def load_json(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def plist_encode(obj):
    return plistlib.dumps(obj, fmt=plistlib.FMT_XML)


def plist_decode(data):
    return plistlib.loads(data)


def b64e(data):
    return base64.b64encode(bytes(data)).decode("ascii")


def b64d(text):
    if isinstance(text, str):
        text = text.encode("ascii")
    return base64.b64decode(text)


class State:
    """Trang thai chay chung giua luong chinh va web UI (co 1 Lock)."""

    def __init__(self):
        self._lock = threading.Lock()
        self.step = 1
        self.step_title = ""
        self.logs = []
        self.pin = ""
        self.paired = False
        self.done = False
        self.error = ""
        self.device_info = {}
        self.need_appleid = False
        self.need_2fa = False
        self.need_p12 = False
        self.need_udid = False
        self.need_ipa = False
        self.need_continue = False
        self.need_permission = True
        self.server_port = 0
        self.server_started_at = ""
        # Gia tri user nhap tren web — KHONG bao gio dua vao status_dict().
        self.appleid_email = ""
        self.appleid_pw = ""
        self.twofa_code = ""
        self.p12_pw = ""
        self.udid_value = ""
        self.ipa_path = ""
        self.continue_answer = False
        self._ev_permission = threading.Event()
        self._ev_appleid = threading.Event()
        self._ev_2fa = threading.Event()
        self._ev_p12 = threading.Event()
        self._ev_udid = threading.Event()
        self._ev_ipa = threading.Event()
        self._ev_continue = threading.Event()

    def set_step(self, n, title):
        with self._lock:
            self.step = n
            self.step_title = title

    def add_log(self, text):
        with self._lock:
            self.logs.append("[%s] %s" % (_now(), text))
            del self.logs[:-200]

    def set_pin(self, pin):
        with self._lock:
            self.pin = pin

    def set_paired(self):
        """Ghep noi xong: xoa PIN, nhay len buoc 3 ngay."""
        with self._lock:
            self.pin = ""
            self.step = 3
            self.paired = True

    def set_error(self, msg):
        with self._lock:
            self.error = msg

    def set_done(self):
        with self._lock:
            self.done = True

    def status_dict(self):
        with self._lock:
            return {
                "step": self.step,
                "step_title": self.step_title,
                "logs": list(self.logs[-60:]),
                "pin": self.pin,
                "need_appleid": self.need_appleid,
                "need_2fa": self.need_2fa,
                "need_p12": self.need_p12,
                "need_udid": self.need_udid,
                "need_ipa": self.need_ipa,
                "need_continue": self.need_continue,
                "need_permission": self.need_permission,
                "paired": self.paired,
                "server_port": self.server_port,
                "server_started_at": self.server_started_at,
                "done": self.done,
                "error": self.error,
                "device_info": dict(self.device_info),
            }

    def _wait(self, ev, timeout, msg):
        if not ev.wait(timeout):
            raise TimeoutError(msg)
        ev.clear()

    def wait_permission(self, timeout=300):
        self._wait(self._ev_permission, timeout,
                   "Hết 5 phút chờ xác nhận quyền Mạng cục bộ — chạy lại từ đầu.")
        return True

    def wait_appleid(self, timeout=900):
        self._wait(self._ev_appleid, timeout,
                   "Hết 15 phút chờ nhập Apple ID — chạy lại từ đầu.")
        return self.appleid_email, self.appleid_pw

    def wait_2fa(self, timeout=900):
        self._wait(self._ev_2fa, timeout,
                   "Hết 15 phút chờ nhập mã 2FA — chạy lại từ đầu.")
        return self.twofa_code

    def wait_p12(self, timeout=900):
        self._wait(self._ev_p12, timeout,
                   "Hết 15 phút chờ nhập mật khẩu P12 — chạy lại từ đầu.")
        return self.p12_pw

    def wait_udid(self, timeout=900):
        self._wait(self._ev_udid, timeout,
                   "Hết 15 phút chờ nhập UDID — chạy lại từ đầu.")
        return self.udid_value

    def wait_ipa(self, timeout=900):
        self._wait(self._ev_ipa, timeout,
                   "Hết 15 phút chờ chọn file IPA — chạy lại từ đầu.")
        return self.ipa_path

    def wait_continue(self, timeout=900):
        self._wait(self._ev_continue, timeout,
                   "Hết 15 phút chờ xác nhận tiếp tục — chạy lại từ đầu.")
        return self.continue_answer

    def submit_permission(self):
        with self._lock:
            self.need_permission = False
        self._ev_permission.set()

    def submit_appleid(self, email, pw):
        with self._lock:
            self.appleid_email = email
            self.appleid_pw = pw
            self.need_appleid = False
        self._ev_appleid.set()

    def submit_2fa(self, code):
        with self._lock:
            self.twofa_code = code
            self.need_2fa = False
        self._ev_2fa.set()

    def submit_p12(self, pw):
        with self._lock:
            self.p12_pw = pw
            self.need_p12 = False
        self._ev_p12.set()

    def submit_udid(self, udid):
        with self._lock:
            self.udid_value = udid
            self.need_udid = False
        self._ev_udid.set()

    def submit_ipa(self, path):
        with self._lock:
            self.ipa_path = path
            self.need_ipa = False
        self._ev_ipa.set()

    def submit_continue(self, answer):
        with self._lock:
            self.continue_answer = bool(answer)
            self.need_continue = False
        self._ev_continue.set()


STATE = State()
