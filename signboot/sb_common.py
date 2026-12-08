"""sb_common.py — SignBoot 12.0: cau hinh, log, trang thai, JSON, plist, base64.

Chay bang python3 co san trong a-Shell (iOS 27+). Python 3.8+, stdlib only.
"""

import base64
import json
import os
import plistlib
import secrets
import threading
import time
import uuid

# Boot id: 1 id duy nhat cho moi lan chay — trang web tai lai khi
# thay boot id doi (tab cu tro vao server moi).
BOOT_ID = uuid.uuid4().hex

VERSION = "12.4.0"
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


class FlowCancelled(SignBootError):
    """User huy luong (API /api/cancel hoac go 'quit' o terminal)."""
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


def save_bytes_atomic(path, data):
    """Ghi file nguyen tu (nhu siboot state.write_private): file tam
    cung thu muc + fsync + rename, quyen 0600. Ghi xong hoac khong
    ghi gi — khong bao gio de lai file nua voi."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def save_json(path, obj):
    """Luu JSON nguyen tu, file luon quyen 0600 (co the chua thong
    tin nhay cam)."""
    return save_bytes_atomic(
        path, json.dumps(obj, ensure_ascii=False, indent=2))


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


# ---------- log file ben vung (siboot.log) ----------
_LOG_PATH = None
_LOG_PATH_TRIED = False
_LOG_MAX_BYTES = 2 * 1024 * 1024
_LOG_KEEP_BYTES = 512 * 1024


def _log_path():
    """Duong dan siboot.log — tinh 1 lan roi cache (home_dir() thu
    ghi probe moi lan goi, khong goi lai moi dong log)."""
    global _LOG_PATH, _LOG_PATH_TRIED
    if not _LOG_PATH_TRIED:
        _LOG_PATH_TRIED = True
        try:
            _LOG_PATH = os.path.join(home_dir(), "siboot.log")
        except Exception:
            _LOG_PATH = None
    return _LOG_PATH


def append_log_file(line):
    """Them 1 dong vao siboot.log (khong bao gio raise). File cat o
    2 MB, giu lai 512 KB cuoi — nhu siboot log.py."""
    path = _log_path()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if os.path.getsize(path) > _LOG_MAX_BYTES:
            with open(path, "rb") as f:
                f.seek(-_LOG_KEEP_BYTES, os.SEEK_END)
                tail = f.read()
            cut = tail.find(b"\n")
            with open(path, "wb") as f:
                f.write(tail[cut + 1:] if cut >= 0 else tail)
    except Exception:
        pass


def read_log_lines(n=400):
    """400 dong cuoi cua siboot.log (web phuc vu qua /api/log)."""
    path = _log_path()
    if not path:
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        return lines[-n:]
    except Exception:
        return []


# ---------- resume: trang thai de chay tiep sau khi het thoi gian cho ----------
def save_resume(info):
    """Luu resume.json (nguyen tu, 0600): buoc dang chay + thu da co
    (paired, UDID, email — KHONG bao gio luu mat khau)."""
    try:
        save_json(os.path.join(home_dir(), "resume.json"), info)
    except Exception:
        pass


def load_resume():
    try:
        data = load_json(os.path.join(home_dir(), "resume.json"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def clear_resume():
    try:
        os.remove(os.path.join(home_dir(), "resume.json"))
    except Exception:
        pass


class HeldTicker:
    """Phat hien iOS dung app (nhu siboot held.py): ticker 1 giay,
    lech dong ho >= 5 giay nghia la iOS da dung a-Shell — duong ham /
    phien co the da dut. on_hold(count, secs, at) duoc goi moi lan."""

    def __init__(self, on_hold=None, time_fn=None):
        self.on_hold = on_hold
        self._time = time_fn or time.time
        self._stop = threading.Event()
        self._thread = None
        self._prev = None
        self.count = 0
        self.last_secs = 0
        self.last_at = 0.0

    def tick(self, now):
        """1 nhip (co the goi tay voi gio gia de test)."""
        if self._prev is None:
            self._prev = now
            return None
        gap = now - self._prev - 1
        self._prev = now
        if gap >= 5:
            self.count += 1
            self.last_secs = int(gap + 0.5)
            self.last_at = now
            if callable(self.on_hold):
                try:
                    self.on_hold(self.count, self.last_secs, now)
                except Exception:
                    pass
            return (self.count, self.last_secs)
        return None

    def start(self):
        if self._thread is not None:
            return
        self._prev = self._time()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.wait(1):
            self.tick(self._time())

    def stop(self):
        self._stop.set()


class State:
    """Trang thai chay chung giua luong chinh va web UI (co 1 Lock)."""

    def __init__(self):
        self._lock = threading.Lock()
        self.boot_id = BOOT_ID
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
        self.advertising = ""  # trang thai quang ba mDNS (hien tren web)
        # iOS dung app bao nhieu lan trong luc chay (held ticker).
        self.held_count = 0
        self.held_last = None  # {"secs": int, "at": "HH:MM:SS"}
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
        self._ev_cancel = threading.Event()

    def request_cancel(self):
        """User huy luong (API /api/cancel hoac go 'quit')."""
        self._ev_cancel.set()

    def cancelled(self):
        return self._ev_cancel.is_set()

    def note_held(self, count, secs, at):
        """Held ticker bao iOS vua dung app secs giay."""
        with self._lock:
            self.held_count = count
            self.held_last = {"secs": secs,
                              "at": time.strftime("%H:%M:%S",
                                                  time.localtime(at))}
        self.add_log("iOS đã dừng app %d giây — đường hầm/phiên làm "
                     "việc có thể đã đứt, kiểm tra lại từ bước đang "
                     "chạy" % secs)

    def set_step(self, n, title):
        with self._lock:
            self.step = n
            self.step_title = title

    def add_log(self, text):
        line = "[%s] %s" % (_now(), text)
        with self._lock:
            self.logs.append(line)
            del self.logs[:-400]
        append_log_file(line)

    def set_pin(self, pin):
        with self._lock:
            self.pin = pin

    def set_paired(self):
        """Ghep noi xong: xoa PIN, xoa dong quang ba cu, nhay len
        buoc 3 ngay CA TIEU DE — web phai thoat khoi chu
        "Ghép nối iPhone (Pair-Setup)" ngay luc nay, khong doi toi
        khi rppairing_lockdown() tra ve (loi v12.2: step doi nhung
        step_title giu nguyen)."""
        with self._lock:
            self.pin = ""
            self.step = 3
            self.step_title = "Đã ghép nối — đang xác nhận lại…"
            self.advertising = ""
            self.paired = True

    def set_advertising(self, text):
        """Trang thai quang ba mDNS hien tren web (khong phai buoc)."""
        with self._lock:
            self.advertising = text

    def set_error(self, msg):
        with self._lock:
            self.error = msg

    def set_done(self):
        with self._lock:
            self.done = True

    def status_dict(self):
        with self._lock:
            return {
                "boot": self.boot_id,
                "held": dict(self.held_last) if self.held_last else None,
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
                "advertising": self.advertising,
                "done": self.done,
                "error": self.error,
                "device_info": dict(self.device_info),
            }

    def save_resume_snapshot(self, reason):
        """Het thoi gian cho / loi: luu buoc dang chay + thu da co
        vao resume.json de chay lai tiep tuc (khong mat pairing)."""
        with self._lock:
            info = {
                "reason": reason,
                "step": self.step,
                "step_title": self.step_title,
                "paired": self.paired,
                "udid": (self.device_info.get("UniqueDeviceID") or ""),
                "device_name": (self.device_info.get("DeviceName") or ""),
                "appleid_email": self.appleid_email,
                "at": time.strftime("%H:%M:%S")}
        save_resume(info)
        return info

    def _wait(self, ev, timeout, msg):
        deadline = time.monotonic() + timeout
        held_before = self.held_count
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if self.held_count > held_before:
                    raise TimeoutError(
                        msg + " Trong lúc chờ, iOS đã dừng app — "
                        "đường hầm/phiên có thể đã đứt. Trạng thái "
                        "đã lưu, chạy lại để tiếp tục.")
                raise TimeoutError(msg)
            if self.cancelled():
                raise FlowCancelled("Đã hủy lúc đang chờ nhập liệu.")
            if ev.wait(min(0.5, remaining)):
                ev.clear()
                return

    def wait_permission(self, timeout=300):
        self._wait(self._ev_permission, timeout,
                   "Hết 5 phút chờ xác nhận quyền Mạng cục bộ — chạy "
                   "lại để tiếp tục (không tự chạy tiếp khi chưa được "
                   "xác nhận).")
        return True

    def wait_appleid(self, timeout=900):
        self._wait(self._ev_appleid, timeout,
                   "Hết 15 phút chờ nhập Apple ID — trạng thái đã lưu, "
                   "chạy lại để tiếp tục.")
        return self.appleid_email, self.appleid_pw

    def wait_2fa(self, timeout=900):
        self._wait(self._ev_2fa, timeout,
                   "Hết 15 phút chờ nhập mã 2FA — trạng thái đã lưu, "
                   "chạy lại để tiếp tục.")
        return self.twofa_code

    def wait_p12(self, timeout=900):
        self._wait(self._ev_p12, timeout,
                   "Hết 15 phút chờ nhập mật khẩu P12 — trạng thái đã "
                   "lưu, chạy lại để tiếp tục.")
        return self.p12_pw

    def wait_udid(self, timeout=900):
        self._wait(self._ev_udid, timeout,
                   "Hết 15 phút chờ nhập UDID — trạng thái đã lưu, "
                   "chạy lại để tiếp tục.")
        return self.udid_value

    def wait_ipa(self, timeout=900):
        self._wait(self._ev_ipa, timeout,
                   "Hết 15 phút chờ chọn file IPA — trạng thái đã lưu, "
                   "chạy lại để tiếp tục.")
        return self.ipa_path

    def wait_continue(self, timeout=900):
        self._wait(self._ev_continue, timeout,
                   "Hết 15 phút chờ xác nhận tiếp tục — trạng thái đã "
                   "lưu, chạy lại để tiếp tục.")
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


def _self_test():
    import shutil
    import tempfile
    # save_json nguyen tu: noi dung dung, quyen 0600, khong con
    # file .tmp, ghi de khong lam mat file cu khi giua chung loi.
    tmp = tempfile.mkdtemp(prefix="sb_common_test_")
    try:
        p = os.path.join(tmp, "a.json")
        save_json(p, {"x": 1})
        assert load_json(p) == {"x": 1}
        assert (os.stat(p).st_mode & 0o777) == 0o600
        assert not os.path.exists(p + ".tmp")
        save_json(p, {"x": 2})
        assert load_json(p) == {"x": 2}
        save_bytes_atomic(os.path.join(tmp, "b.bin"), b"\x00\x01")
        assert open(os.path.join(tmp, "b.bin"), "rb").read() == b"\x00\x01"
        print("PASS: save_json/save_bytes_atomic (tam + fsync + rename, "
              "0600)")
        # HeldTicker: lech <5s khong bao, lech >=5s bao 1 lan.
        seen = []
        t = HeldTicker(on_hold=lambda c, s, at: seen.append((c, s)))
        assert t.tick(100.0) is None
        assert t.tick(101.0) is None
        assert t.tick(107.5) == (1, 6)
        assert seen == [(1, 6)]
        assert t.tick(108.5) is None
        assert t.count == 1
        print("PASS: HeldTicker (lech dong ho >=5s)")
        # State._wait: huy thi FlowCancelled ngay; het gio thi
        # TimeoutError; co held trong luc cho thi bao them ly do.
        st = State()
        st.request_cancel()
        try:
            st.wait_permission(timeout=5)
            raise AssertionError("cancel phai raise FlowCancelled")
        except FlowCancelled:
            pass
        st2 = State()
        try:
            st2.wait_permission(timeout=0.1)
            raise AssertionError("het gio phai TimeoutError")
        except TimeoutError as e:
            assert "5 phút" in str(e)
        print("PASS: State._wait (cancel + timeout)")
        # set_paired: web phai thoat khoi chu Pair-Setup NGAY (loi
        # v12.2: step doi 3 nhung step_title giu nguyen, dong quang
        # ba cu van hien).
        stp = State()
        stp.set_step(2, "Ghép nối iPhone (Pair-Setup)")
        stp.set_advertising("Đang quảng bá signboot-x.local — mở "
                            "Cài đặt để Pair")
        stp.set_paired()
        assert stp.step == 3 and stp.paired is True
        assert "Pair-Setup" not in stp.step_title, stp.step_title
        assert "quảng bá" not in stp.advertising, stp.advertising
        assert stp.pin == ""
        print("PASS: set_paired doi ca step_title + xoa quang ba")
        # Log file + held + resume: dung SIGNBOOT_HOME tam de khong
        # viet vao ~/.signboot that.
        global _LOG_PATH, _LOG_PATH_TRIED
        old_home = os.environ.get("SIGNBOOT_HOME")
        os.environ["SIGNBOOT_HOME"] = tmp
        _LOG_PATH = None
        _LOG_PATH_TRIED = False
        try:
            st3 = State()

            def _hold_later():
                time.sleep(0.05)
                st3.note_held(1, 7, time.time())

            threading.Thread(target=_hold_later, daemon=True).start()
            try:
                st3.wait_permission(timeout=0.5)
                raise AssertionError("het gio phai TimeoutError")
            except TimeoutError as e:
                assert "iOS đã dừng app" in str(e)
            assert st3.held_count == 1 and st3.held_last["secs"] == 7
            print("PASS: State._wait bao held trong luc cho")
            st4 = State()
            assert len(st4.boot_id) == 32
            assert st4.status_dict()["boot"] == st4.boot_id
            st4.add_log("dong log test 1")
            st4.add_log("dong log test 2")
            assert len(st4.logs) == 2
            lines = read_log_lines(400)
            assert any("dong log test 1" in l for l in lines)
            assert any("dong log test 2" in l for l in lines)
            info = st4.save_resume_snapshot("het gio test")
            assert load_resume()["reason"] == "het gio test"
            assert info["step"] == 1
            clear_resume()
            assert load_resume() is None
            print("PASS: siboot.log + resume.json + boot id")
        finally:
            if old_home is None:
                os.environ.pop("SIGNBOOT_HOME", None)
            else:
                os.environ["SIGNBOOT_HOME"] = old_home
            _LOG_PATH = None
            _LOG_PATH_TRIED = False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("sb_common self-test: 6/6 passed")
    return 0
