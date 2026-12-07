# sb_webui.py — signboot v9.4: giao dien web chay tren chinh may.
#
# v9.4 (2026-12-07) — KICH HOAT POPUP QUYEN MANG CUC BO (IMG_6125):
#   Test that v9.3: PIN da hien tren PiP nhung may khong hien o nhap
#   PIN. User chi ra: siboot kich hoat duoc popup iOS "Cho phep
#   'a-Shell mini' tim cac thiet bi tren mang cuc bo?" khi chuan bi
#   qua trinh duyet; signboot chua bao gio kich hoat duoc popup nay.
#   Nguyen nhan: server web chi nghe 127.0.0.1 (loopback — iOS MIEN
#   quyen Mang cuc bo cho loopback) nen khong co lan truy cap mang
#   cuc bo nao tu trinh duyet, va mDNS multicast cua Python cung
#   khong kich hoat duoc popup. v9.4:
#   (1) Server bind 0.0.0.0 (nghe ca IP Wi-Fi) — trang web van mo
#       bang http://127.0.0.1:port/ nhu cu.
#   (2) Trang web vua mo len la fetch ngay toi http://<IP-Wi-Fi>:port/
#       api/ping — truy cap mang cuc bo TU TRINH DUYET (WKWebView) la
#       cach iOS hien popup xin quyen cho app chu (a-Shell mini), dung
#       nhu siboot chuan bi qua trinh duyet.
#   (3) The "BUOC 0 — Cho phep mang cuc bo" hien dau trang: huong dan
#       to "Bam CHO PHEP o popup mang cuc bo, roi moi bam Pair" + nut
#       "Da cho phep — Bat dau ghep noi"; luong chinh CHO nut nay
#       (toi da 300 giay, het gio thi canh bao roi chay tiep — quyen
#       co the da duoc cap tu truoc). Neu khong thay popup: huong dan
#       vao Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell.
#   LUU Y THANH THAT: bind 0.0.0.0 nghia la trang web + file pairing.log
#   (chi co salt/B cong khai cua phien SRP, KHONG co PIN/mat khau) mo
#   duoc tu cac may khac tren CUNG Wi-Fi trong luc tool chay; server
#   tat ngay khi tool ket thuc. Day la cai gia de kich hoat duoc popup
#   quyen — khong co cach nao kich hoat popup ma chi dung loopback.
#   (4) Python cung kich hoat 1 lan tu phia minh (xem signboot.py
#   _trigger_local_network_prompt) de chac chan.
#
# v9.1 (2026-12-07) — SERVER WEB KHONG DUOC CHET VI CLIENT DONG DOT NGOT
#   (IMG_6120, chay v9.0, 18:31): user roi trang web sang Cai dat, trinh
#   duyet noi bo dong ket noi web UI dot ngot (RST) — server in ca
#   traceback dai ra terminal:
#     ConnectionResetError: [Errno 54] Connection reset by peer
#     (socket.py recv_into <- http/server.py handle_one_request <-
#      socketserver.py process_request_thread)
#   roi shell tra ve prompt ([Documents]$) — tool tat, dung luc iPhone
#   sap gui M1. Nguyen nhan: ThreadingHTTPServer mac dinh dung
#   socketserver.handle_error, IN TOAN BO TRACEBACK ra stderr moi khi
#   1 request handler nem loi; va thread serve_forever khong co guard
#   nao — 1 loi o thread server la web UI chet im lang. v9.1:
#   (1) server rieng _ResilientHTTPServer: handle_error chi ghi 1 dong
#       ngan, KHONG BAO GIO in traceback; RST/BrokenPipe la binh
#       thuong (user roi trang / PiP tat), khong phai loi.
#   (2) _Handler.handle() boc toan bo xu ly request — client RST giua
#       luc doc request line hay giua luc ghi response deu chi dong
#       ket noi do, server van chay.
#   (3) _send_json/_send_html/_read_json boc BrokenPipe/ConnectionReset
#       khi ghi doc socket chet.
#   (4) serve_forever chay trong ham guard: chet vi loi khong ngo thi
#       ghi 1 dong va thu chay lai 1 lan, khong chet im lang.
#   Noi that: traceback cua handle_error mac dinh tu no khong giet
#   duoc server (process_request_thread da bat loi), nhung no la dau
#   hieu duy nhat user thay truoc khi tool tat — va neu bat ky loi nao
#   khac cung duong do thoat ra thi ca tien trinh chet. v9.1 dong kin
#   moi duong thoat do: client dong dot ngot KHONG BAO GIO duoc phep
#   in traceback, KHONG BAO GIO duoc phep dung server hay luong ghep noi.
#
# v8.7: them nut "Chay chan doan (mock)" + /api/diag — chay rieng
# handshake + M1 + M2 giua host that va mock iPhone nghiem ngat
# (sb_mockdevice.run_diag), ket qua hien o the <pre id="diag">, de lan
# toi may that loi thi so sanh voi lan chay local da biet dung nay.
#
# 100% code cua SignDev, viet moi tu dau. Chi dung Python stdlib
# (http.server, khong them thu vien nao). Server nghe 0.0.0.0 tu v9.4
# (de kich hoat popup quyen Mang cuc bo — xem dau file); trang mo bang
# http://127.0.0.1:port/, server tat ngay khi tool ket thuc.
#
# Luong: signboot.py khoi dong server o thread rieng, tu mo trang web
# trong trinh duyet noi bo a-Shell, roi chay 7 buoc o thread chinh.
# Trang web hien: tien do 1/7..7/7, log truc tiep, ma PIN 6 so TO,
# nut PiP (canvas captureStream — cua so PiP hien luon ma PIN),
# va cac form chi hien khi toi buoc can: Apple ID, ma 2FA, mat khau P12,
# UDID, duong dan IPA, nut "Tiep tuc".
#
# BAO MAT: mat khau Apple ID / ma 2FA / mat khau P12 CHI giu trong bo
# nho de dang nhap voi Apple, KHONG BAO GIO ghi log, KHONG ghi file,
# KHONG tra ve trong /api/status. Sau khi dung xong thi xoa khoi bo nho.
# Toan bo giao dien bang TIENG VIET (chi giu lai tu ky thuat bat buoc
# nhu Apple ID, PIN, Wi-Fi). Mau xanh SignDev: #015C92, #2D82B5,
# #88CDF6, #BCE6FF. Giao dien mobile, the tron, nut to.
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from sb_common import log as _term_log
except Exception:  # chay doc lap khi test
    def _term_log(msg):
        print(msg, flush=True)

WEBUI_HOST = "0.0.0.0"  # v9.4: nghe ca IP Wi-Fi (de trang fetch toi IP
# Wi-Fi kich hoat popup quyen Mang cuc bo) — trang van mo bang
# http://127.0.0.1:port/ nhu cu (xem start_webui).
WEBUI_PORT = 18080

STEP_TITLES = [
    "",
    "Kiểm tra LocalDevVPN + mạng",
    "Ghép nối iPhone (Pair-Setup)",
    "Xác nhận lại + mở đường hầm (Pair-Verify → TLS → CDTunnel)",
    "Lấy UDID từ máy",
    "Đăng nhập Apple ID",
    "Tạo chứng chỉ + profile",
    "Ký + cài SignDev",
]


class WebUIState:
    """Trang thai dung chung giua thread chay 7 buoc va thread server web.
    Mat khau / ma 2FA chi nam trong cac truong _apple_password,
    _twofa_code, _p12_password — KHONG bao gio dua vao log hay status."""

    def __init__(self):
        self._lock = threading.Lock()
        self.step = 0
        self.step_title = "Đang chuẩn bị…"
        self.logs = []
        self.pin = ""
        self.need_appleid = False
        self.need_2fa = False
        self.need_p12 = False
        self.need_udid = False
        self.need_ipa = False
        self.need_pair_confirm = False
        self.need_continue = False
        self.done = False
        self.error = ""
        # v9.8: Pair-Setup da xong — trang web + PiP phai hien "da
        # ghep noi" thay vi ma PIN cu (loi v9.7: ghep xong roi khong
        # thay gi nua, PiP van hien PIN cu 223707 mai).
        self.paired = False
        self.device_info = ""
        self.diag_result = ""  # v8.7: ket qua lan chay chan doan gan nhat
        self.url = ""
        self.wifi_ip = ""  # v9.4: IP Wi-Fi cua may (de trang fetch toi, kich hoat popup quyen Mang cuc bo)
        self.port = WEBUI_PORT
        # v9.4: the xin quyen Mang cuc bo — hien toi khi user bam
        # "Da cho phep" tren trang (hoac het 300 giay cho).
        self.need_permission = True
        self._permission_event = threading.Event()
        # v9.6: dem so lan trang fetch /api/ping toi duoc server qua IP
        # Wi-Fi — de biet yeu cau mang cuc bo co toi that khong (neu
        # dem = 0 thi fetch chua bao gio toi, popup khong the hien).
        self.lan_ping_hits = 0
        # v10.0 — thoi diem quang ba / M1 gan nhat + dem M3 that bai
        # (de trang hien goi y khi 30 giay khong thay may noi toi, va
        # canh bao may tam khong phan hoi sau nhieu lan thu).
        self.advertising_since = 0.0
        self.last_m1_at = 0.0
        self.m3_failures = 0
        self.m3_combo = ""
        self.setup_attempts = 0
        self._appleid_event = threading.Event()
        self._twofa_event = threading.Event()
        self._p12_event = threading.Event()
        self._udid_event = threading.Event()
        self._ipa_event = threading.Event()
        self._pair_event = threading.Event()
        self._continue_event = threading.Event()
        self._apple_email = ""
        self._apple_password = ""
        self._twofa_code = ""
        self._p12_password = ""
        self._udid = ""
        self._ipa_path = ""
        self._continue_answer = False

    # ---------- cap nhat trang thai (thread chay 7 buoc goi) ----------
    def set_step(self, n, title=""):
        with self._lock:
            self.step = int(n)
            self.step_title = title or (STEP_TITLES[n] if 0 <= n < len(STEP_TITLES) else "")
        self.add_log("— Bước %d/7: %s —" % (n, self.step_title))

    def add_log(self, msg):
        line = "[%s] %s" % (time.strftime("%H:%M:%S"), str(msg))
        with self._lock:
            self.logs.append(line)
            del self.logs[:-200]

    def set_pin(self, pin):
        with self._lock:
            self.pin = str(pin or "")

    def set_paired(self):
        """v9.8: Pair-Setup xong — xoa ma PIN khoi trang web (keo user
        tuong tool dung lai nhu v9.7: PiP/trang van hien PIN cu +
        "SignBoot dang cho...") va danh dau da ghep noi. Trang JS da
        tu an the PIN khi pin rong: show('pincard', !!j.pin).
        PiP thi doi qua pin.json rieng (write_pin_json("XONG"))."""
        with self._lock:
            self.pin = ""
            self.paired = True
        self.add_log("✓ Đã ghép nối xong — đang mở Pair-Verify (không cần bấm thêm gì)")

    def set_error(self, msg):
        with self._lock:
            self.error = str(msg or "")

    def set_done(self):
        with self._lock:
            self.done = True

    def set_device_info(self, text):
        with self._lock:
            self.device_info = str(text or "")

    def set_diag(self, text):
        """v8.7: luu ket qua chan doan (chuoi nhieu dong) de web hien."""
        with self._lock:
            self.diag_result = str(text or "")

    def set_wifi_ip(self, ip):
        """v9.4: luu IP Wi-Fi de trang web fetch toi kich hoat popup
        quyen Mang cuc bo."""
        with self._lock:
            self.wifi_ip = str(ip or "")

    def set_advertising_since(self):
        """v10.0: ghi thoi diem bat dau quang ba Pair-Setup (de trang
        biet da quang ba bao lau ma chua thay may noi toi)."""
        with self._lock:
            self.advertising_since = time.time()
            self.last_m1_at = 0.0

    def set_last_m1(self):
        """v10.0: ghi thoi diem M1 gan nhat toi (may van dang noi toi)."""
        with self._lock:
            self.last_m1_at = time.time()

    def set_m3_status(self, total, combo_label):
        """v10.0: cap nhat tong so lan M3 that bai + to hop SRP dang dung."""
        with self._lock:
            self.m3_failures = int(total)
            self.m3_combo = str(combo_label or "")

    def set_setup_attempts(self, n):
        """v10.0: cap nhat so lan Pair-Setup da thu trong lan chay nay."""
        with self._lock:
            self.setup_attempts = int(n)

    def lan_url(self):
        """v9.4: dia chi web UI qua IP Wi-Fi (trang fetch toi dia chi
        nay de iOS hien popup xin quyen Mang cuc bo). Tra '' neu chua
        biet IP Wi-Fi."""
        with self._lock:
            if not self.wifi_ip:
                return ""
            return "http://%s:%d/" % (self.wifi_ip, self.port)

    def wait_permission(self, timeout=300):
        """v9.4: doi user bam "Da cho phep" tren trang web (sau khi bam
        CHO PHEP o popup Mang cuc bo). Tra True neu user bam, False
        neu het thoi gian (quyen co the da duoc cap tu truoc)."""
        with self._lock:
            self.need_permission = True
            self._permission_event.clear()
        ok = self._permission_event.wait(timeout)
        with self._lock:
            self.need_permission = False
        return ok

    def submit_permission(self):
        # v9.4: an the quyen ngay khi user bam (ke ca khi luong chinh
        # chua goi wait_permission) + mo khoa cho wait_permission.
        with self._lock:
            self.need_permission = False
            self._permission_event.set()

    def status(self):
        """Tra ve cho trang web — KHONG BAO GIO chua mat khau / ma 2FA."""
        with self._lock:
            return {
                "step": self.step, "step_title": self.step_title,
                "logs": list(self.logs[-60:]), "pin": self.pin,
                "need_appleid": self.need_appleid, "need_2fa": self.need_2fa,
                "need_p12": self.need_p12, "need_udid": self.need_udid,
                "need_ipa": self.need_ipa,
                "need_pair_confirm": self.need_pair_confirm,
                "need_continue": self.need_continue,
                "need_permission": self.need_permission,
                "paired": self.paired,  # v9.8: Pair-Setup da xong
                "lan_pings": self.lan_ping_hits,  # v9.6: so lan fetch /api/ping toi duoc server qua IP Wi-Fi
                "advertising_since": self.advertising_since,  # v10.0: thoi diem bat dau quang ba
                "last_m1_at": self.last_m1_at,  # v10.0: thoi diem M1 gan nhat
                "m3_failures": self.m3_failures,  # v10.0: tong so lan M3 that bai
                "m3_combo": self.m3_combo,  # v10.0: to hop SRP dang dung
                "setup_attempts": self.setup_attempts,  # v10.0: so lan Pair-Setup da thu
                "done": self.done, "error": self.error,
                "device_info": self.device_info,
                "diag": self.diag_result,
            }

    # ---------- cho form tu trang web (thread chay 7 buoc doi) ----------
    def wait_appleid(self, timeout=900):
        with self._lock:
            self.need_appleid = True
            self._appleid_event.clear()
        ok = self._appleid_event.wait(timeout)
        with self._lock:
            self.need_appleid = False
            email, pw = self._apple_email, self._apple_password
            self._apple_password = ""
        if not ok:
            raise TimeoutError("Hết 15 phút chờ nhập Apple ID")
        return email, pw

    def submit_appleid(self, email, password):
        with self._lock:
            self._apple_email = str(email or "").strip()
            self._apple_password = str(password or "")
            self._appleid_event.set()

    def wait_2fa(self, timeout=900):
        with self._lock:
            self.need_2fa = True
            self._twofa_event.clear()
        ok = self._twofa_event.wait(timeout)
        with self._lock:
            self.need_2fa = False
            code = self._twofa_code
            self._twofa_code = ""
        if not ok:
            raise TimeoutError("Hết 15 phút chờ nhập mã 2FA")
        return code

    def submit_2fa(self, code):
        with self._lock:
            self._twofa_code = str(code or "").strip()
            self._twofa_event.set()

    def wait_p12(self, timeout=900):
        with self._lock:
            self.need_p12 = True
            self._p12_event.clear()
        ok = self._p12_event.wait(timeout)
        with self._lock:
            self.need_p12 = False
            pw = self._p12_password
            self._p12_password = ""
        if not ok:
            raise TimeoutError("Hết 15 phút chờ đặt mật khẩu P12")
        return pw

    def submit_p12(self, password):
        with self._lock:
            self._p12_password = str(password or "")
            self._p12_event.set()

    def wait_udid(self, timeout=900):
        with self._lock:
            self.need_udid = True
            self._udid_event.clear()
        ok = self._udid_event.wait(timeout)
        with self._lock:
            self.need_udid = False
            v = self._udid
        if not ok:
            raise TimeoutError("Hết 15 phút chờ nhập UDID")
        return v

    def submit_udid(self, udid):
        with self._lock:
            self._udid = str(udid or "").strip()
            self._udid_event.set()

    def wait_ipa(self, timeout=900):
        with self._lock:
            self.need_ipa = True
            self._ipa_event.clear()
        ok = self._ipa_event.wait(timeout)
        with self._lock:
            self.need_ipa = False
            v = self._ipa_path
        if not ok:
            raise TimeoutError("Hết 15 phút chờ nhập đường dẫn IPA")
        return v

    def submit_ipa(self, path):
        with self._lock:
            self._ipa_path = str(path or "").strip()
            self._ipa_event.set()

    def wait_pair_confirm(self, timeout=300):
        with self._lock:
            self.need_pair_confirm = True
            self._pair_event.clear()
        ok = self._pair_event.wait(timeout)
        with self._lock:
            self.need_pair_confirm = False
        return ok

    def submit_pair_confirm(self):
        with self._lock:
            self._pair_event.set()

    def wait_continue(self, timeout=900):
        with self._lock:
            self.need_continue = True
            self._continue_event.clear()
        ok = self._continue_event.wait(timeout)
        with self._lock:
            self.need_continue = False
            ans = self._continue_answer
        return bool(ok and ans)

    def submit_continue(self, answer):
        with self._lock:
            self._continue_answer = bool(answer)
            self._continue_event.set()


STATE = WebUIState()
_WEBUI_ACTIVE = False


def is_webui_active():
    return _WEBUI_ACTIVE


def publish_pin(pin):
    """sb_pairsetup goi khi tao xong ma PIN — hien len web + PiP."""
    STATE.set_pin(pin)


def register_log_sink():
    """Dang ky de moi log() cua sb_common cung chay vao trang web."""
    try:
        from sb_common import register_log_sink as _reg
        _reg(STATE.add_log)
    except Exception:
        pass


# ---------------- Giao dien web (tieng Viet, mau SignDev) ----------------
WEBUI_HTML = """<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>SignBoot — Cài SignDev</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
  background:linear-gradient(180deg,#BCE6FF 0%,#eaf6ff 55%,#ffffff 100%);
  color:#0b2a3d;min-height:100vh;padding:16px 14px 40px}
.card{background:#fff;border-radius:20px;box-shadow:0 6px 24px rgba(1,92,146,.14);
  padding:18px;margin:0 auto 14px;max-width:560px}
h1{margin:0;font-size:22px;color:#015C92;text-align:center}
.sub{text-align:center;color:#2D82B5;font-size:14px;margin:6px 0 0}
.bar{height:12px;background:#BCE6FF;border-radius:99px;overflow:hidden;margin:14px 0 6px}
.bar>i{display:block;height:100%;background:linear-gradient(90deg,#015C92,#2D82B5);
  border-radius:99px;transition:width .4s}
.stepnow{text-align:center;font-weight:700;font-size:15px;color:#015C92}
.steps{display:flex;gap:6px;margin:12px 0 0}
.steps span{flex:1;text-align:center;font-size:11px;color:#7aa7bf;padding:6px 2px;
  border-radius:99px;background:#eaf6ff}
.steps span.on{background:#015C92;color:#fff;font-weight:700}
.steps span.done{background:#88CDF6;color:#015C92}
.pin{text-align:center;background:linear-gradient(160deg,#015C92,#2D82B5);
  color:#fff;border-radius:20px;padding:18px 10px 14px}
.pin .lbl{font-size:15px;letter-spacing:2px;color:#BCE6FF;font-weight:700}
.pin .num{font-size:64px;font-weight:800;letter-spacing:6px;line-height:1.1;margin:4px 0}
.pin .hint{font-size:13px;color:#BCE6FF}
button{width:100%;border:none;border-radius:16px;padding:15px;font-size:18px;
  font-weight:700;background:#015C92;color:#fff;margin-top:10px}
button.ghost{background:#fff;color:#015C92;border:2px solid #015C92}
button:disabled{background:#88CDF6}
label{display:block;font-weight:700;margin:12px 0 6px;font-size:15px}
input{width:100%;padding:13px 14px;font-size:17px;border:2px solid #88CDF6;
  border-radius:14px;outline:none;background:#f7fcff}
input:focus{border-color:#015C92}
.note{font-size:13px;color:#2D82B5;line-height:1.5}
.err{background:#fde8e8;color:#a11;border-radius:14px;padding:12px;font-weight:700}
.okbox{background:#e6f7ec;color:#146c2e;border-radius:14px;padding:12px;font-weight:700}
video{width:100%;max-width:320px;background:#015C92;border-radius:14px;display:block;margin:0 auto}
pre{white-space:pre-wrap;word-break:break-word;font-size:12.5px;line-height:1.5;
  background:#0b2a3d;color:#BCE6FF;border-radius:14px;padding:12px;
  max-height:260px;overflow:auto;margin:0}
.hidden{display:none}
.warn{background:#fff4d6;color:#7a5200;border-radius:14px;padding:12px;font-size:14px;line-height:1.5}
</style></head>
<body>
<div class="card"><h1>SignBoot — Cài SignDev</h1>
<p class="sub">Chạy 1 lệnh là xong • Dùng Apple ID phụ • Mật khẩu chỉ gửi cho Apple</p>
<div class="bar"><i id="bar" style="width:0%"></i></div>
<div class="stepnow" id="stepnow">Đang chuẩn bị…</div>
<div class="steps" id="steps"></div>
<div class="note" id="device" style="text-align:center;margin-top:8px"></div>
</div>

<div class="card" id="permcard">
<h1 style="font-size:19px">BƯỚC 0 — Cho phép mạng cục bộ</h1>
<p class="note">SignBoot cần quyền <b>Mạng cục bộ</b> thì iPhone mới ghép nối được. Trang này vừa gửi 1 yêu cầu tới địa chỉ Wi-Fi của máy để iOS hiện popup xin quyền.</p>
<p class="note" id="permstatus">Đang gửi yêu cầu mạng cục bộ…</p>
<p class="note" id="lanstatus"></p>
<p class="note"><b>Nếu thấy popup “Cho phép 'a-Shell mini' tìm các thiết bị trên mạng cục bộ?” thì bấm <span style="color:#015C92">CHO PHÉP</span>.</b></p>
<p class="warn"><b>Chú ý — iOS chỉ hỏi 1 lần:</b> nếu trước đây bạn đã bấm <b>TỪ CHỐI</b> thì popup sẽ <b>KHÔNG bao giờ hiện lại nữa</b>, dù chạy tool bao nhiêu lần. Lúc đó phải bật tay: <b>Cài đặt &gt; Quyền riêng tư &amp; Bảo mật &gt; Mạng cục bộ &gt; bật a-Shell lên</b>, rồi quay lại đây bấm nút dưới.</p>
<button id="permbtn" type="button">Đã cho phép — Bắt đầu ghép nối</button>
</div>

<div class="card pin" id="pincard">
<div class="lbl">MÃ PIN GHÉP NỐI</div>
<div class="num" id="pin">------</div>
<div class="hint">Mở Cài đặt &gt; Chế độ nhà phát triển &gt; bấm “Pair with signboot”<br>rồi nhập mã trên khi máy hỏi<br><b>Nếu cửa sổ PiP tự tắt khi quay về a-Shell thì đọc mã ngay tại đây — mã này vẫn đúng.</b></div>
<div class="hint" id="pairhint" style="color:#B3261E;font-weight:bold"></div>
<canvas id="c" width="320" height="180" style="display:none"></canvas>
<video id="v" muted loop playsinline style="position:fixed;width:2px;height:2px;opacity:0.02;left:0;top:0"></video><br>
<audio id="sil" loop></audio>
<button id="pip" type="button">Bật Picture-in-Picture</button>
<p class="hint" id="pipmsg">Bấm nút này 1 lần để cửa sổ PiP hiện mã PIN nổi trên Cài đặt.</p>
</div>

<div class="card hidden" id="paircard">
<h1 style="font-size:19px">Đã bấm “Pair” trong Cài đặt chưa?</h1>
<p class="note">Nếu bạn đã bấm “Pair with signboot” trong Cài đặt, đã nhập mật khẩu máy rồi nhập mã PIN, thì bấm nút dưới để SignBoot chạy tiếp.</p>
<button id="pairbtn" type="button">Tôi đã bấm Pair xong — Chạy tiếp</button>
</div>

<div class="card hidden" id="continuecard">
<h1 style="font-size:19px">Chưa nối được iPhone</h1>
<p class="note">Hãy kiểm tra: LocalDevVPN đã Connect chưa, Wi-Fi đang bật không, a-Shell đã được cấp quyền Mạng cục bộ chưa. Muốn thử tiếp dù chưa nối được không?</p>
<button id="yesbtn" type="button">Thử tiếp</button>
<button id="nobtn" type="button" class="ghost">Dừng lại</button>
</div>

<div class="card hidden" id="applecard">
<h1 style="font-size:19px">Đăng nhập Apple ID</h1>
<p class="note">Nên dùng <b>Apple ID phụ</b>, không dùng Apple ID chính của SideStore. Mật khẩu chỉ gửi cho Apple, không lưu lại.</p>
<label for="email">Email Apple ID</label>
<input id="email" type="email" placeholder="vidu@icloud.com" autocomplete="username">
<label for="pw">Mật khẩu Apple ID</label>
<input id="pw" type="password" placeholder="Mật khẩu" autocomplete="current-password">
<button id="applebtn" type="button">Đăng nhập</button>
<p class="note" id="applemsg"></p>
</div>

<div class="card hidden" id="facard">
<h1 style="font-size:19px">Nhập mã xác thực 2FA</h1>
<p class="note">Apple vừa gửi mã 6 số về thiết bị tin cậy hoặc tin nhắn SMS tới số điện thoại của Apple ID đó. Nhập mã vào đây.</p>
<label for="code">Mã 2FA (6 số)</label>
<input id="code" type="text" inputmode="numeric" maxlength="6" placeholder="123456">
<button id="fabtn" type="button">Xác nhận mã</button>
</div>

<div class="card hidden" id="p12card">
<h1 style="font-size:19px">Đặt mật khẩu cho file P12</h1>
<p class="note">File P12 dùng để SignDev ký app sau này. Đặt một mật khẩu dễ nhớ, ví dụ 123456.</p>
<label for="p12">Mật khẩu P12</label>
<input id="p12" type="password" placeholder="Ví dụ: 123456">
<button id="p12btn" type="button">Lưu mật khẩu P12</button>
</div>

<div class="card hidden" id="udidcard">
<h1 style="font-size:19px">Nhập UDID của máy</h1>
<p class="note">UDID có 40 ký tự. Lấy ở udid.tech hoặc trong SideStore.</p>
<label for="udid">UDID (40 ký tự)</label>
<input id="udid" type="text" maxlength="40" placeholder="00008030-...">
<button id="udidbtn" type="button">Lưu UDID</button>
</div>

<div class="card hidden" id="ipacard">
<h1 style="font-size:19px">Đường dẫn file IPA chưa ký</h1>
<p class="note">File IPA SignDev chưa ký, lấy từ GitHub Artifacts.</p>
<label for="ipa">Đường dẫn IPA</label>
<input id="ipa" type="text" placeholder="/.../SignDev.ipa">
<button id="ipabtn" type="button">Ký file IPA này</button>
</div>

<div class="card hidden" id="donecard"><div class="okbox">Xong rồi! Vào Cài đặt &gt; Cài đặt chung &gt; VPN &amp; Quản lý thiết bị &gt; tin cậy Apple ID, rồi mở SignDev lên dùng. Sau này SignDev tự gia hạn trong tab Apple ID.</div></div>
<div class="card hidden" id="errcard"><div class="err" id="errtext"></div></div>
<div class="card"><h1 style="font-size:17px;text-align:left">Chẩn đoán ghép nối (mock iPhone)</h1><p class="note">Chạy thử handshake + M1 + M2 với một iPhone giả nghiêm ngặt ngay trên máy này (không cần iPhone thật). Nếu chẩn đoán ĐẠT mà máy thật vẫn lỗi, lỗi nằm ở phía máy thật / mạng / a-Shell bị tạm dừng — không phải ở dạng tin host gửi.</p><button id="diagbtn" type="button">Chạy chẩn đoán (mock)</button><pre id="diag">Chưa chạy chẩn đoán.</pre></div>
<div class="card"><h1 style="font-size:17px;text-align:left">Log ghép nối (file pairing.log)</h1><p class="note">Mọi gói tin Pair-Setup (handshake, M1, M2…) đều được ghi ra file pairing.log trong Documents/.signboot/ — file này còn nguyên cả khi tool tắt, không cần copy log trên màn hình. Nếu máy thật vẫn kẹt ở M1, tải file này về gửi cho anh.</p><button id="logbtn" type="button">Tải log ghép nối</button></div>
<div class="card"><h1 style="font-size:17px;text-align:left">Nhật ký chạy</h1><pre id="log">Đang chờ…</pre></div>
<script>
var PIN="------";
var cv=document.getElementById('c'),cx=cv.getContext('2d');
var v=document.getElementById('v');
var _frame=0;
function drawPin(){_frame++;
cx.fillStyle='#015C92';cx.fillRect(0,0,320,180);
// v8.8 (theo siboot/BariStore muc 9): 1 pixel doi mau giua 2 gia tri
// gan den o moi lan ve — de stream luon gui frame moi, WebKit khong
// dung video lai khi a-Shell xuong nen.
cx.fillStyle=(_frame%2?'#010203':'#020103');cx.fillRect(0,0,1,1);
cx.fillStyle='#BCE6FF';cx.font='bold 20px sans-serif';cx.textAlign='center';
cx.fillText(PIN==='------'?'ĐANG CHỜ GHÉP NỐI':'MÃ PIN GHÉP NỐI',160,38);
cx.fillStyle='#fff';cx.font='bold 64px sans-serif';cx.fillText(PIN,160,110);
cx.fillStyle='#88CDF6';cx.font='16px sans-serif';cx.fillText(PIN==='------'?'Mở Cài đặt để Pair…':'SignBoot đang chờ…',160,150);
cx.fillStyle='#2D82B5';cx.fillRect(20,162,280*((Date.now()/1000%5)/5),8);}
// v8.8 (theo siboot): ve bang setInterval 250ms, KHONG dung
// requestAnimationFrame — rAF dung khi trang xuong nen, timer thi van
// chay trong luc media dang phat.
setInterval(drawPin,250);drawPin();
try{v.srcObject=cv.captureStream(8);}catch(e){}
// v8.8 (theo siboot): video KHONG BAO GIO display:none — de o hop
// 2x2 px, opacity 0.02 (WebKit dung frame neu an han). Phat lai khi
// bi pause, khi trang an/hien, va moi 1 giay trong luc o PiP.
// v9.0 (BariStore muc 9 muc 1): BO `autoplay` o the <video> + CHI phat
// lai khi DANG O PiP — WKWebView cua a-Shell khong set
// allowsInlineMediaPlayback nen MOI play() ngoai gesture bam nut deu
// mo FULLSCREEN player tren iPhone, lam PiP tat (dung trieu chung
// "PiP tu dong ngat" o v8.2). keepPlaying() chi dung TRONG gesture bam
// nut PiP (PiP truoc, play() sau); cac duong phat lai nen (pause /
// an-hien trang / moi 1 giay) dung replayIfPip() — chi play() khi
// document.pictureInPictureElement da co.
function keepPlaying(){try{if(v.paused){v.play();}}catch(e){}}
function replayIfPip(){try{if(document.pictureInPictureElement&&v.paused){v.play();}}catch(e){}}
v.addEventListener('pause',function(){setTimeout(replayIfPip,100);});
document.addEventListener('visibilitychange',function(){replayIfPip();});
setInterval(function(){replayIfPip();},1000);
var actx=null;
function startSilentAudio(){
// v8.5: am thanh im lang lap — giu a-Shell song khi user sang Cai dat
// (BariStore: am thanh im lang lap + PiP moi giu duoc a-Shell chay nen;
// afplay tren Python thi a-Shell khong co). Bat trong gesture bam nut
// PiP nen trinh duyet cho chay. Am luong 0.0001: khong nghe duoc nhung
// phien am thanh van mo, iOS kho tam dung app hon.
try{
if(!actx){actx=new (window.AudioContext||window.webkitAudioContext)();}
if(actx.state==='suspended'){actx.resume();}
var len=actx.sampleRate;
var buf=actx.createBuffer(1,len,actx.sampleRate);
var g=actx.createGain();g.gain.value=0.0001;g.connect(actx.destination);
var src=actx.createBufferSource();src.buffer=buf;src.loop=true;src.connect(g);src.start();
return true;}catch(e){return false;}}
function startSilentWav(){
// v8.9 (BariStore muc 9): am thanh im lang DUNG CHUAN la phan tu <audio>
// lap file WAV im lang 1 giay (8kHz, 16-bit mono, toan so 0) — WebAudio
// AudioContext co the khong giu duoc phien am thanh nen cua a-Shell,
// <audio> moi chac chan mo duoc che do audio o nen. Tao WAV ngay trong
// JS (khong can file rieng), bat trong gesture bam nut PiP.
try{
var sr=8000,n=sr,buf=new ArrayBuffer(44+n*2),dv=new DataView(buf);
function ws(o,s){for(var i=0;i<s.length;i++){dv.setUint8(o+i,s.charCodeAt(i));}}
ws(0,'RIFF');dv.setUint32(4,36+n*2,true);ws(8,'WAVE');ws(12,'fmt ');
dv.setUint32(16,16,true);dv.setUint16(20,1,true);dv.setUint16(22,1,true);
dv.setUint32(24,sr,true);dv.setUint32(28,sr*2,true);dv.setUint16(32,2,true);
dv.setUint16(34,16,true);ws(36,'data');dv.setUint32(40,n*2,true);
var a=document.getElementById('sil');a.src=URL.createObjectURL(new Blob([buf],{type:'audio/wav'}));a.loop=true;a.play();return true;
}catch(e){return false;}}
document.getElementById('pip').onclick=function(){
var au=startSilentAudio();
var au2=startSilentWav();
// v8.8 (theo siboot/BariStore muc 9): PiP TRUOC, play() SAU — nguoc
// lai se mo fullscreen tren iPhone. Ca 2 phai goi NGAY trong gesture
// bam nut (khong await truoc), neu van mo fullscreen thi xin lai PiP
// khi webkitpresentationmodechanged.
function _enterPip(){
try{
if(v.webkitSetPresentationMode){v.webkitSetPresentationMode('picture-in-picture');}
else if(v.requestPictureInPicture){v.requestPictureInPicture();}
}catch(e){
try{if(v.requestPictureInPicture){v.requestPictureInPicture();}}catch(e2){}}}
_enterPip();keepPlaying();
v.addEventListener('webkitpresentationmodechanged',function(){
try{if(v.webkitPresentationMode==='fullscreen'){_enterPip();}}catch(e){}});
document.getElementById('pipmsg').textContent='Đã bật PiP — giờ sang Cài đặt để Pair.'+((au||au2)?' Âm thanh im lặng đang chạy để giữ a-Shell sống khi sang Cài đặt.':' (Không bật được âm thanh im lặng — PiP vẫn giữ sống.)');};
function show(id,on){document.getElementById(id).classList.toggle('hidden',!on);}
function post(path,data,msgEl,btn){
if(btn){btn.disabled=true;}
fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify(data||{})}).then(function(r){return r.json();}).then(function(j){
if(btn){btn.disabled=false;}
if(msgEl){msgEl.textContent=j.ok?'Đã nhận — đang chạy tiếp…':'Lỗi: '+(j.error||'không rõ');}
}).catch(function(e){if(btn){btn.disabled=false;}if(msgEl){msgEl.textContent='Lỗi mạng: '+e;}});}
document.getElementById('applebtn').onclick=function(){
post('/api/appleid',{email:document.getElementById('email').value,
password:document.getElementById('pw').value},
document.getElementById('applemsg'),this);
document.getElementById('pw').value='';};
document.getElementById('fabtn').onclick=function(){
post('/api/2fa',{code:document.getElementById('code').value},null,this);};
document.getElementById('p12btn').onclick=function(){
post('/api/p12',{password:document.getElementById('p12').value},null,this);
document.getElementById('p12').value='';};
document.getElementById('udidbtn').onclick=function(){
post('/api/udid',{udid:document.getElementById('udid').value},null,this);};
document.getElementById('ipabtn').onclick=function(){
post('/api/ipa',{path:document.getElementById('ipa').value},null,this);};
document.getElementById('permbtn').onclick=function(){post('/api/permission-ok',{},null,this);};
document.getElementById('pairbtn').onclick=function(){post('/api/pair-confirm',{},null,this);};
document.getElementById('diagbtn').onclick=function(){document.getElementById('diag').textContent='Đang chạy chẩn đoán…';post('/api/diag',{},null,this);}; // ket qua hien qua tick() 1 giay/lan tu /api/status
document.getElementById('logbtn').onclick=function(){window.open('/api/pairing-log','_blank');}; // v9.2: tai file pairing.log (log goi tin Pair-Setup, song ca khi tool tat)
document.getElementById('yesbtn').onclick=function(){post('/api/continue',{answer:true},null,this);};
document.getElementById('nobtn').onclick=function(){post('/api/continue',{answer:false},null,this);};
var stepsEl=document.getElementById('steps');
for(var i=1;i<=7;i++){var s=document.createElement('span');s.textContent='Bước '+i;stepsEl.appendChild(s);}
function tick(){
fetch('/api/status').then(function(r){return r.json();}).then(function(j){
document.getElementById('bar').style.width=Math.round(j.step/7*100)+'%';
document.getElementById('stepnow').textContent=j.step>0?('Bước '+j.step+'/7: '+j.step_title):j.step_title;
var spans=stepsEl.children;
for(var i=0;i<7;i++){spans[i].className=i+1<j.step?'done':(i+1===j.step?'on':'');}
document.getElementById('device').textContent=j.device_info||'';
if(j.pin&&j.pin!==PIN){PIN=j.pin;document.getElementById('pin').textContent=PIN;}
show('pincard',!!j.pin);
// v10.0 — goi y khi quang ba mai ma khong thay may noi toi (thay vi
// de PiP xoay "------" im lang): 30 giay khong co M1 thi hien 3 buoc
// kiem tra; da that bai M3 >= 3 lan va 60 giay khong co M1 thi co the
// iOS tam khoa sau nhieu lan thu — bao doi 1 phut roi bam Pair lai.
var ph=document.getElementById('pairhint');
if(ph){
var now=Date.now()/1000, hint='';
if(!j.paired && (!j.pin || j.pin==='------') && j.advertising_since>0){
var sinceM1=j.last_m1_at>0?(now-j.last_m1_at):(now-j.advertising_since);
var m3txt=j.m3_failures>0?(' (Đã thất bại '+j.m3_failures+' lần M3'+(j.m3_combo?(', '+j.m3_combo):'')+')'):'';
if(j.m3_failures>=3 && sinceM1>60){hint='Máy tạm không phản hồi sau nhiều lần thử'+m3txt+' — đợi 1 phút rồi bấm Pair lại.';}
else if(now-j.advertising_since>30){hint='Chưa thấy máy nối tới — kiểm tra: 1) LocalDevVPN đã bật chưa 2) Wi-Fi còn nối không 3) bấm lại Pair with SignBoot.'+m3txt+(j.setup_attempts>0?(' Đã thử ghép nối '+j.setup_attempts+' lần.'):'');}
}
ph.textContent=hint;ph.style.display=hint?'':'none';}
show('permcard',!!j.need_permission);
show('paircard',!!j.need_pair_confirm && !j.paired); // v9.8: ghep xong roi thi an nut xac nhan Pair — khong can bam them gi nua
show('continuecard',!!j.need_continue);
show('applecard',!!j.need_appleid);
show('facard',!!j.need_2fa);
show('p12card',!!j.need_p12);
show('udidcard',!!j.need_udid);
show('ipacard',!!j.need_ipa);
show('donecard',!!j.done);
show('errcard',!!j.error);
if(j.diag){document.getElementById('diag').textContent=j.diag;}
var ls=document.getElementById('lanstatus');
if(ls){ls.textContent=(typeof j.lan_pings==='number'&&j.lan_pings>0)?('Máy chủ đã nhận '+j.lan_pings+' yêu cầu mạng cục bộ qua Wi-Fi — yêu cầu đã tới được server, kiểm tra xem popup có hiện không.'):'Chưa nhận được yêu cầu mạng cục bộ nào qua Wi-Fi — nếu vẫn 0 thì kiểm tra Wi-Fi rồi tải lại trang.';}
if(j.error){document.getElementById('errtext').textContent='Lỗi: '+j.error;}
document.getElementById('log').textContent=(j.logs||[]).join('\\n')||'Đang chờ…';
}).catch(function(){});}
setInterval(tick,1000);tick();
// v9.4: vua mo trang la fetch ngay toi dia chi Wi-Fi cua may — truy
// cap mang cuc bo TU TRINH DUYET (WKWebView) la cach iOS hien popup
// xin quyen Mang cuc bo cho app chu (a-Shell mini), dung nhu siboot
// chuan bi qua trinh duyet. Loopback (127.0.0.1) thi iOS mien quyen
// nen khong bao gio hien popup — do la ly do v9.3 khong kich hoat duoc.
(function(){
var st=document.getElementById('permstatus');
fetch('/api/lan-url').then(function(r){return r.json();}).then(function(j){
if(!j.lan_url){st.textContent='Không xác định được IP Wi-Fi — kiểm tra Wi-Fi rồi tải lại trang.';return;}
fetch(j.lan_url+'api/ping',{mode:'cors'}).then(function(){
st.textContent='Đã gửi yêu cầu tới '+j.lan_url+' — nếu thấy popup thì bấm CHO PHÉP, rồi bấm nút “Đã cho phép” ở trên.';
}).catch(function(){
st.textContent='Đã gửi yêu cầu mạng cục bộ (trình duyệt báo không tới được '+j.lan_url+' — popup vẫn có thể đã hiện, kiểm tra màn hình rồi bấm CHO PHÉP).';
});
}).catch(function(){st.textContent='Không gửi được yêu cầu mạng cục bộ — thử tải lại trang.';});
})();
</script></body></html>
"""


# v9.1: cac loi "client dong dot ngot" — KHONG BAO GIO duoc in traceback,
# KHONG BAO GIO duoc dung server hay luong ghep noi.
_DISCONNECT_ERRORS = (ConnectionResetError, BrokenPipeError,
                      ConnectionAbortedError)


class _ResilientHTTPServer(ThreadingHTTPServer):
    """v9.1: ThreadingHTTPServer nhung handle_error CHI ghi 1 dong ngan.
    Mac dinh cua socketserver in TOAN BO traceback ra stderr moi khi 1
    request handler nem loi — do la cai traceback dai user thay o IMG_6120
    (ConnectionResetError tu rfile.readline khi trinh duyet noi bo dong
    ket noi luc user roi trang sang Cai dat). RST khi roi trang la binh
    thuong, khong phai loi cua server."""
    daemon_threads = True

    def handle_error(self, request, client_address):
        _kind, exc, _tb = sys.exc_info()
        _addr = client_address[0] if client_address else "?"
        if isinstance(exc, _DISCONNECT_ERRORS):
            _term_log("Web UI: client %s ngat ket noi dot ngot (%s) — "
                      "server van chay" % (_addr, type(exc).__name__))
        elif exc is not None:
            _term_log("Web UI: loi xu ly request tu %s (%s: %s) — "
                      "server van chay" % (_addr, type(exc).__name__, exc))


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass  # khong ghi log request ra terminal

    def handle(self):
        """v9.1: boc TOAN BO xu ly 1 ket noi — client RST giua luc doc
        request line (IMG_6120: rfile.readline nem ConnectionResetError)
        hay giua luc ghi response deu chi dong ket noi do. KHONG de loi
        thoat ra process_request_thread/handle_error (mac dinh in ca
        traceback dai ra terminal)."""
        try:
            super().handle()
        except _DISCONNECT_ERRORS:
            # Client dong dot ngot (user roi trang web sang Cai dat,
            # PiP tat, trinh duyet dong) — binh thuong, khong ghi gi.
            self.close_connection = True
        except Exception as e:
            _term_log("Web UI: loi xu ly request (%s: %s) — server van chay"
                      % (type(e).__name__, e))
            self.close_connection = True

    def _send_json(self, obj, code=200, cors=False):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if cors:
                # v9.4: /api/ping duoc trang fetch tu dia chi Wi-Fi
                # (origin khac 127.0.0.1) — phai cho phep CORS thi
                # trinh duyet moi chap nhan response.
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except _DISCONNECT_ERRORS:
            # v9.1: client dong trong luc ghi response — bo qua, server van chay.
            self.close_connection = True

    def do_OPTIONS(self):
        # v9.4: preflight CORS cho /api/ping (trang fetch cross-origin
        # tu 127.0.0.1 sang IP Wi-Fi).
        try:
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", "0")
            self.end_headers()
        except _DISCONNECT_ERRORS:
            self.close_connection = True

    def _send_html(self):
        data = WEBUI_HTML.encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except _DISCONNECT_ERRORS:
            # v9.1: client dong trong luc ghi trang — bo qua, server van chay.
            self.close_connection = True

    def _send_pairing_log(self):
        """v9.2: tai file pairing.log (log goi tin Pair-Setup, ghi ra
        file o sb_pairsetup — song ca khi tool tat). Tra file dang
        text/plain kem Content-Disposition attachment de trinh duyet
        tai ve thay vi hien. File chua salt/khoa SRP cua phien ghep
        noi (gia tri cong khai, KHONG co PIN/mat khau) — v9.4: server
        nghe ca IP Wi-Fi nen file nay tai duoc tu cung Wi-Fi trong luc
        tool chay; server tat ngay khi tool ket thuc."""
        try:
            from sb_pairsetup import pairing_log_path
            _path = pairing_log_path()
        except Exception:
            _path = None
        if not _path or not os.path.exists(_path):
            self._send_json({"ok": False,
                             "error": "Chưa có file pairing.log — chạy ghép nối một lần rồi tải lại"},
                            404)
            return
        try:
            with open(_path, "rb") as f:
                data = f.read()
        except Exception as e:
            self._send_json({"ok": False, "error": "Không đọc được pairing.log: %s" % e}, 500)
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition",
                             'attachment; filename="pairing.log"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except _DISCONNECT_ERRORS:
            self.close_connection = True

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0 or n > 65536:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except _DISCONNECT_ERRORS:
            # v9.1: client RST giua luc gui body — coi nhu khong co body.
            return {}
        except Exception:
            return {}

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send_html()
        elif self.path == "/api/status":
            self._send_json(STATE.status())
        elif self.path == "/api/lan-url":
            # v9.4: tra dia chi web UI qua IP Wi-Fi de trang fetch toi
            # kich hoat popup quyen Mang cuc bo.
            _lan = STATE.lan_url()
            self._send_json({"ok": bool(_lan), "lan_url": _lan})
        elif self.path == "/api/ping":
            # v9.4: tra loi cho fetch kich hoat quyen Mang cuc bo tu
            # trang (cross-origin 127.0.0.1 -> IP Wi-Fi, can CORS).
            # v9.6: dem + ghi log moi lan fetch toi duoc — de biet yeu
            # cau mang cuc bo co toi that khong (neu dem = 0 thi trang
            # chua bao gio fetch toi duoc, popup khong the hien).
            with STATE._lock:
                STATE.lan_ping_hits += 1
                _n = STATE.lan_ping_hits
            _term_log("Web UI: nhan ping mang cuc bo tu %s (tong %d lan) "
                      "— yeu cau qua IP Wi-Fi da toi server"
                      % (self.client_address[0] if self.client_address else "?", _n))
            self._send_json({"ok": True}, cors=True)
        elif self.path == "/api/pairing-log":
            self._send_pairing_log()
        else:
            self._send_json({"ok": False, "error": "Không tìm thấy trang"}, 404)

    def do_POST(self):
        body = self._read_json()
        try:
            if self.path == "/api/appleid":
                email = str(body.get("email") or "").strip()
                if "@" not in email or not body.get("password"):
                    self._send_json({"ok": False, "error": "Nhập đủ email và mật khẩu Apple ID"})
                else:
                    STATE.submit_appleid(email, body.get("password"))
                    self._send_json({"ok": True})
            elif self.path == "/api/2fa":
                code = str(body.get("code") or "").strip()
                if len(code) < 6:
                    self._send_json({"ok": False, "error": "Mã 2FA phải đủ 6 số"})
                else:
                    STATE.submit_2fa(code)
                    self._send_json({"ok": True})
            elif self.path == "/api/p12":
                if not body.get("password"):
                    self._send_json({"ok": False, "error": "Nhập mật khẩu P12"})
                else:
                    STATE.submit_p12(body.get("password"))
                    self._send_json({"ok": True})
            elif self.path == "/api/udid":
                if len(str(body.get("udid") or "").strip()) < 25:
                    self._send_json({"ok": False, "error": "UDID quá ngắn — kiểm tra lại"})
                else:
                    STATE.submit_udid(body.get("udid"))
                    self._send_json({"ok": True})
            elif self.path == "/api/ipa":
                if not str(body.get("path") or "").strip():
                    self._send_json({"ok": False, "error": "Nhập đường dẫn file IPA"})
                else:
                    STATE.submit_ipa(body.get("path"))
                    self._send_json({"ok": True})
            elif self.path == "/api/pair-confirm":
                STATE.submit_pair_confirm()
                self._send_json({"ok": True})
            elif self.path == "/api/permission-ok":
                # v9.4: user bam "Da cho phep" sau khi bam CHO PHEP o
                # popup Mang cuc bo — cho luong chinh chay tiep.
                STATE.submit_permission()
                self._send_json({"ok": True})
            elif self.path == "/api/diag":
                # v8.7: chay chan doan handshake+M1+M2 vs mock nghiem
                # ngat (lazy import de tranh vong tron import).
                from sb_mockdevice import run_diag
                lines = []
                code = run_diag(sink=lines.append)
                text = "\n".join(lines)
                STATE.set_diag(text)
                self._send_json({"ok": True, "passed": code == 0,
                                 "diag": text})
            elif self.path == "/api/continue":
                STATE.submit_continue(bool(body.get("answer")))
                self._send_json({"ok": True})
            else:
                self._send_json({"ok": False, "error": "Không tìm thấy trang"}, 404)
        except Exception as e:
            self._send_json({"ok": False, "error": str(e)}, 500)


def _serve_forever_guarded(server):
    """v9.1: serve_forever chay o thread rieng — neu no chet vi loi khong
    ngo (vd socket cua server loi) thi ghi 1 dong va thu chay lai 1 lan,
    KHONG de web UI chet im lang trong luc Pair-Setup van chay."""
    try:
        server.serve_forever()
    except Exception as e:
        _term_log("Web UI: server dung dot ngot (%s: %s) — thu khoi dong "
                  "lai 1 lan" % (type(e).__name__, e))
        try:
            server.serve_forever()
        except Exception as e2:
            _term_log("Web UI: khoi dong lai that bai (%s: %s) — trang web "
                      "dung, luong ghep noi van chay o terminal"
                      % (type(e2).__name__, e2))


def start_webui(port=WEBUI_PORT):
    """Khoi dong server web o thread rieng.
    v9.4: bind 0.0.0.0 (nghe ca IP Wi-Fi) de trang fetch toi IP Wi-Fi
    kich hoat duoc popup quyen Mang cuc bo — trang van mo bang
    http://127.0.0.1:port/ nhu cu. Thu port 18080, ban thi doi port ke
    tiep (toi 18089). Tra (server, port, url)."""
    global _WEBUI_ACTIVE
    last_err = None
    for p in range(int(port), int(port) + 10):
        try:
            server = _ResilientHTTPServer((WEBUI_HOST, p), _Handler)
            break
        except Exception as e:
            last_err = e
            continue
    else:
        raise OSError("Khong mo duoc cong web UI 18080-18089: %s" % last_err)
    STATE.port = p
    STATE.url = "http://127.0.0.1:%d/" % p
    # v9.4: lay IP Wi-Fi de trang fetch toi kich hoat popup quyen Mang
    # cuc bo (xem /api/lan-url). Khong co IP thi the quyen van hien
    # huong dan bat tay trong Cai dat.
    try:
        from sb_mdns import detect_wifi_ip
        _ip = detect_wifi_ip()
        if _ip:
            STATE.set_wifi_ip(_ip)
            _term_log("Web UI: IP Wi-Fi %s — trang se fetch toi %s de kich "
                      "hoat popup quyen Mang cuc bo" % (_ip, STATE.lan_url()))
    except Exception as e:
        _term_log("Web UI: khong lay duoc IP Wi-Fi (%s) — the quyen van "
                  "hien huong dan bat tay" % e)
    t = threading.Thread(target=_serve_forever_guarded, args=(server,),
                         daemon=True)
    t.start()
    _WEBUI_ACTIVE = True
    register_log_sink()
    _term_log("Web UI dang chay o %s (chi tren may nay)" % STATE.url)
    return server, p, STATE.url


def auto_open_url(url, popen=None, system=None, webbrowser_open=None):
    """Tu mo URL web UI trong trinh duyet noi bo a-Shell — giong
    sb_keepalive.auto_open_pip_page: internalbrowser -> open ->
    webbrowser, khong bao gio crash. Tra ten cach mo duoc hoac None."""
    import webbrowser
    if popen is None:
        popen = subprocess.Popen
    if system is None:
        system = os.system
    if webbrowser_open is None:
        webbrowser_open = webbrowser.open
    try:
        proc = popen(["internalbrowser", url],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            rc = proc.poll()
        except Exception:
            rc = None
        if rc is None or rc == 0:
            _term_log("Web UI: da tu mo bang internalbrowser")
            return "internalbrowser"
    except Exception as e:
        _term_log("Web UI: internalbrowser khong mo duoc (%s)" % e)
    try:
        if system("open '%s' >/dev/null 2>&1 &" % url.replace("'", "'\\''")) == 0:
            _term_log("Web UI: da tu mo bang open")
            return "open"
    except Exception as e:
        _term_log("Web UI: open khong mo duoc (%s)" % e)
    try:
        if webbrowser_open(url):
            _term_log("Web UI: da tu mo bang trinh duyet")
            return "webbrowser"
    except Exception as e:
        _term_log("Web UI: webbrowser khong mo duoc (%s)" % e)
    return None


def _self_test():
    """Test offline: server khoi dong tren 127.0.0.1, trang chu co tieng
    Viet + nut PiP, /api/status tra JSON co buoc + PIN, POST Apple ID
    duoc nhan ma mat khau KHONG lo ra log/status."""
    import urllib.request
    server, port, url = start_webui(18080)
    try:
        assert url.startswith("http://127.0.0.1:")
        with urllib.request.urlopen(url, timeout=5) as r:
            html = r.read().decode("utf-8")
        assert "SignBoot" in html and "Picture-in-Picture" in html
        assert "MÃ PIN GHÉP NỐI" in html and "Đăng nhập Apple ID" in html
        assert "Bước " in html
        publish_pin("364426")
        STATE.set_step(2, "Ghép nối iPhone (Pair-Setup)")
        STATE.add_log("log test khong chua mat khau")
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            st = json.loads(r.read().decode("utf-8"))
        assert st["pin"] == "364426" and st["step"] == 2
        assert "password" not in json.dumps(st)
        # POST Apple ID: nhan duoc, nhung mat khau khong lo ra status/log.
        req = urllib.request.Request(
            url + "api/appleid",
            data=json.dumps({"email": "test@icloud.com",
                             "password": "MAT-KHAU-BI-MAT-123"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is True
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            st2 = json.loads(r.read().decode("utf-8"))
        blob = json.dumps(st2) + "\n".join(STATE.logs)
        assert "MAT-KHAU-BI-MAT-123" not in blob, "mat khau lo ra status/log!"
        assert st2["need_appleid"] is False  # da co nguoi doi, event da set
        # POST 2FA thieu so -> tu choi ro rang.
        req = urllib.request.Request(
            url + "api/2fa",
            data=json.dumps({"code": "12"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is False
        # v9.1 (a): client RST dot ngot giua request — server KHONG in
        # traceback, van phuc vu request sau (IMG_6120: trinh duyet noi
        # bo dong ket noi khi user roi trang sang Cai dat -> Connection
        # ResetError o rfile.readline -> traceback dai + tool tat).
        # Bat stderr trong luc test de chac chan khong co traceback nao.
        import io
        _errbuf = io.StringIO()
        _old_err = sys.stderr
        sys.stderr = _errbuf
        try:
            # (a1) request do dang (chua xong dong request line) roi RST.
            _raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _raw.connect(("127.0.0.1", port))
            _raw.sendall(b"GET /api/status HT")
            _raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack("ii", 1, 0))
            _raw.close()
            time.sleep(0.5)
            # (a2) ket noi roi dong ngay khong gui gi.
            _raw2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _raw2.connect(("127.0.0.1", port))
            _raw2.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack("ii", 1, 0))
            _raw2.close()
            time.sleep(0.5)
            # (a3) gui xong request day du roi RST truoc khi doc response
            # (tap duong ghi response — BrokenPipe o wfile.write).
            _raw3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _raw3.connect(("127.0.0.1", port))
            _raw3.sendall(b"GET /api/status HTTP/1.1\r\nHost: x\r\n\r\n")
            _raw3.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack("ii", 1, 0))
            _raw3.close()
            time.sleep(0.5)
        finally:
            sys.stderr = _old_err
        assert "Traceback" not in _errbuf.getvalue(), \
            "server van in traceback khi client RST: %s" % _errbuf.getvalue()[:500]
        # Server van song va tra loi sau 3 lan RST lien tiep.
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            st3 = json.loads(r.read().decode("utf-8"))
        assert st3["step"] == 2 and st3["pin"] == "364426"
        # v9.2 (c): GET /api/pairing-log tai duoc file log goi tin
        # (SEND/RECV + hex) — ghi 2 goi tin gia vao file truoc roi tai.
        from sb_pairsetup import _packet_log as _plog
        _plog(1, "->", b"RPPairing" + b"\x00\x05" + b'{"x":1}')
        _plog(1, "<-", b"RPPairing" + b"\x00\x05" + b'{"y":2}')
        with urllib.request.urlopen(url + "api/pairing-log", timeout=5) as r:
            assert r.headers.get("Content-Disposition", "").startswith("attachment"), \
                r.headers.get("Content-Disposition")
            _logdata = r.read().decode("utf-8")
        assert "-> SEND" in _logdata and "<- RECV" in _logdata, _logdata[:500]
        assert "525050616972696e67" in _logdata, "log phai co hex cua 'RPPairing'"
        print("sb_webui self-test: GET /api/pairing-log tai duoc file log goi tin (SEND/RECV + hex) OK")
        print("sb_webui self-test: RST dot ngot x3 (doc/ghi/khong gui gi) — "
              "khong traceback, server van phuc vu OK")
        # v9.4: the xin quyen Mang cuc bo + endpoint kich hoat.
        # Trang co the "BƯỚC 0 — Cho phép mạng cục bộ" + nut
        # "Đã cho phép — Bắt đầu ghép nối"; /api/lan-url tra dia chi
        # Wi-Fi; /api/ping tra ok kem CORS; POST /api/permission-ok
        # mo khoa cho luong chinh.
        assert "BƯỚC 0" in html and "Đã cho phép" in html
        assert "Cho phép mạng cục bộ" in html
        # v9.6: canh bao iOS chi hoi 1 lan + dong trang thai lan_pings.
        assert "chỉ hỏi 1 lần" in html and "TỪ CHỐI" in html, html[:2000]
        assert 'id="lanstatus"' in html
        STATE.set_wifi_ip("192.168.1.4")
        with urllib.request.urlopen(url + "api/lan-url", timeout=5) as r:
            _lan = json.loads(r.read().decode("utf-8"))
        assert _lan["lan_url"] == "http://192.168.1.4:%d/" % port, _lan
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["lan_pings"] == 0
        req = urllib.request.Request(
            url + "api/ping", headers={"Origin": "http://127.0.0.1:%d" % port})
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is True
            assert r.headers.get("Access-Control-Allow-Origin") == "*", \
                "api/ping phai co CORS de trang fetch cross-origin duoc"
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["lan_pings"] == 1, \
                "api/ping phai tang bo dem lan_pings len 1"
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["need_permission"] is True
        req = urllib.request.Request(
            url + "api/permission-ok", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is True
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["need_permission"] is False
        print("sb_webui self-test: the quyen Mang cuc bo + canh bao iOS chi "
              "hoi 1 lan + /api/lan-url + /api/ping (CORS, dem lan_pings) + "
              "/api/permission-ok OK")
        # auto_open: tat ca that bai -> None, khong raise.
        assert auto_open_url(
            url,
            popen=lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("no")),
            system=lambda c: 1,
            webbrowser_open=lambda u: False) is None
        print("sb_webui self-test: server 0.0.0.0 (mo bang 127.0.0.1) + trang tieng Viet + "
              "PIN + POST Apple ID khong lo mat khau + auto-open fallback OK")
        return 0
    finally:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(_self_test())
