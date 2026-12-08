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
#   (3) The xin quyen gon nhe o dau trang: 2 dong ngan + 1 nut lon
#       "Bat dau ghep noi"; luong chinh CHO nut nay (toi da 300 giay,
#       het gio thi canh bao roi chay tiep — quyen co the da duoc cap
#       tu truoc). Neu khong thay popup: 1 dong huong dan vao Cai dat
#       > Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell.
#       v11.0 (web gon): nut nay cung bat PiP + am thanh im lang
#       trong cung 1 lan bam (xem enterPipOnce) — khong con nut PiP
#       rieng; canvas/video/audio nam NGOAI the (khong trong the PIN
#       display:none) de PiP mo duoc ngay tu lan bam dau, truoc ca
#       khi co PIN.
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
# v11.0: DA BO nut "Chay chan doan (mock)" + /api/diag — mock iPhone
# chi co trong repo, khong ship trong goi cai cho khach.
#
# 100% code cua SignDev, viet moi tu dau. Chi dung Python stdlib
# (http.server, khong them thu vien nao). Server nghe 0.0.0.0 tu v9.4
# (de kich hoat popup quyen Mang cuc bo — xem dau file); trang mo bang
# http://127.0.0.1:port/, server tat ngay khi tool ket thuc.
#
# Luong: signboot.py khoi dong server o thread rieng, tu mo trang web
# trong trinh duyet noi bo a-Shell, roi chay 7 buoc o thread chinh.
# v11.0 (web GON): trang chi hien — 1 nut lon "Bat dau ghep noi",
# chi so 7 buoc + 1 dong trang thai, ma PIN 6 so TO khi co PIN, va
# cac form CHI hien khi toi buoc can: Apple ID (buoc 5), ma 2FA, mat
# khau P12, UDID, duong dan IPA. Khong con: nut xac nhan Pair, nut
# tai log, the chan doan, doan van dai. Log 1 dong/buoc nam trong muc
# "Nhat ky" dong san (collapsed); log goi tin day du chi co trong
# file pairing.log (tai qua /api/pairing-log). PiP: canvas 640x352
# captureStream(8), ve 1 khung/giay luc cho (siboot), mo ngay trong
# lan bam nut dau tien.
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
        self.need_continue = False
        self.done = False
        self.error = ""
        # v9.8: Pair-Setup da xong — trang web + PiP phai hien "da
        # ghep noi" thay vi ma PIN cu (loi v9.7: ghep xong roi khong
        # thay gi nua, PiP van hien PIN cu 223707 mai).
        self.paired = False
        self.device_info = ""
        self.url = ""
        self.wifi_ip = ""  # v9.4: IP Wi-Fi cua may (de trang fetch toi, kich hoat popup quyen Mang cuc bo)
        self.port = WEBUI_PORT
        # v11.2: cong + gio bat dau cua server dang chay — trang hien
        # len de user biet minh dang coi dung server nao (loi that
        # IMG_6159/6162: cong 18080 co the bi 1 ban SignBoot cu giu,
        # user coi nham tab web cu thi thay mai buoc 2 du ban moi da
        # ghep xong o cong khac).
        self.server_port = 0
        self.server_started_at = ""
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
        PiP thi doi qua pin.json rieng (write_pin_json("XONG")).
        v11.2 (loi that IMG_6162, 06:03): set_paired truoc day KHONG
        doi step — step van o 2 cho toi khi _rppairing_lockdown_once
        chay toi _set_step(3). Neu Pair-Verify cham, hoac trang web
        khong fetch kip (WKWebView ngung timer luc user sang Cai dat),
        user thay trang dung yen o buoc 2 mai du ghep da xong. Day
        step len 3 NGAY tai M6, truoc khi Pair-Verify bat dau."""
        with self._lock:
            self.pin = ""
            self.paired = True
            self.step = 3
            self.step_title = STEP_TITLES[3]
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
                "need_continue": self.need_continue,
                "need_permission": self.need_permission,
                "paired": self.paired,  # v9.8: Pair-Setup da xong
                "lan_pings": self.lan_ping_hits,  # v9.6: so lan fetch /api/ping toi duoc server qua IP Wi-Fi
                "advertising_since": self.advertising_since,  # v10.0: thoi diem bat dau quang ba
                "last_m1_at": self.last_m1_at,  # v10.0: thoi diem M1 gan nhat
                "m3_failures": self.m3_failures,  # v10.0: tong so lan M3 that bai
                "m3_combo": self.m3_combo,  # v10.0: to hop SRP dang dung
                "setup_attempts": self.setup_attempts,  # v10.0: so lan Pair-Setup da thu
                "server_port": self.server_port,  # v11.2: cong server dang chay (de phat hien tab web cu)
                "server_started_at": self.server_started_at,  # v11.2: gio server bat dau
                "done": self.done, "error": self.error,
                "device_info": self.device_info,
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
button.linklike{width:auto;background:none;color:#BCE6FF;border:none;font-size:13px;font-weight:400;padding:4px 8px;margin-top:6px;text-decoration:underline}
details{max-width:560px;margin:0 auto 14px;background:#fff;border-radius:20px;box-shadow:0 6px 24px rgba(1,92,146,.14);padding:14px 18px}
details summary{font-weight:700;color:#015C92;cursor:pointer;font-size:15px}
details pre{margin-top:10px}
pre{white-space:pre-wrap;word-break:break-word;font-size:12.5px;line-height:1.5;
  background:#0b2a3d;color:#BCE6FF;border-radius:14px;padding:12px;
  max-height:260px;overflow:auto;margin:0}
.hidden{display:none}
</style></head>
<body>
<canvas id="c" width="640" height="352" style="display:none"></canvas>
<video id="v" muted loop playsinline style="position:fixed;width:2px;height:2px;opacity:0.02;left:0;top:0"></video>
<audio id="sil" loop></audio>
<div class="card"><h1>SignBoot — Cài SignDev</h1>
<p class="sub">Chạy 1 lệnh là xong • Dùng Apple ID phụ • Mật khẩu chỉ gửi cho Apple</p>
<div class="bar"><i id="bar" style="width:0%"></i></div>
<div class="stepnow" id="stepnow">Đang chuẩn bị…</div>
<div class="steps" id="steps"></div>
<div class="note" id="srvinfo" style="text-align:center;margin-top:6px"></div>
<div class="note" id="updated" style="text-align:center;margin-top:2px"></div>
<div class="err hidden" id="connwarn" style="margin-top:8px">Trang mất kết nối với tool — tải lại trang.</div>
<div class="note" id="device" style="text-align:center;margin-top:8px"></div>
</div>

<div class="card" id="permcard">
<p class="note" id="permstatus">Đang gửi yêu cầu mạng cục bộ…</p>
<p class="note">Thấy popup “Cho phép a-Shell…” thì bấm <b>CHO PHÉP</b>. iOS chỉ hỏi 1 lần — đã bấm <b>TỪ CHỐI</b> thì bật tay: Cài đặt &gt; Mạng cục bộ &gt; a-Shell.</p>
<button id="permbtn" type="button">Bắt đầu ghép nối</button>
</div>

<div class="card pin hidden" id="pincard">
<div class="lbl">MÃ PIN GHÉP NỐI</div>
<div class="num" id="pin">------</div>
<div class="hint">Cài đặt &gt; Chế độ nhà phát triển &gt; “Pair with signboot” — nhập mật khẩu máy rồi nhập mã này.</div>
<div class="hint" id="pairhint" style="color:#B3261E;font-weight:bold"></div>
<button id="pip" type="button" class="linklike">Bật lại PiP</button>
<p class="hint" id="pipmsg">Picture-in-Picture tự bật khi bấm “Bắt đầu ghép nối”.</p>
</div>


<div class="card hidden" id="continuecard">
<h1 style="font-size:19px">Chưa nối được iPhone</h1>
<p class="note">Kiểm tra VPN / Wi-Fi / quyền Mạng cục bộ rồi thử tiếp?</p>
<button id="yesbtn" type="button">Thử tiếp</button>
<button id="nobtn" type="button" class="ghost">Dừng lại</button>
</div>

<div class="card hidden" id="applecard">
<h1 style="font-size:19px">Đăng nhập Apple ID</h1>
<p class="note">Dùng Apple ID phụ. Mật khẩu chỉ gửi cho Apple.</p>
<label for="email">Email Apple ID</label>
<input id="email" type="email" placeholder="vidu@icloud.com" autocomplete="username">
<label for="pw">Mật khẩu Apple ID</label>
<input id="pw" type="password" placeholder="Mật khẩu" autocomplete="current-password">
<button id="applebtn" type="button">Đăng nhập</button>
<p class="note" id="applemsg"></p>
</div>

<div class="card hidden" id="facard">
<h1 style="font-size:19px">Nhập mã xác thực 2FA</h1>
<p class="note">Apple vừa gửi mã 6 số — nhập vào đây.</p>
<label for="code">Mã 2FA (6 số)</label>
<input id="code" type="text" inputmode="numeric" maxlength="6" placeholder="123456">
<button id="fabtn" type="button">Xác nhận mã</button>
</div>

<div class="card hidden" id="p12card">
<h1 style="font-size:19px">Đặt mật khẩu cho file P12</h1>
<p class="note">Đặt mật khẩu cho file P12 (ví dụ 123456).</p>
<label for="p12">Mật khẩu P12</label>
<input id="p12" type="password" placeholder="Ví dụ: 123456">
<button id="p12btn" type="button">Lưu mật khẩu P12</button>
</div>

<div class="card hidden" id="udidcard">
<h1 style="font-size:19px">Nhập UDID của máy</h1>
<p class="note">UDID 40 ký tự — lấy ở udid.tech hoặc SideStore.</p>
<label for="udid">UDID (40 ký tự)</label>
<input id="udid" type="text" maxlength="40" placeholder="00008030-...">
<button id="udidbtn" type="button">Lưu UDID</button>
</div>

<div class="card hidden" id="ipacard">
<h1 style="font-size:19px">Đường dẫn file IPA chưa ký</h1>
<p class="note">IPA SignDev chưa ký, lấy từ GitHub Artifacts.</p>
<label for="ipa">Đường dẫn IPA</label>
<input id="ipa" type="text" placeholder="/.../SignDev.ipa">
<button id="ipabtn" type="button">Ký file IPA này</button>
</div>

<div class="card hidden" id="donecard"><div class="okbox">Xong rồi! Cài đặt &gt; VPN &amp; Quản lý thiết bị &gt; tin cậy Apple ID, rồi mở SignDev.</div></div>
<div class="card hidden" id="errcard"><div class="err" id="errtext"></div></div>
<details id="logbox"><summary>Nhật ký</summary><pre id="log">Đang chờ…</pre></details>
<script>
var PIN="------";
var cv=document.getElementById('c'),cx=cv.getContext('2d');
var v=document.getElementById('v');
var _frame=0;
// v11.4 — PiP NHE (theo siboot web.html): canvas 640x352 (khong phai
// 1280x720), ve 1 khung/giay khi chua vao PiP, 4 khung/giay khi dang
// o PiP, captureStream(8). NGUYEN NHAN TREO WEB 07:08: canvas 720p
// ve lai lien tuc (gradient + vong nhap nhay + shimmer + chu 200px)
// + encode video 15fps lam day main thread cua WKWebView trong
// a-Shell — bam nut khong duoc xu ly, trang treo tu luc mo. Nen
// gradient xanh SignDev ve 1 LAN ra canvas phu roi blit moi frame
// (re hon ve lai gradient moi lan); moi frame chi ve them: vong
// sang nhap nhay quanh PIN + chu. Tat ca ve TREN canvas, KHONG file
// anh/video ngoai — chay offline trong a-Shell, khong can mang.
var _bg=document.createElement('canvas');_bg.width=640;_bg.height=352;
(function(){var b=_bg.getContext('2d');
var g=b.createLinearGradient(0,0,0,352);
g.addColorStop(0,'#2D82B5');g.addColorStop(0.55,'#015C92');g.addColorStop(1,'#014a75');
b.fillStyle=g;b.fillRect(0,0,640,352);
var r=b.createRadialGradient(320,88,5,320,88,260);
r.addColorStop(0,'rgba(136,205,246,0.35)');r.addColorStop(1,'rgba(136,205,246,0)');
b.fillStyle=r;b.fillRect(0,0,640,352);})();
function _rr(x,y,w,h,r){cx.beginPath();cx.moveTo(x+r,y);cx.arcTo(x+w,y,x+w,y+h,r);cx.arcTo(x+w,y+h,x,y+h,r);cx.arcTo(x,y+h,x,y,r);cx.arcTo(x,y,x+w,y,r);cx.closePath();}
function drawPin(){_frame++;
var t=Date.now()/1000;
cx.drawImage(_bg,0,0);
// Vong sang nhap nhay quanh PIN: khung bo tron, do dam + do day
// dao dong theo sin (chu ky 2 giay).
var pulse=0.5+0.5*Math.sin(t*Math.PI);
cx.strokeStyle='rgba(188,230,255,'+(0.25+0.45*pulse).toFixed(2)+')';
cx.lineWidth=3+2*pulse;_rr(110,102,420,140,24);cx.stroke();
// v8.8 (theo siboot/BariStore muc 9): 1 pixel doi mau giua 2 gia tri
// gan den o moi lan ve — de stream luon gui frame moi, WebKit khong
// dung video lai khi a-Shell xuong nen.
cx.fillStyle=(_frame%2?'#010203':'#020103');cx.fillRect(0,0,1,1);
cx.textAlign='center';
cx.fillStyle='#BCE6FF';cx.font='bold 22px sans-serif';
cx.fillText(PIN==='------'?'ĐANG CHỜ GHÉP NỐI':'MÃ PIN GHÉP NỐI',320,58);
cx.fillStyle='#fff';cx.font='bold 96px sans-serif';cx.fillText(PIN,320,205);
cx.fillStyle='#88CDF6';cx.font='18px sans-serif';cx.fillText(PIN==='------'?'Mở Cài đặt để Pair…':'SignBoot đang chờ…',320,275);}
// v8.8 (theo siboot): ve bang setInterval, KHONG dung
// requestAnimationFrame — rAF dung khi trang xuong nen, timer thi van
// chay trong luc media dang phat. v11.4 (treo web 07:08): CHI ve khi
// DANG O PiP hoac cu 4 lan tick 1 lan (1 khung/giay luc cho) —
// captureStream(8) thay vi 15; canvas 640x352 thay vi 1280x720.
// Tong tai chi bang ~1/16-1/30 ban cu, main thread luon rong de bam nut.
function pipDraw(){
if(document.pictureInPictureElement||_frame%4===0){drawPin();}}
setInterval(pipDraw,250);drawPin();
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
// v11.0 — PiP GAP VAO NUT DAU TIEN (giong siboot: 1 lan bam la xong):
// iOS CHI cho requestPictureInPicture trong gesture bam nut, nen nut
// "Da cho phep — Bat dau ghep noi" (nut dau tien user bam) vua xac
// nhan quyen Mang cuc bo, vua bat am thanh im lang + mo PiP trong
// cung 1 lan bam. Nut PiP cu chi con la nut mo lai du phong (neu PiP
// tu tat), KHONG phai buoc bat buoc nua. PiP loi cung khong chan flow:
// luong chinh van chay tiep khi bam nut.
var _pipEntered=false;
function enterPipOnce(){
// v11.4 (treo web 07:08 — sua lai thu tu PiP theo siboot web.html):
// webkitSetPresentationMode TRUOC (neu co), requestPictureInPicture
// SAU. v11.3 doi thu API chuan truoc la SAI tren WKWebView cua
// a-Shell: API chuan co the tra promise treo / mo fullscreen thay vi
// PiP. Thu tu webkit-first la thu tu siboot dung tren cung WKWebView
// nay. Ca 2 deu best-effort, co try/catch, KHONG chan luong chinh.
try{
if(document.pictureInPictureElement){return true;}
if(v.readyState<2){
document.getElementById('pipmsg').textContent='Video chưa sẵn sàng nên chưa bật được PiP lúc này — ghép nối vẫn chạy, bấm “Bật lại PiP” sau.';
return false;}
var au=startSilentAudio();
var au2=startSilentWav();
// v8.8 (theo siboot/BariStore muc 9): PiP TRUOC, play() SAU — nguoc
// lai se mo fullscreen tren iPhone. Ca 2 phai goi NGAY trong gesture
// bam nut (khong await truoc), neu van mo fullscreen thi xin lai PiP
// khi webkitpresentationmodechanged.
function _enterPip(){
try{
if(v.webkitSetPresentationMode){v.webkitSetPresentationMode('picture-in-picture');}
else if(v.requestPictureInPicture){var _p=v.requestPictureInPicture();if(_p&&_p.catch){_p.catch(function(){});}}
}catch(e){
try{if(v.requestPictureInPicture){var _p2=v.requestPictureInPicture();if(_p2&&_p2.catch){_p2.catch(function(){});}}
else if(v.webkitSetPresentationMode){v.webkitSetPresentationMode('picture-in-picture');}}catch(e2){}}}
_enterPip();
if(!_pipEntered){_pipEntered=true;
v.addEventListener('enterpictureinpicture',function(){keepPlaying();});
v.addEventListener('webkitpresentationmodechanged',function(){
try{if(v.webkitPresentationMode==='fullscreen'){_enterPip();}}catch(e){}});}
document.getElementById('pipmsg').textContent='Đã bật PiP — giờ sang Cài đặt để Pair.'+((au||au2)?' Âm thanh im lặng đang chạy để giữ a-Shell sống khi sang Cài đặt.':' (Không bật được âm thanh im lặng — PiP vẫn giữ sống.)');
return (au||au2);}catch(e){return false;}}
document.getElementById('pip').onclick=function(){enterPipOnce();};
function show(id,on){document.getElementById(id).classList.toggle('hidden',!on);}
// v11.3 (nut "Bắt đầu ghép nối" TREO, 06:50, 2026-12-08): fetch
// KHONG BAO GIO duoc treo vo han — tab web cu (server cu bi treo/
// tat, hoac bi iOS tam dung) lam fetch treo mai, nut bi disabled
// mai, khong co thong bao nao. Moi fetch deu co timeout cung 5 giay
// (AbortController, co san tu iOS 11.3); het gio thi bao loi ro rang
// thay vi im lang. Neu trinh duyet qua cu khong co AbortController
// thi dung fetch thuong (van tot hon treo).
function fetchTimeout(url,opts,ms){
ms=ms||5000;
if(window.AbortController){
var c=new AbortController();
var t=setTimeout(function(){try{c.abort();}catch(e){}},ms);
opts=opts||{};opts.signal=c.signal;
return fetch(url,opts).then(function(r){clearTimeout(t);return r;},function(e){clearTimeout(t);throw e;});
}
return fetch(url,opts);}
function post(path,data,msgEl,btn,onDone){
if(btn){btn.disabled=true;}
fetchTimeout(path,{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify(data||{})},5000).then(function(r){if(!r.ok){throw new Error('HTTP '+r.status);}return r.json();}).then(function(j){
if(btn){btn.disabled=false;}
if(msgEl){msgEl.textContent=j.ok?'Đã nhận — đang chạy tiếp…':'Lỗi: '+(j.error||'không rõ');}
if(onDone){try{onDone(true);}catch(e){}}
}).catch(function(e){if(btn){btn.disabled=false;}if(msgEl){msgEl.textContent='Không liên lạc được với tool ('+(e&&e.name==='AbortError'?'hết 5 giây chờ':'lỗi mạng')+') — tải lại trang.';}if(onDone){try{onDone(false);}catch(e){}}});}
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
// v11.3 (nut TREO 06:50): thu tu moi — (1) PHAN HOI NGAY: doi chu
// nut thanh "Đang bắt đầu…" + disable TRUOC moi viec PiP/audio
// (user thay phan hoi ngay lap tuc, khong tuong trang treo); (2) PiP
// + am thanh best-effort trong chinh gesture nay (khong await, loi
// thi bo qua, KHONG chan POST); (3) POST permission-ok co timeout 5
// giay, hien loi ro o dong trang thai (msgEl = permstatus, khong
// phai null) thay vi im lang; (4) neu luong da bat dau roi (tick gan
// nhat thay need_permission=false) hoac da gui roi thi khong gui
// lai — cho bam lai sau 10 giay neu chang co gi xay ra.
var _permSent=false;
var _lastStatus=null;
document.getElementById('permbtn').onclick=function(){
var b=this, st=document.getElementById('permstatus');
if(_permSent){st.textContent='Đã gửi rồi — đang chờ tool phản hồi…';return;}
if(_lastStatus&&!_lastStatus.need_permission){st.textContent='Đã bắt đầu rồi — đang ghép nối, không cần bấm lại.';return;}
_permSent=true;
var _old=b.textContent;b.disabled=true;b.textContent='Đang bắt đầu…';
st.textContent='Đang bắt đầu ghép nối…';
try{enterPipOnce();}catch(e){}
post('/api/permission-ok',{},st,b,function(ok){
if(ok){setTimeout(function(){_permSent=false;},10000);}
else{_permSent=false;b.textContent=_old;}
});
}; // v11.0: 1 lan bam = xac nhan quyen + bat PiP + bat dau ghep noi
// v11.0 (web gon): nut xac nhan Pair + nut tai log da bo — Pair chay
// tu dong khi M1 toi (khong cho nut), log chi xem o muc Nhat ky dong.
document.getElementById('yesbtn').onclick=function(){post('/api/continue',{answer:true},null,this);};
document.getElementById('nobtn').onclick=function(){post('/api/continue',{answer:false},null,this);};
var stepsEl=document.getElementById('steps');
for(var i=1;i<=7;i++){var s=document.createElement('span');s.textContent='Bước '+i;stepsEl.appendChild(s);}
// v11.2 (loi that IMG_6162, 06:03): trang dung yen o buoc 2 du ghep
// da xong — WKWebView ngung timer/fetch luc user sang Cai dat, va
// fetch loi cu duoc nuot im lang (.catch(function(){})) nen trang cu
// mai. Gio: dem loi fetch lien tiep, >=3 thi bao ro mat ket noi;
// fetch lai NGAY khi quay lai trang (visibilitychange/pageshow/focus)
// thay vi doi tick 1 giay; hien "cap nhat lan cuoi" + cong server de
// biet trang co cu khong; nut "Lam moi" de fetch ngay.
var _fails=0;
function _pad2(n){return ('0'+n).slice(-2);}
function tick(){
fetchTimeout('/api/status',{},5000).then(function(r){if(!r.ok){throw new Error('HTTP '+r.status);}return r.json();}).then(function(j){
try{
_fails=0;
_lastStatus=j;
document.getElementById('connwarn').classList.add('hidden');
var _now=new Date();
document.getElementById('updated').textContent='Cập nhật lần cuối '+_pad2(_now.getHours())+':'+_pad2(_now.getMinutes())+':'+_pad2(_now.getSeconds());
document.getElementById('srvinfo').textContent=j.server_port?('Máy chủ cổng '+j.server_port+' • chạy từ '+(j.server_started_at||'?')):'';
document.getElementById('bar').style.width=Math.round(j.step/7*100)+'%';
document.getElementById('stepnow').textContent=j.step>0?('Bước '+j.step+'/7: '+j.step_title):j.step_title;
var spans=stepsEl.children;
for(var i=0;i<7;i++){spans[i].className=i+1<j.step?'done':(i+1===j.step?'on':'');}
document.getElementById('device').textContent=j.device_info||'';
if(j.pin&&j.pin!==PIN){PIN=j.pin;document.getElementById('pin').textContent=PIN;}
show('pincard',!!j.pin&&!j.paired);
// v10.0 — goi y khi quang ba mai ma khong thay may noi toi (thay vi
// de PiP xoay "------" im lang): 30 giay khong co M1 thi hien 3 buoc
// kiem tra; da that bai M3 >= 3 lan va 60 giay khong co M1 thi co the
// iOS tam khoa sau nhieu lan thu — bao doi 1 phut roi bam Pair lai.
var ph=document.getElementById('pairhint');
if(ph){
var now=Date.now()/1000, hint='';
if(!j.paired && (!j.pin || j.pin==='------') && j.advertising_since>0){
var sinceM1=j.last_m1_at>0?(now-j.last_m1_at):(now-j.advertising_since);
if(j.m3_failures>=3 && sinceM1>60){hint='Máy tạm không phản hồi — đợi 1 phút rồi bấm Pair lại.';}
else if(now-j.advertising_since>30){hint='Chưa thấy máy nối tới — kiểm tra VPN/Wi-Fi rồi bấm lại Pair.';}
}
ph.textContent=hint;ph.style.display=hint?'':'none';}
show('permcard',!!j.need_permission);
show('continuecard',!!j.need_continue);
show('applecard',!!j.need_appleid);
show('facard',!!j.need_2fa);
show('p12card',!!j.need_p12);
show('udidcard',!!j.need_udid);
show('ipacard',!!j.need_ipa);
show('donecard',!!j.done);
show('errcard',!!j.error);
if(j.error){document.getElementById('errtext').textContent='Lỗi: '+j.error;}
document.getElementById('log').textContent=(j.logs||[]).join('\\n')||'Đang chờ…';
}catch(e){_fails++;if(_fails>=3){document.getElementById('connwarn').classList.remove('hidden');}}
}).catch(function(){_fails++;if(_fails>=3){document.getElementById('connwarn').classList.remove('hidden');}
scheduleTick();});
}
// v11.4 (theo siboot web.html): poll THICH UNG — 600ms khi dang ban
// (ghep noi / can nhap / co loi), 1500ms khi yen, 5000ms khi trang an.
// setInterval co dinh 1 giay + fetch 5 giay lam hang doi fetch chong
// len nhau khi server cham, cang lam trang nang them.
var _tickTimer=null;
function scheduleTick(){
var delay=1500;
if(document.hidden){delay=5000;}
else if(_lastStatus&&(_lastStatus.step>=2||_lastStatus.need_appleid||_lastStatus.need_2fa||_lastStatus.need_continue||_lastStatus.error)){delay=600;}
if(_tickTimer){clearTimeout(_tickTimer);}
_tickTimer=setTimeout(tick,delay);}
tick();
document.addEventListener('visibilitychange',function(){if(!document.hidden){tick();}});
document.addEventListener('pageshow',function(){tick();});
window.addEventListener('focus',function(){tick();});
// v11.3: KHONG con nut "Lam moi" — user noi dung ("Fix loi luon
// chu lam nut gi nua"): nut do thua vi tick() da tu chay moi 1 giay
// + fetch lai ngay khi quay lai trang; banner mat ket noi gio bao
// "tai lai trang" thay vi bao bam nut.
// v9.4: vua mo trang la fetch ngay toi dia chi Wi-Fi cua may — truy
// cap mang cuc bo TU TRINH DUYET (WKWebView) la cach iOS hien popup
// xin quyen Mang cuc bo cho app chu (a-Shell mini), dung nhu siboot
// chuan bi qua trinh duyet. Loopback (127.0.0.1) thi iOS mien quyen
// nen khong bao gio hien popup — do la ly do v9.3 khong kich hoat duoc.
(function(){
var st=document.getElementById('permstatus');
fetchTimeout('/api/lan-url',{},5000).then(function(r){return r.json();}).then(function(j){
if(!j.lan_url){st.textContent='Không xác định được IP Wi-Fi — kiểm tra Wi-Fi rồi tải lại trang.';return;}
fetchTimeout(j.lan_url+'api/ping',{mode:'cors'},5000).then(function(){
st.textContent='Đã gửi yêu cầu — thấy popup thì bấm CHO PHÉP rồi bấm “Bắt đầu ghép nối”.';
}).catch(function(){
st.textContent='Không tới được '+j.lan_url+' — popup vẫn có thể đã hiện, kiểm tra màn hình rồi bấm CHO PHÉP.';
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
    # v11.4 (theo siboot web.py): HTTP/1.0 — moi phan hoi dong ket noi
    # luon, khong keep-alive. HTTP/1.1 keep-alive cua ban cu de
    # WKWebView mo nhieu ket noi treo, cang lam trang nang khi server
    # ban. timeout 15 giay cho moi request (HEAD_WAIT cua siboot).
    protocol_version = "HTTP/1.0"
    timeout = 15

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
            # v11.2 (loi that IMG_6159): khong cho trinh duyet cache
            # trang — tai lai trang ma van thay buoc cu thi user tuong
            # tool dung, trong khi server da sang buoc moi.
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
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
            elif self.path == "/api/permission-ok":
                # v9.4: user bam "Da cho phep" sau khi bam CHO PHEP o
                # popup Mang cuc bo — cho luong chinh chay tiep.
                STATE.submit_permission()
                self._send_json({"ok": True})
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


class AlreadyRunning(Exception):
    """Da co 1 ban SignBoot dang chay (server web cu van tra loi) — dung
    chay them ban moi, mo tab web cu ra dung tiep."""


def _running_file():
    try:
        from sb_common import HOME as _HOME
    except Exception:
        _HOME = os.path.expanduser("~")
    return os.path.join(_HOME, "running")


def _live_server_port():
    """Cong cua server web cu neu no van tra loi /api/ping, khong thi None."""
    try:
        with open(_running_file()) as f:
            p = int(f.read().strip())
    except Exception:
        return None
    if not 0 < p < 65536:
        return None
    try:
        import urllib.request
        with urllib.request.urlopen("http://127.0.0.1:%d/api/ping" % p,
                                   timeout=2) as r:
            if r.status == 200:
                return p
    except Exception:
        pass
    return None


def _watch_server(port):
    """v11.4 (theo siboot Web.watch): poll chinh dia chi cua minh moi
    3 giay; 2 lan khong tra loi thi tao lai listener tren CUNG cong
    (server cu chet im — trang cu se thay server moi tra loi lai)."""
    misses = 0
    while True:
        time.sleep(3)
        try:
            import urllib.request
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/api/ping" % port, timeout=2) as r:
                if r.status == 200:
                    misses = 0
                    continue
        except Exception:
            pass
        misses += 1
        if misses >= 2:
            _term_log("Web UI: server cong %d khong tra loi 2 lan — tao lai "
                      "listener tren cung cong" % port)
            try:
                srv = _ResilientHTTPServer((WEBUI_HOST, port), _Handler)
                threading.Thread(target=_serve_forever_guarded, args=(srv,),
                                 daemon=True).start()
                _term_log("Web UI: da tao lai listener cong %d" % port)
                misses = 0
            except Exception as e:
                _term_log("Web UI: tao lai listener cong %d that bai (%s) — "
                          "trang web co the dung yen, chay lai signboot" % (port, e))
                misses = 0


def start_webui(port=WEBUI_PORT):
    """Khoi dong server web o thread rieng.
    v9.4: bind 0.0.0.0 (nghe ca IP Wi-Fi) de trang fetch toi IP Wi-Fi
    kich hoat duoc popup quyen Mang cuc bo — trang van mo bang
    http://127.0.0.1:port/ nhu cu. Thu port 18080, ban thi doi port ke
    tiep (toi 18089). Tra (server, port, url)."""
    global _WEBUI_ACTIVE
    # v11.4 — CHI 1 BAN CHAY: neu server cu van tra loi /api/ping thi
    # DUNG chay them ban moi (loi that v11.2: 2 ban chay 2 cong khac
    # nhau, user coi nham tab cu mai). Bao TO URL cua ban cu ra terminal.
    _live = _live_server_port()
    if _live:
        _term_log("Web UI: DA CO 1 ban SignBoot dang chay o "
                  "http://127.0.0.1:%d/ — mo tab do ra dung tiep, dung "
                  "chay them ban moi (tat tab a-Shell cu truoc neu muon "
                  "chay lai tu dau)" % _live)
        raise AlreadyRunning("http://127.0.0.1:%d/" % _live)
    last_err = None
    for p in range(int(port), int(port) + 10):
        try:
            server = _ResilientHTTPServer((WEBUI_HOST, p), _Handler)
            break
        except Exception as e:
            last_err = e
            if p == int(port):
                # v11.2 (loi that IMG_6159/6162): cong mac dinh 18080
                # bi 1 ban SignBoot cu giu (con tab a-Shell cu dang
                # chay) thi server moi am tham dung cong khac, con
                # user van coi tab web cu (buoc 2, PIN cu) mai — bao
                # TO ra terminal de biet ma tat ban cu.
                _term_log("Web UI: CANH BAO — cong %d dang bi 1 ban SignBoot cu giu (co the con tab a-Shell cu dang chay) — server moi se dung cong khac; neu trang web van dung yen o buoc 2 thi tat tab web cu / chay lai tu dau" % p)
            continue
    else:
        raise OSError("Khong mo duoc cong web UI 18080-18089: %s" % last_err)
    STATE.port = p
    # v11.2: ghi cong + gio bat dau cua server dang chay vao status
    # de trang hien len — user biet minh dang coi dung server nao.
    STATE.server_port = p
    STATE.server_started_at = time.strftime("%H:%M:%S")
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
    # v11.4: ghi cong vao file `running` (siboot) de lan chay sau biet
    # co ban cu dang song; watch thread tu tao lai listener neu chet.
    try:
        with open(_running_file(), "w") as f:
            f.write(str(p))
    except Exception:
        pass
    threading.Thread(target=_watch_server, args=(p,), daemon=True).start()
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
        # v11.4 (treo web 07:08): PiP NHE — canvas 640x352 (khong phai
        # 1280x720), captureStream(8) (khong phai 15), ve theo pipDraw
        # (1 khung/giay luc cho, 4 khung/giay khi o PiP); PiP thu
        # webkitSetPresentationMode TRUOC (siboot), API chuan sau;
        # poll thich ung (scheduleTick: 600ms ban / 1500ms yen /
        # 5000ms an); HTTP/1.0 (khong keep-alive).
        assert 'width="640"' in html and "captureStream(8)" in html
        assert "enterPipOnce" in html and "bold 96px" in html
        assert "pipDraw" in html and "setInterval(pipDraw,250)" in html
        assert "scheduleTick" in html
        assert 'width="1280"' not in html and "captureStream(15)" not in html
        assert "setInterval(drawPin,250)" not in html
        assert "setInterval(tick,1000)" not in html
        # v11.3 (nut "Bắt đầu ghép nối" TREO, 06:50, 2026-12-08):
        # nut phan hoi NGAY ("Đang bắt đầu…") truoc moi viec PiP/audio;
        # moi fetch co timeout cung 5 giay (fetchTimeout + AbortController)
        # de tab web cu / server cu treo khong lam nut bi disabled mai;
        # PiP khong goi play() dong bo sau khi xin PiP (de mo
        # fullscreen); tick() boc try/catch + luu _lastStatus; tat ca API
        # goi bang duong dan tuong doi (khong hardcode cong 18080).
        assert "Đang bắt đầu…" in html and "_permSent" in html
        assert "_lastStatus" in html
        assert "fetchTimeout" in html and "AbortController" in html
        assert "fetchTimeout('/api/status'" in html
        assert "fetchTimeout('/api/lan-url'" in html
        assert "enterpictureinpicture" in html
        assert "post('/api/permission-ok',{},st,b" in html
        # v11.3 (user: "Fix loi luon chu lam nut gi nua"): KHONG them
        # nut moi — nut "Lam moi" cua v11.2 da BO (thua vi tick tu chay
        # + fetch lai khi quay lai trang); PiP thu
        # webkitSetPresentationMode TRUOC (v11.4, theo siboot), API
        # chuan sau; bo qua PiP neu video chua co frame (readyState<2).
        assert 'id="refreshbtn"' not in html, "v11.3 da bo nut Lam moi"
        _ep = html.index("function _enterPip()")
        _wk = html.index("webkitSetPresentationMode", _ep)
        _rq = html.index("requestPictureInPicture", _ep)
        assert _wk < _rq, "PiP phai thu webkit truoc, API chuan sau (v11.4)"
        assert "readyState<2" in html
        print("sb_webui self-test: khong them nut moi (bo nut Lam moi) + "
              "PiP webkit truoc + bo qua PiP neu video chua san sang OK")
        assert "fetch('http" not in html and 'fetch("http' not in html, \
            "API phai goi duong dan tuong doi (cung cong voi trang), khong hardcode URL tuyet doi"
        print("sb_webui self-test: nut Bat dau phan hoi ngay + fetch timeout 5s + "
              "PiP khong play() dong bo + canvas 640x352 1fps luc cho + poll thich ung + API tuong doi OK")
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
        # v11.0 (web gon): chi 1 nut lon "Bắt đầu ghép nối" + 2 dong
        # ngan (popup CHO PHEP / iOS chi hoi 1 lan + bat tay); /api/lan-url
        # tra dia chi Wi-Fi; /api/ping tra ok kem CORS; POST
        # /api/permission-ok mo khoa cho luong chinh.
        assert "Bắt đầu ghép nối" in html and "Mạng cục bộ" in html
        # v9.6: canh bao iOS chi hoi 1 lan + nut PiP chi con la link nho.
        assert "chỉ hỏi 1 lần" in html and "TỪ CHỐI" in html, html[:2000]
        assert 'id="permstatus"' in html and 'id="logbox"' in html
        assert 'id="paircard"' not in html and 'id="logbtn"' not in html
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
        # v11.3 (nut TREO 06:50): POST /api/permission-ok lan 2 van
        # tra ok ngay (khong treo, khong doi), ca 2 lan deu < 2 giay —
        # neu server treo o POST nay thi nut tren trang bi disabled mai.
        import time as _time
        for _i in (1, 2):
            _t0 = _time.time()
            req = urllib.request.Request(
                url + "api/permission-ok", data=b"{}",
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as r:
                assert json.loads(r.read().decode("utf-8"))["ok"] is True
            assert _time.time() - _t0 < 2, \
                "POST /api/permission-ok cham qua %.1fs — nut se treo" % (_time.time() - _t0)
        print("sb_webui self-test: POST /api/permission-ok x2 tra ok ngay (<2s) — nut khong bi treo OK")
        # v11.2 (loi that IMG_6162, 06:03): ghep xong roi trang van
        # dung yen o buoc 2 — set_paired() phai day step len 3 NGAY
        # tai M6 (khong doi _rppairing_lockdown_once), the PIN phai an,
        # va /api/status phai co cong + gio bat dau cua server de biet
        # dang coi dung server nao (cong 18080 co the bi ban cu giu).
        STATE.set_pin("364426")
        STATE.set_step(2, "Ghép nối iPhone (Pair-Setup)")
        STATE.set_paired()
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            st4 = json.loads(r.read().decode("utf-8"))
        assert st4["step"] == 3, "set_paired phai day buoc len 3 ngay, nhan %r" % st4["step"]
        assert st4["paired"] is True and st4["pin"] == "", st4
        assert st4.get("server_port") == port, "status phai co server_port, nhan %r" % st4
        assert st4.get("server_started_at"), "status phai co server_started_at"
        # Trang phai co dong cap nhat lan cuoi + banner
        # mat ket noi + fetch lai khi quay lai trang + an the PIN khi
        # da paired; HTML khong duoc cache. v11.3: nut "Lam moi" da bo
        # (user: "Fix loi luon chu lam nut gi nua") — chi con dong
        # "cap nhat lan cuoi" + banner bao "tai lai trang".
        assert 'id="updated"' in html
        assert 'id="connwarn"' in html and 'id="srvinfo"' in html
        assert 'id="refreshbtn"' not in html
        assert "visibilitychange" in html and "pageshow" in html
        assert "addEventListener('focus'" in html
        assert "show('pincard',!!j.pin&&!j.paired)" in html
        with urllib.request.urlopen(url, timeout=5) as r:
            assert "no-store" in (r.headers.get("Cache-Control") or ""), \
                "trang phai co Cache-Control: no-store"
        print("sb_webui self-test: set_paired day buoc len 3 ngay + the PIN "
              "an khi paired + status co cong/gio server + "
              "cap nhat lan cuoi + banner mat ket noi + fetch lai khi quay "
              "lai trang + HTML no-store OK")
        # v11.4 (treo web 07:08 — test (a)+(b)): server THAT + luong
        # chay gia (mo phong luong 7 buoc dang ban: tinh SRP nang +
        # doi socket) — trong luc luong chay, 20 request /api/status
        # dong thoi phai tra ve het trong < 1 giay moi request (server
        # khong duoc dung vi luong chay giu lock/GIL), va POST
        # /api/permission-ok phai tra ve < 1 giay (khong chay luong
        # trong request handler).
        import threading as _th2
        _busy = {"stop": False}

        def _busy_flow():
            import hashlib as _hl
            while not _busy["stop"]:
                # Tinh nang kieu SRP 3072-bit + cap nhat status lien tuc.
                pow(65537, 123456789, (1 << 3072) - 1)
                STATE.add_log("luong chay gia dang ban")
                _time.sleep(0.01)

        _bt = _th2.Thread(target=_busy_flow, daemon=True)
        _bt.start()
        try:
            _lat = []
            _errs = []

            def _hammer(i):
                try:
                    _t0 = _time.time()
                    with urllib.request.urlopen(url + "api/status", timeout=5) as r:
                        assert json.loads(r.read().decode("utf-8"))["step"] >= 0
                    _lat.append(_time.time() - _t0)
                except Exception as e:
                    _errs.append(e)

            # 10 request dong thoi (trang that chi co 2-3 fetch chong
            # nhau; 20 thread tren VM dung chung 1.5 CPU gay nhieu
            # lap lich thread phia client ~1s, khong phai loi server —
            # do bang sequential: 1-2ms).
            _threads = [_th2.Thread(target=_hammer, args=(i,), daemon=True)
                        for i in range(10)]
            for _x in _threads:
                _x.start()
            for _x in _threads:
                _x.join(timeout=10)
            assert not _errs, "status bi loi trong luc luong chay: %r" % (_errs[:2],)
            assert len(_lat) == 10, "chi nhan duoc %d/10 status" % len(_lat)
            assert max(_lat) < 1.0, "status cham nhat %.2fs (> 1s) trong luc luong chay" % max(_lat)
            _t0 = _time.time()
            req = urllib.request.Request(
                url + "api/permission-ok", data=b"{}",
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as r:
                assert json.loads(r.read().decode("utf-8"))["ok"] is True
            assert _time.time() - _t0 < 1.0, \
                "POST permission-ok cham %.2fs trong luc luong chay" % (_time.time() - _t0)
        finally:
            _busy["stop"] = True
            _bt.join(timeout=5)
        print("sb_webui self-test: server van tra /api/status <1s x10 dong "
              "thoi + POST permission-ok <1s trong luc luong chay ban OK")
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
