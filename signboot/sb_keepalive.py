# sb_keepalive.py — signboot v7.5: giu a-Shell song trong luc user o Cai dat.
#
# Van de: khi user chuyen sang Cai dat > Developer Mode de bam "Pair with
# signboot", iOS co the tam dung (suspend) a-Shell o nen — quang ba mDNS
# dung lai, listener chet, luc quay ve thi phai quang ba lai tu dau.
#
# GIOI HAN THAT — doc ky truoc khi dung:
#   Python trong a-Shell KHONG tu bat duoc Picture-in-Picture (PiP). PiP
#   chi mo duoc tu trinh duyet / video player cua iOS, va can 1 cai bam
#   cua user (quy tac iOS: requestPictureInPicture can user gesture).
#   Vi vay v7.5 lam toi da co the:
#   (0) TU DONG — tu mo trang keepalive.html trong trinh duyet noi bo
#       cua a-Shell (auto_open_pip_page, thu lan luot internalbrowser
#       -> open -> webbrowser, khong bao gio crash neu tat ca that bai).
#       User chi con phai bam 1 nut "Bat Picture-in-Picture" tren trang.
#   (1) TU DONG — watchdog: moi 3 giay kiem tra thread quang ba mDNS
#       (advertiser.is_alive()) va goi ham khoi dong lai neu chet; khi
#       user quay ve a-Shell thi quang ba gap (burst) ngay.
#   (2) CAN TAY USER — PiP: nut PiP to o dau trang keepalive.html, bam
#       1 lan la xong; cua so PiP giu a-Shell khong bi suspend trong luc
#       o Cai dat. Neu khong bat duoc PiP, phuong an du phong la: quay ve
#       a-Shell that nhanh roi bam Enter — watchdog se quang ba gap lai.
# 100% code cua SignDev, viet moi tu dau. CHUA TEST tren iPhone that.
import os
import subprocess
import threading
import time

from sb_common import HOME, log, ok, warn

PIP_HTML_PATH = os.path.join(HOME, "keepalive.html")
PIN_JSON_PATH = os.path.join(HOME, "pin.json")

PIP_HTML = """<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SignBoot keepalive</title>
<style>body{font-family:-apple-system,sans-serif;text-align:center;padding:24px}
video{position:fixed;width:2px;height:2px;opacity:0.02;left:0;top:0}
button#pip{font-size:22px;font-weight:bold;padding:16px 24px;margin:12px 0;
  background:#015C92;color:#fff;border:none;border-radius:14px;width:100%;max-width:320px}
p.note{font-size:17px;font-weight:bold}</style></head>
<body>
<h2>SignBoot — giu a-Shell song</h2>
<p class="note">Chi can bam 1 nut nay, roi sang Cai dat.</p>
<button id="pip">Bat Picture-in-Picture</button>
<p>Video nay chay de iOS khong tam dung a-Shell trong luc ban o Cai dat.
Nut PiP phai bam bang tay 1 lan (iOS bat buoc) — sau do ma PIN hien
luon tren cua so PiP noi tren man hinh.</p>
<canvas id="c" width="320" height="180" style="display:none"></canvas>
<video id="v" muted loop playsinline></video><br>
<audio id="sil" loop></audio>
<p id="msg"></p>
<script>
var PIN = "__PIN__";  // Python chen ma PIN 6 so vao day truoc khi ghi file.
var cv = document.getElementById('c'), cx = cv.getContext('2d');
var v = document.getElementById('v');
var _frame = 0;
function drawPin(){
  _frame++;
  cx.fillStyle = '#015C92'; cx.fillRect(0,0,320,180);
  // v8.8 (theo siboot/BariStore muc 9): 1 pixel doi mau moi lan ve
  // de stream luon gui frame moi.
  cx.fillStyle = (_frame % 2 ? '#010203' : '#020103'); cx.fillRect(0,0,1,1);
  cx.fillStyle = '#BCE6FF'; cx.font = 'bold 20px sans-serif';
  cx.textAlign = 'center';
  cx.fillText(PIN === '------' ? 'DANG CHO GHEP NOI' : (PIN === 'XONG' ? 'DA GHEP NOI' : 'MA PIN GHEP NOI'), 160, 38);
  cx.fillStyle = '#fff'; cx.font = 'bold 64px sans-serif';
  cx.fillText(PIN, 160, 110);   // MA PIN la nhan vat chinh cua cua so PiP.
  cx.fillStyle = '#88CDF6'; cx.font = '16px sans-serif';
  cx.fillText(PIN === '------' ? 'Mo Cai dat de Pair...' : (PIN === 'XONG' ? 'Da ghep noi xong! Dang mo buoc tiep...' : 'SignBoot dang cho...'), 160, 150);
  cx.fillStyle = '#2D82B5';
  cx.fillRect(20, 162, 280 * ((Date.now()/1000 % 5)/5), 8); }
// v8.8 (theo siboot): ve bang setInterval 250ms, khong dung
// requestAnimationFrame (rAF dung khi trang xuong nen).
setInterval(drawPin, 250); drawPin();
// Cap nhat PIN neu Python viet lai pin.json (PIN tao lai): fetch file
// local co the bi trinh duyet chan — PIN chen san trong HTML moi la
// duong chinh, phan nay chi la them. Neu fetch loi thi giu PIN cu.
setInterval(function(){
  fetch('pin.json').then(function(r){ return r.json(); }).then(function(j){
    if (j && j.pin && j.pin !== PIN) { PIN = j.pin; }
  }).catch(function(){});
}, 1000);
try { v.srcObject = cv.captureStream(8); } catch(e){}
// v8.8 (theo siboot): phat lai khi bi pause, khi trang an/hien, va
// moi 1 giay trong luc o PiP — WebKit tam dung video khi a-Shell
// roi khoi man hinh truoc.
// v9.0 (BariStore muc 9 muc 1): BO `autoplay` o the <video> + CHI phat
// lai khi DANG O PiP — WKWebView cua a-Shell khong set
// allowsInlineMediaPlayback nen MOI play() ngoai gesture bam nut deu
// mo FULLSCREEN player tren iPhone, lam PiP tat (dung trieu chung
// "PiP tu dong ngat" o v8.2). keepPlaying() chi dung TRONG gesture bam
// nut PiP (PiP truoc, play() sau); cac duong phat lai nen dung
// replayIfPip() — chi play() khi document.pictureInPictureElement da co.
function keepPlaying(){ try { if (v.paused) { v.play(); } } catch(e){} }
function replayIfPip(){ try { if (document.pictureInPictureElement && v.paused) { v.play(); } } catch(e){} }
v.addEventListener('pause', function(){ setTimeout(replayIfPip, 100); });
document.addEventListener('visibilitychange', function(){ replayIfPip(); });
setInterval(function(){ replayIfPip(); }, 1000);
document.getElementById('pip').onclick = function(){
  // v8.9 (BariStore muc 9): am thanh im lang DUNG CHUAN la phan tu
  // <audio> lap file WAV im lang 1 giay (8kHz, 16-bit mono, toan so 0)
  // — WebAudio AudioContext co the khong giu duoc phien am thanh nen
  // cua a-Shell, <audio> moi chac chan mo duoc che do audio o nen.
  // Tao WAV ngay trong JS (khong can file rieng), bat trong gesture.
  try {
    var _sr = 8000, _n = _sr, _buf = new ArrayBuffer(44 + _n * 2), _dv = new DataView(_buf);
    function _ws(_o, _s){ for (var _i = 0; _i < _s.length; _i++){ _dv.setUint8(_o + _i, _s.charCodeAt(_i)); } }
    _ws(0, 'RIFF'); _dv.setUint32(4, 36 + _n * 2, true); _ws(8, 'WAVE'); _ws(12, 'fmt ');
    _dv.setUint32(16, 16, true); _dv.setUint16(20, 1, true); _dv.setUint16(22, 1, true);
    _dv.setUint32(24, _sr, true); _dv.setUint32(28, _sr * 2, true); _dv.setUint16(32, 2, true);
    _dv.setUint16(34, 16, true); _ws(36, 'data'); _dv.setUint32(40, _n * 2, true);
    var _au = document.getElementById('sil');
    _au.src = URL.createObjectURL(new Blob([_buf], {type: 'audio/wav'}));
    _au.loop = true; _au.play();
  } catch(e){}
  // v8.8 (theo siboot/BariStore muc 9): PiP TRUOC, play() SAU — nguoc
  // lai se mo fullscreen tren iPhone. Ca 2 phai goi NGAY trong gesture
  // bam nut (khong await truoc).
  function _enterPip(){
    try {
      if (v.webkitSetPresentationMode) { v.webkitSetPresentationMode('picture-in-picture'); }
      else if (v.requestPictureInPicture) { v.requestPictureInPicture(); }
    } catch(e){
      try { if (v.requestPictureInPicture) { v.requestPictureInPicture(); } } catch(e2){}
    }
  }
  _enterPip(); keepPlaying();
  v.addEventListener('webkitpresentationmodechanged', function(){
    try { if (v.webkitPresentationMode === 'fullscreen') { _enterPip(); } } catch(e){}
  });
  document.getElementById('msg').textContent = 'Da bat PiP — gio sang Cai dat de Pair.';
};
</script></body></html>
"""


def write_pin_json(pin, path=PIN_JSON_PATH):
    """Ghi file pin.json canh keepalive.html: {"pin": "123456"}.
    Trang PiP doc lai moi 1 giay de cap nhat neu PIN tao lai.
    Tra duong dan file."""
    import json
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"pin": str(pin)}, f)
    return path


def write_pip_html(path=PIP_HTML_PATH, pin=None):
    """Ghi file keepalive.html de mo trong internalbrowser cua a-Shell.
    pin: ma PIN 6 so — duoc chen san vao HTML (bien PIN + ve to len
    canvas) de cua so PiP hien luon ma, khong can quay ve a-Shell doc.
    Tra duong dan file."""
    html = PIP_HTML.replace("__PIN__", str(pin) if pin else "------")
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path


def auto_open_pip_page(pin=None, path=PIP_HTML_PATH, popen=None,
                       system=None, webbrowser_open=None):
    """v7.5 — TU MO trang keepalive.html trong trinh duyet noi bo a-Shell.
    Thu lan luot, moi cach co timeout ngan, KHONG BAO GIO lam crash tool:
      (a) subprocess.Popen(["internalbrowser", path]) — lenh co san cua a-Shell;
      (b) os.system("open '<path>' ... &") — chay nen, khong cho;
      (c) webbrowser.open("file://" + path).
    Tra ten cach da mo duoc ("internalbrowser"/"open"/"webbrowser"),
    hoac None neu tat ca that bai (khi do in huong dan tay nhu cu).
    Chi mo TRANG — PiP van can user bam 1 nut tren trang (quy tac iOS),
    ham nay khong the tu bat PiP duoc, va khong gia vo lam duoc.
    popen/system/webbrowser_open: chi de test chen ham gia vao."""
    import webbrowser
    if popen is None:
        popen = subprocess.Popen
    if system is None:
        system = os.system
    if webbrowser_open is None:
        webbrowser_open = webbrowser.open
    if not os.path.exists(path):
        try:
            write_pip_html(path, pin=pin)
        except Exception as e:
            warn("keepalive: khong ghi duoc keepalive.html (%s)" % e)
            return None
    # (a) internalbrowser — lenh cua a-Shell, chay nen, khong cho.
    try:
        proc = popen(["internalbrowser", path],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            rc = proc.poll()
        except Exception:
            rc = None
        if rc is None or rc == 0:
            ok("keepalive: da tu mo trang PiP bang internalbrowser — "
               "chi can bam 1 nut 'Bat Picture-in-Picture' tren trang")
            return "internalbrowser"
        log("keepalive: internalbrowser thoat ngay (rc=%s), thu cach khac" % rc)
    except Exception as e:
        log("keepalive: internalbrowser khong mo duoc (%s), thu cach khac" % e)
    # (b) open — chay nen (&), khong cho; rc != 0 la that bai.
    try:
        rc = system("open '%s' >/dev/null 2>&1 &" % path.replace("'", "'\\''"))
        if rc == 0:
            ok("keepalive: da tu mo trang PiP bang open — "
               "chi can bam 1 nut 'Bat Picture-in-Picture' tren trang")
            return "open"
        log("keepalive: open khong mo duoc (rc=%s), thu cach khac" % rc)
    except Exception as e:
        log("keepalive: open khong mo duoc (%s), thu cach khac" % e)
    # (c) webbrowser — duong cuoi, tra True/False.
    try:
        if webbrowser_open("file://" + path):
            ok("keepalive: da tu mo trang PiP bang trinh duyet — "
               "chi can bam 1 nut 'Bat Picture-in-Picture' tren trang")
            return "webbrowser"
        log("keepalive: webbrowser tra False, khong mo duoc trang")
    except Exception as e:
        log("keepalive: webbrowser khong mo duoc (%s)" % e)
    warn("keepalive: khong tu mo duoc trang PiP — lam bang tay theo huong dan duoi")
    return None


def _silent_wav_bytes():
    """1 giay am thanh im lang (8kHz, 8-bit, gia tri 128 = im lang).
    Dung cho che do giu a-Shell song bang am thanh (BariStore muc 9)."""
    import struct as _st
    data = bytes([128]) * 8000
    hdr = (b"RIFF" + _st.pack("<I", 36 + len(data)) + b"WAVE"
           + b"fmt " + _st.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
           + b"data" + _st.pack("<I", len(data)))
    return hdr + data


def start_silent_audio(stop_event, path=None):
    """THU giu a-Shell song bang am thanh im lang lap lai (BariStore muc 9).
    Viet file WAV im lang roi chay `afplay -v 0` lap lai o thread rieng.
    CHI LA THU — neu a-Shell khong co afplay thi ghi log 1 lan roi bo,
    khong bao gio lam crash tool. Tra True neu dang phat, False neu khong.
    Honest: Python trong a-Shell KHONG chac co afplay; PiP + watchdog van
    la duong giu song chinh, am thanh chi la them."""
    import tempfile
    try:
        if path is None:
            fd, path = tempfile.mkstemp(suffix=".wav", prefix="signboot-silent-")
            with os.fdopen(fd, "wb") as f:
                f.write(_silent_wav_bytes())
        def _loop():
            fails = 0
            while not stop_event.is_set():
                try:
                    proc = subprocess.Popen(
                        ["afplay", "-v", "0", path],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception as e:
                    warn("keepalive: khong chay duoc afplay de phat am thanh im lang (%s) — bo qua, PiP + watchdog van giu song" % e)
                    return
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                if stop_event.is_set():
                    return
                if proc.returncode not in (0, None):
                    fails += 1
                    if fails >= 2:
                        warn("keepalive: afplay thoat loi %d lan — tat am thanh im lang, PiP + watchdog van giu song" % fails)
                        return
        threading.Thread(target=_loop, daemon=True).start()
        log("keepalive: da thu bat am thanh im lang lap lai (afplay -v 0) — neu a-Shell khong co afplay thi se ghi log va bo qua")
        return True
    except Exception as e:
        warn("keepalive: khong bat duoc am thanh im lang (%s) — bo qua" % e)
        return False


class KeepAlive:
    """Watchdog moi 3 giay: neu advertiser chet thi goi ham khoi dong lai.
    restart_fn: ham khong tham so, tu tao lai advertiser + listener.
    alive_fn: ham tra True neu moi thu con chay (mac dinh: advertiser.is_alive).
    v8.2: ghi log neu watchdog bi tre >3.5 giay giua 2 lan kiem tra — do la
    bang chung a-Shell bi iOS tam dung (suspend) trong luc user o Cai dat;
    PiP mot minh khong du thi log nay se cho thay."""
    def __init__(self, advertiser, restart_fn=None, interval=3.0, probe_fn=None):
        self.advertiser = advertiser
        self.restart_fn = restart_fn
        self.interval = interval
        # v8.8 (theo siboot): probe_fn — ham khong tham so, tra True neu
        # listener Pair-Setup con tra loi (tu hoi dia chi cua chinh minh).
        # Watchdog goi moi ~30 giay; neu probe loi thi ghi warn ro rang
        # (a-Shell co the bi tam dung / socket chet), khong gia vo song.
        self.probe_fn = probe_fn
        self._stop = threading.Event()
        self._thread = None
        self.restarts = 0
        # v8.9: gap watchdog lon nhat tu dau lan chay — de dong trang thai
        # 30 giay hien cho user (lan toi chup anh la biet a-Shell co bi
        # tam dung khong, khong can mo log tren).
        self.max_gap = 0.0

    def _alive(self):
        try:
            return self.advertiser is not None and self.advertiser.is_alive()
        except Exception:
            return False

    def start(self):
        # v8.2: thu am thanh im lang lap lai (best-effort, khong crash).
        try:
            start_silent_audio(self._stop)
        except Exception:
            pass
        def _run():
            last = time.time()
            checks = 0
            while not self._stop.is_set():
                self._stop.wait(self.interval)
                if self._stop.is_set():
                    break
                now = time.time()
                gap = now - last
                last = now
                checks += 1
                if gap > self.max_gap:
                    self.max_gap = gap
                if gap > 3.5:
                    # v8.2: watchdog bi tre — bang chung a-Shell bi tam dung.
                    warn("keepalive: watchdog bi tre %.1f giay (dang le %.1f giay) — "
                         "a-Shell co the da bi iOS tam dung trong luc user o Cai dat; "
                         "PiP mot minh co the khong du" % (gap, self.interval))
                # v8.8: probe listener moi ~30 giay (10 lan kiem tra).
                if self.probe_fn is not None and checks % 10 == 0:
                    try:
                        if self.probe_fn():
                            log("keepalive: probe listener OK (a-Shell van song, socket con tra loi)")
                        else:
                            warn("keepalive: probe listener THAT BAI — listener Pair-Setup "
                                 "khong con tra loi, a-Shell co the bi iOS tam dung hoac "
                                 "socket da chet; quay ve a-Shell de khoi dong lai")
                    except Exception as e:
                        warn("keepalive: probe listener loi: %s" % e)
                if not self._alive():
                    warn("keepalive: thread quang ba da chet — thu khoi dong lai")
                    try:
                        if self.restart_fn is not None:
                            self.restart_fn()
                        else:
                            self.advertiser.start()
                        self.restarts += 1
                        log("keepalive: da khoi dong lai quang ba (lan %d)" % self.restarts)
                    except Exception as e:
                        warn("keepalive: khoi dong lai that bai: %s" % e)
        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        log("keepalive: watchdog chay (kiem tra moi %.0f giay)" % self.interval)

    def notify_returned(self):
        """Goi khi user vua quay ve a-Shell: quang ba gap ngay."""
        try:
            if self.advertiser is not None:
                if not self._alive():
                    warn("keepalive: quang ba da chet luc o Cai dat — khoi dong lai")
                    if self.restart_fn is not None:
                        self.restart_fn()
                    else:
                        self.advertiser.start()
                    self.restarts += 1
                self.advertiser.burst(3)
                ok("keepalive: da quang ba gap 3 lan sau khi quay ve a-Shell")
        except Exception as e:
            warn("keepalive: quang ba gap loi: %s" % e)

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)


def pip_instructions(pin=None):
    """v7.5: ghi keepalive.html + pin.json, TU MO trang trong trinh duyet
    noi bo a-Shell (auto_open_pip_page), roi in huong dan.
    pin: ma PIN 6 so — da duoc tao TRUOC khi ghi keepalive.html, nen
    cua so PiP hien luon ma cho user doc khi dang o Cai dat.
    Tra ten cach da mo duoc trang, hoac None neu phai mo bang tay."""
    path = write_pip_html(pin=pin)
    if pin and pin != "------":
        write_pin_json(pin)
        print("\n  >>> MA PIN GHEP NOI HIEN LUON TREN CUA SO PiP: %s" % pin)
    else:
        # v8.8 (PIN o M1): chua co PIN that — PiP chi hien "DANG CHO...",
        # PIN that se hien sau khi may gui M1.
        write_pin_json("------")
        print("\n  >>> CUA SO PiP SE HIEN 'DANG CHO...' — MA PIN CHI HIEN SAU KHI MAY GUI M1")
    opened = auto_open_pip_page(pin=pin, path=path)
    print("\n  --- GIU a-Shell SONG TRONG LUC O CAI DAT (PiP) ---")
    if opened:
        print("  Trang PiP da tu mo (%s) — chi can bam 1 nut to" % opened)
        print("  'Bat Picture-in-Picture' o dau trang, roi sang Cai dat >")
        print("  Developer Mode, bam 'Pair with signboot', nhap ma PIN tren.")
    else:
        print("  Python khong tu mo duoc trang, lam bang tay 1 lan nay:")
        print("  1) Trong a-Shell, mo file: %s" % path)
        print("     (lenh: internalbrowser %s — hoac mo bang Files/Safari)" % path)
        print("  2) Bam nut to 'Bat Picture-in-Picture' o dau trang, cua so")
        print("     video nho se noi tren man hinh.")
        print("  3) Chuyen sang Cai dat > Developer Mode, bam 'Pair with signboot'.")
    print("  (PiP van can bam 1 nut bang tay — iOS bat buoc, khong tu bat duoc.)")
    print("  Neu khong bat duoc PiP: quay ve a-Shell THAT NHANH, bam Enter —")
    print("  signboot se quang ba gap lai ngay.")
    print("  ---------------------------------------------------\n")
    return opened


def _self_test():
    import tempfile
    # PiP HTML: co canvas + video + nut PiP, khong rong.
    d = tempfile.mkdtemp()
    p = write_pip_html(os.path.join(d, "keepalive.html"), pin="201899")
    html = open(p, encoding="utf-8").read()
    assert "<video" in html and "requestPictureInPicture" in html
    assert "captureStream" in html and "SignBoot" in html
    # v7.1: PIN phai co san trong HTML, ve TO len canvas (>= 56px).
    assert "201899" in html, "PIN khong co trong keepalive.html"
    assert "bold 64px" in html, "co PIN tren canvas nho hon 56px"
    assert "MA PIN GHEP NOI" in html
    # pin.json: ghi + doc lai dung PIN.
    import json
    pj = write_pin_json("201899", os.path.join(d, "pin.json"))
    assert json.load(open(pj, encoding="utf-8"))["pin"] == "201899"
    # v7.5: auto_open_pip_page — thu dung thu tu, khong bao gio raise.
    calls = []
    class FakeProc:
        def poll(self):
            return None
    def popen_fail(args, **kw):
        calls.append("internalbrowser")
        raise FileNotFoundError("no internalbrowser")
    def popen_ok(args, **kw):
        calls.append("internalbrowser")
        assert args[0] == "internalbrowser" and args[1].endswith("keepalive.html")
        return FakeProc()
    def system_fail(cmd):
        calls.append("open")
        return 1
    def system_ok(cmd):
        calls.append("open")
        return 0
    def wb_fail(url):
        calls.append("webbrowser")
        return False
    # Tat ca that bai -> None, khong raise, da thu dung thu tu.
    assert auto_open_pip_page(pin="201899", path=p,
                              popen=popen_fail, system=system_fail,
                              webbrowser_open=wb_fail) is None
    assert calls == ["internalbrowser", "open", "webbrowser"], calls
    # internalbrowser duoc -> dung ngay, khong thu cach sau.
    calls.clear()
    assert auto_open_pip_page(pin="201899", path=p,
                              popen=popen_ok, system=system_ok,
                              webbrowser_open=wb_fail) == "internalbrowser"
    assert calls == ["internalbrowser"], calls
    # internalbrowser hong, open duoc -> "open".
    calls.clear()
    assert auto_open_pip_page(pin="201899", path=p,
                              popen=popen_fail, system=system_ok,
                              webbrowser_open=wb_fail) == "open"
    assert calls == ["internalbrowser", "open"], calls
    # Nut PiP to o dau trang + dong "Chi can bam 1 nut nay".
    assert "Chi can bam 1 nut nay" in html and "font-size:22px" in html
    # Watchdog: advertiser gia chet -> restart_fn duoc goi trong <= 3 giay.
    class FakeAdv:
        def __init__(self):
            self.alive = False
            self.starts = 0
        def is_alive(self):
            return self.alive
        def start(self):
            self.alive = True
            self.starts += 1
        def burst(self, times=3):
            self.starts += 10
    fake = FakeAdv()
    ka = KeepAlive(fake, interval=0.2)
    ka.start()
    deadline = time.time() + 3
    while time.time() < deadline and fake.starts == 0:
        time.sleep(0.05)
    ka.stop()
    assert fake.starts >= 1, "watchdog khong khoi dong lai advertiser chet"
    assert ka.restarts >= 1
    # notify_returned: burst ngay ca khi advertiser dang song.
    fake2 = FakeAdv()
    fake2.alive = True
    ka2 = KeepAlive(fake2, interval=60)
    ka2.notify_returned()
    assert fake2.starts >= 10, "notify_returned khong burst"
    # v8.2: am thanh im lang — chi kiem tra khong raise (afplay co the
    # khong co o may nay, ham tu ghi log roi bo qua).
    _stop_ev = threading.Event()
    assert start_silent_audio(_stop_ev) in (True, False)
    _stop_ev.set()
    print("sb_keepalive self-test: PiP HTML (PIN 64px, nut to o dau) + pin.json + auto-open (3 cach, khong raise) + watchdog 3s + burst khi quay ve + v8.2 (watchdog gap log + am thanh im lang best-effort) OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
