# sb_keepalive.py — signboot v7: giu a-Shell song trong luc user o Cai dat.
#
# Van de: khi user chuyen sang Cai dat > Developer Mode de bam "Pair with
# signboot", iOS co the tam dung (suspend) a-Shell o nen — quang ba mDNS
# dung lai, listener chet, luc quay ve thi phai quang ba lai tu dau.
#
# GIOI HAN THAT — doc ky truoc khi dung:
#   Python trong a-Shell KHONG tu bat duoc Picture-in-Picture (PiP). PiP
#   chi mo duoc tu trinh duyet / video player cua iOS. Vi vay module nay
#   lam 2 viec, va noi ro viec nao tu dong, viec nao can tay user:
#   (1) TU DONG — watchdog: moi 3 giay kiem tra thread quang ba mDNS
#       (advertiser.is_alive()) va goi ham khoi dong lai neu chet; khi
#       user quay ve a-Shell thi quang ba gap (burst) ngay.
#   (2) CAN TAY USER — PiP: tao file keepalive.html (canvas chay + video
#       lay stream tu canvas) de user mo trong trinh duyet noi bo cua
#       a-Shell (internalbrowser) roi bat PiP bang tay; cua so PiP giu
#       a-Shell khong bi suspend trong luc o Cai dat. Neu khong bat duoc
#       PiP, phuong an du phong la: quay ve a-Shell that nhanh roi bam
#       Enter — watchdog se quang ba gap lai ngay.
# 100% code cua SignDev, viet moi tu dau. CHUA TEST tren iPhone that.
import os
import threading
import time

from sb_common import HOME, log, ok, warn

PIP_HTML_PATH = os.path.join(HOME, "keepalive.html")

PIP_HTML = """<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SignBoot keepalive</title>
<style>body{font-family:-apple-system,sans-serif;text-align:center;padding:24px}
video{width:100%;max-width:320px;background:#015C92;border-radius:12px}
button{font-size:18px;padding:12px 20px;margin-top:16px}</style></head>
<body>
<h2>SignBoot — giu a-Shell song</h2>
<p>Video nay chay de iOS khong tam dung a-Shell trong luc ban o Cai dat.
Bam nut duoi de bat Picture-in-Picture, roi chuyen sang Cai dat.</p>
<canvas id="c" width="320" height="180" style="display:none"></canvas>
<video id="v" muted loop playsinline autoplay></video><br>
<button id="pip">Bat Picture-in-Picture</button>
<p id="msg"></p>
<script>
var cv = document.getElementById('c'), cx = cv.getContext('2d');
var v = document.getElementById('v');
function draw(t){ cx.fillStyle = '#015C92'; cx.fillRect(0,0,320,180);
  cx.fillStyle = '#fff'; cx.font = '28px sans-serif';
  cx.fillText('SignBoot dang cho...', 20, 95);
  cx.fillStyle = '#88CDF6';
  cx.fillRect(20, 120, 280 * ((t/1000 % 5)/5), 12);
  requestAnimationFrame(draw); }
requestAnimationFrame(draw);
try { v.srcObject = cv.captureStream(30); v.play(); }
catch(e){ document.getElementById('msg').textContent = 'Khong lay duoc stream: ' + e; }
document.getElementById('pip').onclick = async function(){
  try { await v.requestPictureInPicture();
    document.getElementById('msg').textContent = 'Da bat PiP — gio sang Cai dat de Pair.';
  } catch(e){ document.getElementById('msg').textContent =
    'Khong bat duoc PiP tren trinh duyet nay: ' + e +
    '. Cu quay ve a-Shell that nhanh roi bam Enter de quang ba lai.'; }
};
</script></body></html>
"""


def write_pip_html(path=PIP_HTML_PATH):
    """Ghi file keepalive.html de mo trong internalbrowser cua a-Shell.
    Tra duong dan file."""
    with open(path, "w", encoding="utf-8") as f:
        f.write(PIP_HTML)
    return path


class KeepAlive:
    """Watchdog moi 3 giay: neu advertiser chet thi goi ham khoi dong lai.
    restart_fn: ham khong tham so, tu tao lai advertiser + listener.
    alive_fn: ham tra True neu moi thu con chay (mac dinh: advertiser.is_alive)."""
    def __init__(self, advertiser, restart_fn=None, interval=3.0):
        self.advertiser = advertiser
        self.restart_fn = restart_fn
        self.interval = interval
        self._stop = threading.Event()
        self._thread = None
        self.restarts = 0

    def _alive(self):
        try:
            return self.advertiser is not None and self.advertiser.is_alive()
        except Exception:
            return False

    def start(self):
        def _run():
            while not self._stop.is_set():
                self._stop.wait(self.interval)
                if self._stop.is_set():
                    break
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


def pip_instructions():
    """In huong dan PiP bang tay (Python khong tu bat PiP duoc)."""
    path = write_pip_html()
    print("\n  --- GIU a-Shell SONG TRONG LUC O CAI DAT (PiP) ---")
    print("  Python khong tu bat duoc PiP, lam bang tay 1 lan nay:")
    print("  1) Trong a-Shell, mo file: %s" % path)
    print("     (lenh: internalbrowser %s — hoac mo bang Files/Safari)" % path)
    print("  2) Bam nut 'Bat Picture-in-Picture' tren trang, cua so video")
    print("     nho se noi tren man hinh.")
    print("  3) Chuyen sang Cai dat > Developer Mode, bam 'Pair with signboot'.")
    print("  4) Neu khong bat duoc PiP: quay ve a-Shell THAT NHANH, bam Enter —")
    print("     signboot se quang ba gap lai ngay.")
    print("  ---------------------------------------------------\n")


def _self_test():
    import tempfile
    # PiP HTML: co canvas + video + nut PiP, khong rong.
    p = write_pip_html(os.path.join(tempfile.mkdtemp(), "keepalive.html"))
    html = open(p, encoding="utf-8").read()
    assert "<video" in html and "requestPictureInPicture" in html
    assert "captureStream" in html and "SignBoot" in html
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
    print("sb_keepalive self-test: PiP HTML + watchdog 3s + burst khi quay ve OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
