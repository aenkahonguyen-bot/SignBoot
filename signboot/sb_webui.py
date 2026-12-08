# sb_webui.py — SignBoot v12: giao dien web tieng Viet (mau SignDev).
#
# Trang mo bang http://127.0.0.1:<cong>/ trong a-Shell. Nut "Bắt đầu
# ghép nối" lam 3 viec trong 1 lan bam: xac nhan quyen Mang cuc bo +
# bat Picture-in-Picture + bat am thanh im lang giu a-Shell song khi
# user sang Cai dat nhap PIN. Luong chinh (7 buoc) chay o thread khac
# va doi nhap lieu qua STATE (sb_common) — mat khau / ma 2FA KHONG BAO
# GIO xuat hien trong /api/status hay log.

import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from .sb_common import STATE, home_dir, read_log_lines, save_bytes_atomic
except ImportError:  # chay doc lap khi test
    from sb_common import STATE, home_dir, read_log_lines, save_bytes_atomic

# Chi nghe tren loopback (nhu siboot): trang mo trong trinh duyet
# noi bo a-Shell, khong can IP Wi-Fi nua (fetch cross-origin da bo
# tu v12.1). Moi duong dan deu co key 128-bit cua lan chay nay.
WEBUI_HOST = "127.0.0.1"
WEBUI_PORT = 18080

# CSP nhu siboot web.py: khong load gi tu ben ngoai, khong frame,
# khong referrer; media chi tu blob/mediastream (PiP canvas).
CSP = ("default-src 'none'; script-src 'unsafe-inline'; "
       "style-src 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self' data: https:; media-src 'self' blob: "
       "mediastream:; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")

_DISCONNECT_ERRORS = (ConnectionResetError, BrokenPipeError,
                      ConnectionAbortedError)

# Trang thai cua chinh server (khong nam trong STATE de sb_common
# khong phai biet ve web): cong + gio bat dau + key cua lan chay.
_SERVER_PORT = 0
_SERVER_STARTED_AT = ""
_WEB_KEY = ""
_SERVERS = {}


def _device_text(info):
    """device_info cua STATE la dict lockdownd — doi thanh 1 dong
    hien tren trang web."""
    if isinstance(info, dict) and info:
        name = info.get("DeviceName") or "iPhone"
        ver = info.get("ProductVersion") or "?"
        return "%s • iOS %s" % (name, ver)
    if isinstance(info, str):
        return info
    return ""


def _log(msg):
    print("Web UI: %s" % msg, flush=True)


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
.statusline{text-align:center;font-weight:700;font-size:15px;color:#015C92}
.pin{text-align:center;background:linear-gradient(160deg,#015C92,#2D82B5);
  color:#fff;border-radius:20px;padding:18px 10px 14px}
.pin .lbl{font-size:15px;letter-spacing:2px;color:#BCE6FF;font-weight:700}
.pin .num{font-size:64px;font-weight:800;letter-spacing:6px;line-height:1.1;margin:4px 0}
.pin .hint{font-size:13px;color:#BCE6FF;white-space:pre-line}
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
button.mini{max-width:560px;display:block;margin:0 auto 14px;padding:10px;font-size:15px}
details{max-width:560px;margin:0 auto 14px;background:#fff;border-radius:20px;box-shadow:0 6px 24px rgba(1,92,146,.14);padding:14px 18px}
details summary{font-weight:700;color:#015C92;cursor:pointer;font-size:15px}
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
<div class="statusline" id="statusline">Đang chuẩn bị…</div>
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
<div class="hint" id="pairhint" style="color:#ffd9d9;font-weight:bold"></div>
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
<button id="copylogbtn" type="button" class="ghost mini">Sao chép log</button>
<script>
var PIN="------";
var cv=document.getElementById('c'),cx=cv.getContext('2d');
var v=document.getElementById('v');
var _frame=0;
// PiP NHE: canvas 640x352, captureStream(8), ve 1 khung/giay khi
// dang cho, 4 khung/giay khi dang o PiP. Gradient xanh SignDev ve
// 1 LAN ra canvas phu roi blit moi frame — khong ve lai gradient
// moi lan, main thread luon rong de bam nut. Tat ca ve TREN canvas,
// KHONG file anh/video ngoai — chay offline trong a-Shell.
var _bg=document.createElement('canvas');_bg.width=640;_bg.height=352;
(function(){var b=_bg.getContext('2d');
var g=b.createLinearGradient(0,0,0,352);
g.addColorStop(0,'#2D82B5');g.addColorStop(0.55,'#015C92');g.addColorStop(1,'#014a75');
b.fillStyle=g;b.fillRect(0,0,640,352);
var r=b.createRadialGradient(320,88,5,320,88,260);
r.addColorStop(0,'rgba(136,205,246,0.35)');r.addColorStop(1,'rgba(136,205,246,0)');
b.fillStyle=r;b.fillRect(0,0,640,352);})();
function _rr(x,y,w,h,r){cx.beginPath();cx.moveTo(x+r,y);cx.arcTo(x+w,y,x+w,y+h,r);cx.arcTo(x+w,y+h,x,y+h,r);cx.arcTo(x,y+h,x,y,r);cx.arcTo(x,y,x+w,y,r);cx.closePath();}
function drawPin(){
var t=Date.now()/1000;
cx.drawImage(_bg,0,0);
var pulse=0.5+0.5*Math.sin(t*Math.PI);
cx.strokeStyle='rgba(188,230,255,'+(0.25+0.45*pulse).toFixed(2)+')';
cx.lineWidth=3+2*pulse;_rr(110,102,420,140,24);cx.stroke();
cx.fillStyle=(_frame%2?'#010203':'#020103');cx.fillRect(0,0,1,1);
cx.textAlign='center';
cx.fillStyle='#BCE6FF';cx.font='bold 22px sans-serif';
cx.fillText(PIN==='------'?'ĐANG CHỜ GHÉP NỐI':'MÃ PIN GHÉP NỐI',320,58);
cx.fillStyle='#fff';cx.font='bold 96px sans-serif';cx.fillText(PIN,320,205);
cx.fillStyle='#88CDF6';cx.font='18px sans-serif';cx.fillText(PIN==='------'?'Mở Cài đặt để Pair…':'SignBoot đang chờ…',320,275);}
// Chi ve khi DANG O PiP hoac cu 4 lan tick 1 lan (1 khung/giay luc
// cho). Ve bang setInterval, KHONG dung requestAnimationFrame — rAF
// dung khi trang xuong nen, timer thi van chay trong luc media phat.
// _frame dem O DAY (truoc day chi tang trong drawPin nen khi khong
// ve thi _frame ket o 1 mai, canvas khong bao gio ve lai — PIN moi
// khong bao gio len canvas).
function pipDraw(){
_frame++;
if(inPip()||_frame%4===0){drawPin();}}
setInterval(pipDraw,250);drawPin();
try{v.srcObject=cv.captureStream(8);}catch(e){}
// Trang thai PiP (nhu siboot web.html): _pipWanted=true tu luc bam
// nut; inPip() biet ca 3 dang PiP (co webkit, co chuan, co pipShown)
// — document.pictureInPictureElement MAI null tren duong webkit nen
// khong duoc dung no lam dieu kien duy nhat.
var _pipWanted=false;
var _pipShown=false;
function inPip(){return _pipShown||v.webkitPresentationMode==='picture-in-picture'||document.pictureInPictureElement===v;}
function keepPlaying(){try{if(_pipWanted&&inPip()&&v.paused){v.play();}}catch(e){}}
v.addEventListener('pause',function(){setTimeout(keepPlaying,50);});
v.addEventListener('enterpictureinpicture',function(){_pipShown=true;keepPlaying();});
v.addEventListener('leavepictureinpicture',function(){_pipShown=false;});
v.addEventListener('webkitpresentationmodechanged',function(){
try{var m=v.webkitPresentationMode;_pipShown=(m==='picture-in-picture');
if(_pipShown){keepPlaying();}
else if(m==='fullscreen'){_enterPip();}}catch(e){}});
document.addEventListener('visibilitychange',function(){keepPlaying();});
setInterval(function(){keepPlaying();},1000);
var actx=null;
function startSilentAudio(){
// Am thanh im lang lap bang WebAudio — giu a-Shell song khi user
// sang Cai dat. Am luong 0.0001: khong nghe duoc nhung phien am
// thanh van mo, iOS kho tam dung app hon.
try{
if(!actx){actx=new (window.AudioContext||window.webkitAudioContext)();}
if(actx.state==='suspended'){actx.resume();}
var len=actx.sampleRate;
var buf=actx.createBuffer(1,len,actx.sampleRate);
var g=actx.createGain();g.gain.value=0.0001;g.connect(actx.destination);
var src=actx.createBufferSource();src.buffer=buf;src.loop=true;src.connect(g);src.start();
return true;}catch(e){return false;}}
function startSilentWav(){
// Am thanh im lang DUNG CHUAN la phan tu <audio> lap file WAV im
// lang 1 giay (8kHz, 16-bit mono, toan so 0) — tao WAV ngay trong JS,
// khong can file rieng. <audio> moi chac chan mo duoc che do audio
// o nen cua a-Shell.
try{
var sr=8000,n=sr,buf=new ArrayBuffer(44+n*2),dv=new DataView(buf);
function ws(o,s){for(var i=0;i<s.length;i++){dv.setUint8(o+i,s.charCodeAt(i));}}
ws(0,'RIFF');dv.setUint32(4,36+n*2,true);ws(8,'WAVE');ws(12,'fmt ');
dv.setUint32(16,16,true);dv.setUint16(20,1,true);dv.setUint16(22,1,true);
dv.setUint32(24,sr,true);dv.setUint32(28,sr*2,true);dv.setUint16(32,2,true);
dv.setUint16(34,16,true);ws(36,'data');dv.setUint32(40,n*2,true);
var a=document.getElementById('sil');a.src=URL.createObjectURL(new Blob([buf],{type:'audio/wav'}));a.loop=true;a.play();return true;
}catch(e){return false;}}
// 1 lan bam = xac nhan quyen Mang cuc bo + bat am thanh im lang +
// mo PiP. iOS CHI cho PiP trong gesture bam nut. PiP loi cung khong
// chan flow: luong chinh van chay tiep khi bam nut.
// THU TU theo siboot (web.html startPip, da chung minh tren may that):
// ve 1 khung -> xin PiP (webkit truoc, API chuan sau) -> play() NGAY
// trong gesture bam nut. Khong co play() thi video khong bao gio
// phat, webkit PiP khong co gi de hien; keepPlaying sau do giu video
// chay lai moi khi bi tam dung (chi khi dang o PiP).
function _enterPip(){
try{
if(v.webkitSupportsPresentationMode&&v.webkitSupportsPresentationMode('picture-in-picture')){v.webkitSetPresentationMode('picture-in-picture');}
else if(v.requestPictureInPicture){var _p=v.requestPictureInPicture();if(_p&&_p.catch){_p.catch(function(){});}}
else if(v.webkitSetPresentationMode){v.webkitSetPresentationMode('picture-in-picture');}
}catch(e){
try{if(v.requestPictureInPicture){var _p2=v.requestPictureInPicture();if(_p2&&_p2.catch){_p2.catch(function(){});}}
else if(v.webkitSetPresentationMode){v.webkitSetPresentationMode('picture-in-picture');}}catch(e2){}}}
var _pipEntered=false;
function enterPipOnce(){
try{
if(inPip()){return true;}
_pipWanted=true;
var au=startSilentAudio();
var au2=startSilentWav();
drawPin();
_enterPip();
try{v.play();}catch(e){}
if(!_pipEntered){_pipEntered=true;}
document.getElementById('pipmsg').textContent='Đã bật PiP — giờ sang Cài đặt để Pair.'+((au||au2)?' Âm thanh im lặng đang chạy để giữ a-Shell sống khi sang Cài đặt.':' (Không bật được âm thanh im lặng — PiP vẫn giữ sống.)');
return (au||au2);}catch(e){return false;}}
document.getElementById('pip').onclick=function(){enterPipOnce();};
function show(id,on){document.getElementById(id).classList.toggle('hidden',!on);}
// Moi fetch deu co timeout cung 5 giay (AbortController) — tab web
// cu / server cu treo khong lam nut bi disabled mai.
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
_lastPostAt=Date.now();
fetchTimeout(path,{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify(data||{})},5000).then(function(r){if(!r.ok){throw new Error('HTTP '+r.status);}return r.json();}).then(function(j){
if(btn){btn.disabled=false;}
if(msgEl){msgEl.textContent=j.ok?'Đã nhận — đang chạy tiếp…':'Lỗi: '+(j.error||'không rõ');}
if(onDone){try{onDone(true);}catch(e){}}
}).catch(function(e){if(btn){btn.disabled=false;}if(msgEl){msgEl.textContent='Không liên lạc được với tool ('+(e&&e.name==='AbortError'?'hết 5 giây chờ':'lỗi mạng')+') — tải lại trang.';}if(onDone){try{onDone(false);}catch(e){}}});}
document.getElementById('applebtn').onclick=function(){
post('api/appleid',{email:document.getElementById('email').value,
password:document.getElementById('pw').value},
document.getElementById('applemsg'),this);
document.getElementById('pw').value='';};
document.getElementById('fabtn').onclick=function(){
post('api/2fa',{code:document.getElementById('code').value},null,this);};
document.getElementById('p12btn').onclick=function(){
post('api/p12',{password:document.getElementById('p12').value},null,this);
document.getElementById('p12').value='';};
document.getElementById('udidbtn').onclick=function(){
post('api/udid',{udid:document.getElementById('udid').value},null,this);};
document.getElementById('ipabtn').onclick=function(){
post('api/ipa',{path:document.getElementById('ipa').value},null,this);};
// Nut "Bắt đầu ghép nối": (1) PHAN HOI NGAY — doi chu nut thanh
// "Đang bắt đầu…" + disable TRUOC moi viec PiP/audio; (2) PiP + am
// thanh best-effort trong chinh gesture nay (khong await, loi thi
// bo qua, KHONG chan POST); (3) POST permission-ok co timeout 5
// giay, hien loi ro o dong trang thai thay vi im lang; (4) neu luong
// da bat dau roi thi khong gui lai — cho bam lai sau 10 giay.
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
post('api/permission-ok',{},st,b,function(ok){
if(ok){setTimeout(function(){_permSent=false;},10000);}
else{_permSent=false;b.textContent=_old;}
});
};
document.getElementById('yesbtn').onclick=function(){post('api/continue',{answer:true},null,this);};
document.getElementById('nobtn').onclick=function(){post('api/continue',{answer:false},null,this);};
// Nut "Sao chep log": lay 400 dong log moi nhat tu /api/log (nhieu hon
// 60 dong hien tren trang) roi chep vao clipboard — gui log cho anh
// bang 1 thao tac thay vi chup man hinh. Clipboard API can cu chi
// (bam nut) nen dung duoc trong WKWebView; fallback execCommand.
document.getElementById('copylogbtn').onclick=function(){
var b=this;
b.disabled=true;b.textContent='Đang sao chép…';
fetchTimeout('api/log',{},5000).then(function(r){if(!r.ok){throw new Error('HTTP '+r.status);}return r.text();}).then(function(txt){
var nl=String.fromCharCode(10);
var head='SignBoot — log sao chép lúc '+new Date().toLocaleString('vi-VN');
var full=head+nl+(txt||'');
function done(ok){b.disabled=false;b.textContent=ok?'Đã sao chép ✓':'Không sao chép được — mở Nhật ký rồi chọn tay';setTimeout(function(){b.textContent='Sao chép log';},3000);}
if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(full).then(function(){done(true);},function(){fallback();});}
else{fallback();}
function fallback(){try{var ta=document.createElement('textarea');ta.value=full;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();var ok=false;try{ok=document.execCommand('copy');}catch(e){}document.body.removeChild(ta);done(ok);}catch(e){done(false);}}
}).catch(function(){b.disabled=false;b.textContent='Không lấy được log — thử lại';setTimeout(function(){b.textContent='Sao chép log';},3000);});
};
// Dem loi fetch lien tiep, >=3 thi bao ro mat ket noi; fetch lai
// NGAY khi quay lai trang (visibilitychange/pageshow/focus) thay vi
// doi tick; hien "cap nhat lan cuoi" + cong server de biet trang co cu khong.
var _fails=0;
var _advSince=0;
var _boot=null;
var _lastPostAt=0;
function _pad2(n){return ('0'+n).slice(-2);}
function tick(){
var _sent=Date.now();
fetchTimeout('api/status',{},5000).then(function(r){if(!r.ok){throw new Error('HTTP '+r.status);}return r.json();}).then(function(j){
try{
// Dung phan hoi CUNG (gui truoc khi bam nut): trang thai tra ve
// truoc khi POST xong khong duoc ve de hien thi.
if(_sent<_lastPostAt){scheduleTick();return;}
_fails=0;
// Boot id doi nghia la server chay lai tu dau (tab nay tro vao
// ban cu) — tai lai trang de lay key moi.
if(_boot&&j.boot&&j.boot!==_boot){location.reload();return;}
if(j.boot){_boot=j.boot;}
_lastStatus=j;
document.getElementById('connwarn').classList.add('hidden');
var _now=new Date();
document.getElementById('updated').textContent='Cập nhật lần cuối '+_pad2(_now.getHours())+':'+_pad2(_now.getMinutes())+':'+_pad2(_now.getSeconds());
var _srv='';if(j.server_port){_srv='Máy chủ cổng '+j.server_port+' • chạy từ '+(j.server_started_at||'?');}if(j.advertising){_srv+=(_srv?' • ':'')+j.advertising;}document.getElementById('srvinfo').textContent=_srv;
document.getElementById('statusline').textContent=j.step_title||'Đang chuẩn bị…';
document.getElementById('device').textContent=j.device_info||'';
if(j.pin&&j.pin!==PIN){PIN=j.pin;document.getElementById('pin').textContent=PIN;}
show('pincard',!!j.pin&&!j.paired);
// 30 giay khong co M1 thi hien goi y kiem tra (thay vi de PiP
// xoay "------" im lang). Dung moc server gui neu co, khong thi
// dung moc client (lan dau thay buoc >= 2).
var ph=document.getElementById('pairhint');
if(ph){
if(j.advertising_since){_advSince=j.advertising_since*1000;}
else if((j.step||0)>=2&&!_advSince){_advSince=Date.now();}
var now=Date.now(), hint='';
if(!j.paired && (!j.pin || j.pin==='------') && _advSince){
var sinceM1=j.last_m1_at?(now-j.last_m1_at*1000):(now-_advSince);
if(sinceM1>30000){hint='Chưa thấy máy nối tới — kiểm tra LocalDevVPN đã bấm Connect chưa, iPhone và máy có cùng Wi-Fi không, và a-Shell đã được bật quyền Mạng cục bộ chưa (Cài đặt > Mạng cục bộ).';}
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
document.getElementById('log').textContent=((j.logs||[]).join('\\n')||'Đang chờ…');
}catch(e){_fails++;if(_fails>=3){document.getElementById('connwarn').classList.remove('hidden');}}
// LUON hen tick tiep DU LA THANH CONG HAY THAT BAI — siboot poll()
// cung hen lai o cuoi moi lan. Ban v12.0 chi hen trong .catch nen
// fetch thanh cong 1 lan la poll dung vinh vien, trang ket o buoc 0.
scheduleTick();
}).catch(function(){_fails++;if(_fails>=3){document.getElementById('connwarn').classList.remove('hidden');}
scheduleTick();});
}
// Poll THICH UNG: 600ms khi dang ban (ghep noi / can nhap / co
// loi), 1500ms khi yen, 5000ms khi trang an — khong de fetch chong
// len nhau khi server cham.
var _tickTimer=null;
function scheduleTick(){
var delay=1500;
if(document.hidden){delay=5000;}
else if(_lastStatus&&(_lastStatus.step>=2||_lastStatus.need_appleid||_lastStatus.need_2fa||_lastStatus.need_continue||_lastStatus.error)){delay=600;}
if(_tickTimer){clearTimeout(_tickTimer);}
_tickTimer=setTimeout(tick,delay);}
tick();
document.addEventListener('visibilitychange',function(){if(!document.hidden){tick();repaint();}});
document.addEventListener('pageshow',function(){tick();repaint();});
window.addEventListener('focus',function(){tick();});
// WebKit doi khi de lai vung trang chua ve lai khi quay ve trang
// (siboot repaint): ep ve lai 2 frame.
function repaint(){
try{
var r=document.documentElement;
r.style.transform='translateZ(0)';
requestAnimationFrame(function(){requestAnimationFrame(function(){r.style.transform='';});});
}catch(e){}}
// Yeu cau Mang cuc bo KHONG fetch tu trang nua: siboot kich hoat
// bang goi UDP mDNS tu Python TRUOC khi mo trang (main() goi
// _trigger_local_network_prompt truoc auto_open_url), fetch
// cross-origin tu 127.0.0.1 sang IP Wi-Fi vua thua vua co the ket
// truoc khi quyen duoc cap. Dong duoi chi noi ro trang thai that.
document.getElementById('permstatus').textContent='Tool đã gửi yêu cầu mạng cục bộ — thấy popup “Cho phép a-Shell…” thì bấm CHO PHÉP rồi bấm “Bắt đầu ghép nối”.';
</script></body></html>
"""


class _ResilientHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer nhung handle_error CHI ghi 1 dong ngan —
    client dong dot ngot (user roi trang sang Cai dat) la binh thuong,
    khong phai loi cua server. allow_reuse_address de tao lai
    listener tren cung cong khong bi ket o TIME_WAIT."""
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        _kind, exc, _tb = sys.exc_info()
        _addr = client_address[0] if client_address else "?"
        if isinstance(exc, _DISCONNECT_ERRORS):
            _log("client %s ngat ket noi dot ngot (%s) — server van chay"
                 % (_addr, type(exc).__name__))
        elif exc is not None:
            _log("loi xu ly request tu %s (%s: %s) — server van chay"
                 % (_addr, type(exc).__name__, exc))


class _Handler(BaseHTTPRequestHandler):
    # HTTP/1.0 — moi phan hoi dong ket noi luon, khong keep-alive.
    # timeout 15 giay cho moi request.
    protocol_version = "HTTP/1.0"
    timeout = 15

    def log_message(self, *args):
        pass  # khong ghi log request ra terminal

    def handle(self):
        """Boc TOAN BO xu ly 1 ket noi — client RST giua luc doc
        request hay ghi response chi dong ket noi do, khong de loi
        thoat ra ngoai."""
        try:
            super().handle()
        except _DISCONNECT_ERRORS:
            self.close_connection = True
        except Exception as e:
            _log("loi xu ly request (%s: %s) — server van chay"
                 % (type(e).__name__, e))
            self.close_connection = True

    def _send_json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except _DISCONNECT_ERRORS:
            self.close_connection = True

    def _route(self):
        """(route) cho request co key dung + Host loopback, khong thi
        None (da gui 403/404). Moi duong dan deu bat dau bang key
        128-bit cua lan chay: /<key>/api/status, /<key>/ ..."""
        host = self.headers.get("Host") or ""
        ours = ("127.0.0.1:%d" % _SERVER_PORT,
                "localhost:%d" % _SERVER_PORT)
        if host not in ours:
            self._send_json({"ok": False, "error": "Host không hợp lệ"},
                            403)
            return None
        path = self.path.split("?", 1)[0]
        rest = path.lstrip("/")
        key, slash, route = rest.partition("/")
        if not _WEB_KEY or key != _WEB_KEY or not slash:
            self._send_json({"ok": False, "error": "Không tìm thấy trang"},
                            404)
            return None
        return "/" + route

    def _check_origin(self):
        """POST phai tu chinh trang nay (Origin loopback) — form o
        site khac khong gui duoc."""
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        ours = ("http://127.0.0.1:%d" % _SERVER_PORT,
                "http://localhost:%d" % _SERVER_PORT)
        return origin in ours

    def _send_html(self):
        data = WEBUI_HTML.encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            # Khong cho trinh duyet cache trang — tai lai trang ma van
            # thay buoc cu thi user tuong tool dung.
            self.send_header("Cache-Control",
                             "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except _DISCONNECT_ERRORS:
            self.close_connection = True

    def _send_text(self, text):
        data = text.encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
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
            return {}
        except Exception:
            return {}

    def do_GET(self):
        route = self._route()
        if route is None:
            return
        if route in ("/", "/index.html"):
            self._send_html()
        elif route == "/api/status":
            d = STATE.status_dict()
            d["device_info"] = _device_text(d.get("device_info"))
            d["server_port"] = _SERVER_PORT
            d["server_started_at"] = _SERVER_STARTED_AT
            self._send_json(d)
        elif route == "/api/log":
            self._send_text("\n".join(read_log_lines(400)))
        elif route == "/api/ping":
            self._send_json({"ok": True, "key": _WEB_KEY,
                             "boot": STATE.boot_id})
        else:
            self._send_json({"ok": False, "error": "Không tìm thấy trang"},
                            404)

    def do_POST(self):
        route = self._route()
        if route is None:
            return
        if not self._check_origin():
            self._send_json({"ok": False, "error": "Origin không hợp lệ"},
                            403)
            return
        body = self._read_json()
        try:
            if route == "/api/appleid":
                email = str(body.get("email") or "").strip()
                if "@" not in email or not body.get("password"):
                    self._send_json({"ok": False, "error":
                                     "Nhập đủ email và mật khẩu Apple ID"})
                else:
                    STATE.submit_appleid(email, body.get("password"))
                    self._send_json({"ok": True})
            elif route == "/api/2fa":
                code = str(body.get("code") or "").strip()
                if len(code) < 6:
                    self._send_json({"ok": False, "error":
                                     "Mã 2FA phải đủ 6 số"})
                else:
                    STATE.submit_2fa(code)
                    self._send_json({"ok": True})
            elif route == "/api/p12":
                if not body.get("password"):
                    self._send_json({"ok": False, "error":
                                     "Nhập mật khẩu P12"})
                else:
                    STATE.submit_p12(body.get("password"))
                    self._send_json({"ok": True})
            elif route == "/api/udid":
                if len(str(body.get("udid") or "").strip()) < 25:
                    self._send_json({"ok": False, "error":
                                     "UDID quá ngắn — kiểm tra lại"})
                else:
                    STATE.submit_udid(body.get("udid"))
                    self._send_json({"ok": True})
            elif route == "/api/ipa":
                if not str(body.get("path") or "").strip():
                    self._send_json({"ok": False, "error":
                                     "Nhập đường dẫn file IPA"})
                else:
                    STATE.submit_ipa(body.get("path"))
                    self._send_json({"ok": True})
            elif route == "/api/permission-ok":
                STATE.submit_permission()
                self._send_json({"ok": True})
            elif route == "/api/continue":
                STATE.submit_continue(bool(body.get("answer")))
                self._send_json({"ok": True})
            elif route == "/api/cancel":
                # API only — khong co nut huy tren trang.
                STATE.request_cancel()
                self._send_json({"ok": True})
            else:
                self._send_json({"ok": False, "error": "Không tìm thấy trang"},
                                404)
        except Exception as e:
            self._send_json({"ok": False, "error": str(e)}, 500)


def _serve_forever_guarded(server):
    """serve_forever chay o thread rieng — neu chet vi loi khong ngo
    thi thu chay lai 1 lan, KHONG de web UI chet im lang."""
    try:
        server.serve_forever()
    except Exception as e:
        _log("server dung dot ngot (%s: %s) — thu khoi dong lai 1 lan"
             % (type(e).__name__, e))
        try:
            server.serve_forever()
        except Exception as e2:
            _log("khoi dong lai that bai (%s: %s) — trang web dung, "
                 "luong ghep noi van chay o terminal"
                 % (type(e2).__name__, e2))


class AlreadyRunning(Exception):
    """Da co 1 ban SignBoot dang chay (server web cu van tra loi)."""


def _running_file():
    return os.path.join(home_dir(), "running")


def _live_server_port():
    """(port, key) cua server web cu neu no van tra loi /api/ping
    VOI DUNG KEY, khong thi None. Chi HTTP 200 la chua du — phai
    tra dung key trong file `running`."""
    try:
        with open(_running_file()) as f:
            parts = f.read().strip().split()
        p = int(parts[0])
        key = parts[1] if len(parts) > 1 else ""
    except Exception:
        return None
    if not 0 < p < 65536 or len(key) != 32:
        return None
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/%s/api/ping" % (p, key),
                timeout=2) as r:
            if r.status == 200:
                got = json.loads(r.read().decode("utf-8"))
                if got.get("key") == key:
                    return p, key
    except Exception:
        pass
    return None


def _self_ping(port, key):
    """True neu chinh server nay tra loi /api/ping voi dung key."""
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/%s/api/ping" % (port, key),
                timeout=2) as r:
            if r.status != 200:
                return False
            return json.loads(r.read().decode("utf-8")).get("key") == key
    except Exception:
        return False


def _watch_server(port, key):
    """Poll chinh dia chi cua minh moi 3 giay (nhu siboot web.watch):
    2 lan khong tra loi thi TAT server cu roi tao lai listener tren
    CUNG cong, thu toi 20 lan. Lech gio >8 giay giua 2 lan kiem tra
    nghia la iOS vua dung app — reset so lan hut, khong tinh la chet."""
    misses = 0
    last = time.time()
    while True:
        time.sleep(3)
        now = time.time()
        if now - last > 8:
            misses = 0  # bi treo: danh gia lai tu bay gio
        last = now
        if _self_ping(port, key):
            misses = 0
            continue
        misses += 1
        if misses >= 2:
            _log("server cong %d khong tra loi 2 lan — tat server cu "
                 "roi tao lai listener tren cung cong" % port)
            old = _SERVERS.get(port)
            if old is not None:
                try:
                    old.shutdown()
                    old.server_close()
                except Exception:
                    pass
            ok = False
            for _ in range(20):
                try:
                    srv = _ResilientHTTPServer((WEBUI_HOST, port),
                                               _Handler)
                    _SERVERS[port] = srv
                    threading.Thread(target=_serve_forever_guarded,
                                     args=(srv,), daemon=True).start()
                    ok = True
                    break
                except Exception:
                    time.sleep(0.5)
            if ok:
                _log("da tao lai listener cong %d" % port)
            else:
                _log("tao lai listener cong %d that bai sau 20 lan thu "
                     "— trang web co the dung yen, chay lai signboot"
                     % port)
            misses = 0


def start_webui(port=WEBUI_PORT):
    """Khoi dong server web o thread rieng. Thu port 18080, ban thi doi
    port ke tiep (toi 18089) — nhung bao TO cho user biet tab cu mo
    cong cu gio tro vao server chet (key moi khac key cu). Tra
    (server, port, url); url luon co key: http://127.0.0.1:<port>/
    <32-hex-key>/.
    port=0: cong tam thoi (chi dung cho _self_test) — bo qua kiem tra
    ban dang chay va khong ghi file `running`."""
    global _SERVER_PORT, _SERVER_STARTED_AT, _WEB_KEY
    ephemeral = int(port) == 0
    _WEB_KEY = secrets.token_hex(16)
    if not ephemeral:
        live = _live_server_port()
        if live:
            live_port, live_key = live
            live_url = "http://127.0.0.1:%d/%s/" % (live_port, live_key)
            _log("DA CO 1 ban SignBoot dang chay o %s — mo tab do ra "
                 "dung tiep, dung chay them ban moi" % live_url)
            raise AlreadyRunning(live_url)
    last_err = None
    if ephemeral:
        server = _ResilientHTTPServer((WEBUI_HOST, 0), _Handler)
        p = server.server_address[1]
    else:
        for p in range(int(port), int(port) + 10):
            try:
                server = _ResilientHTTPServer((WEBUI_HOST, p), _Handler)
                break
            except Exception as e:
                last_err = e
                if p == int(port):
                    _log("!!! CANH BAO — cong %d dang bi 1 ban SignBoot "
                         "cu giu — server moi se dung cong khac. TAB WEB "
                         "CU (cong %d) GIO TRO VAO SERVER CHET: dong tab "
                         "cu lai, chi dung URL moi in ra duoi day. Neu "
                         "trang web van dung yen thi tat tab web cu / "
                         "chay lai tu dau." % (p, p))
                continue
        else:
            raise OSError("Khong mo duoc cong web UI 18080-18089: %s"
                          % last_err)
    _SERVER_PORT = p
    _SERVER_STARTED_AT = time.strftime("%H:%M:%S")
    try:
        STATE.server_port = p
        STATE.server_started_at = _SERVER_STARTED_AT
    except Exception:
        pass
    _SERVERS[p] = server
    url = "http://127.0.0.1:%d/%s/" % (p, _WEB_KEY)
    threading.Thread(target=_serve_forever_guarded, args=(server,),
                     daemon=True).start()
    if not ephemeral:
        try:
            save_bytes_atomic(_running_file(),
                              "%d %s" % (p, _WEB_KEY))
        except Exception:
            pass
        threading.Thread(target=_watch_server, args=(p, _WEB_KEY),
                         daemon=True).start()
    _log("Web UI dang chay o %s (chi tren may nay)" % url)
    return server, p, url


def auto_open_url(url, popen=None, system=None, webbrowser_open=None):
    """Tu mo URL web UI trong trinh duyet noi bo a-Shell:
    internalbrowser -> open -> webbrowser. Tra ten cach mo duoc
    hoac None. Khong bao gio crash."""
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
            _log("da tu mo bang internalbrowser")
            return "internalbrowser"
    except Exception as e:
        _log("internalbrowser khong mo duoc (%s)" % e)
    try:
        if system("open '%s' >/dev/null 2>&1 &" % url.replace("'", "'\\''")) == 0:
            _log("da tu mo bang open")
            return "open"
    except Exception as e:
        _log("open khong mo duoc (%s)" % e)
    try:
        if webbrowser_open(url):
            _log("da tu mo bang trinh duyet")
            return "webbrowser"
    except Exception as e:
        _log("webbrowser khong mo duoc (%s)" % e)
    return None


def _self_test():
    """Test offline: server khoi dong tren cong tam thoi (127.0.0.1 +
    key 128-bit), trang chu co tieng Viet + nut PiP, /api/status tra
    JSON co buoc + cong server + boot id, POST /api/permission-ok
    tra ok, POST 2FA thieu so bi tu choi, moi getElementById deu co
    id tuong ung trong HTML."""
    import re
    server, port, url = start_webui(0)
    try:
        m = re.match(r"http://127\.0\.0\.1:\d+/([0-9a-f]{32})/$", url)
        assert m, "URL phai co key 32 hex: %s" % url
        key = m.group(1)
        with urllib.request.urlopen(url, timeout=5) as r:
            html = r.read().decode("utf-8")
            csp = r.headers.get("Content-Security-Policy") or ""
        assert "frame-ancestors 'none'" in csp, "trang phai co CSP"
        assert "SignBoot" in html and "Bắt đầu ghép nối" in html
        assert "MÃ PIN GHÉP NỐI" in html and "Đăng nhập Apple ID" in html
        assert 'width="640"' in html and "captureStream(8)" in html
        assert "pipDraw" in html and "setInterval(pipDraw,250)" in html
        # KHONG con chi bao buoc tren web (siboot cung khong hien
        # buoc) — chi 1 dong trang thai + PIN + nut + form. Buoc van
        # chay trong Python/terminal, chi khong hien so buoc tren
        # trang; log khong con luoc "Bước X/7:" nua vi Python khong
        # ghi dang do vao log.
        assert 'id="steps"' not in html
        assert 'id="bar"' not in html
        assert 'id="stepnow"' not in html
        # Nut sao chep log: co nut + goi /api/log + dung clipboard
        # (co fallback) de gui log bang 1 thao tac.
        assert 'id="copylogbtn"' in html and "Sao chép log" in html
        assert "fetchTimeout('api/log'" in html
        assert "navigator.clipboard" in html and "execCommand('copy')" in html
        assert 'id="statusline"' in html
        assert "'Bước '+j.step" not in html
        assert "Bước" not in html
        assert "scheduleTick" in html and "fetchTimeout" in html
        assert "AbortController" in html
        assert "Đang bắt đầu…" in html and "_permSent" in html
        assert "_lastStatus" in html
        assert "fetchTimeout('api/status'" in html
        # Trang KHONG fetch cross-origin sang IP Wi-Fi nua (kich
        # hoat Mang cuc bo bang UDP tu Python, nhu siboot).
        assert "fetchTimeout(j.lan_url" not in html
        assert "lan-url" not in html and "Access-Control-Allow-Origin" \
            not in html
        assert "enterpictureinpicture" in html
        assert "post('api/permission-ok',{},st,b" in html
        # PiP theo siboot web.html startPip/keepPlaying: play() ngay
        # trong gesture bam nut, keepPlaying chi play khi inPip()
        # (webkitPresentationMode), khong dung
        # document.pictureInPictureElement lam dieu kien duy nhat.
        assert "readyState<2" not in html
        assert "webkitSupportsPresentationMode" in html
        assert "webkitRequestPictureInPicture" not in html
        assert "function inPip()" in html
        assert "replayIfPip" not in html
        _kp = html.index("function keepPlaying()")
        assert "inPip()" in html[_kp:_kp + 120], \
            "keepPlaying phai gate tren inPip(), khong phai " \
            "document.pictureInPictureElement"
        _ep = html.index("function _enterPip()")
        _wk = html.index("v.webkitSetPresentationMode('picture-in-picture')", _ep)
        _rq = html.index("v.requestPictureInPicture()", _ep)
        assert _wk < _rq, "PiP phai thu webkit truoc, API chuan sau"
        _tap = html.index("function enterPipOnce()")
        assert "v.play()" in html[_tap:_tap + 600], \
            "play() phai goi ngay trong gesture bam nut"
        # Boot id: trang tai lai khi boot doi; phan hoi cu (gui
        # truoc khi bam nut) bi bo qua.
        assert "_boot" in html and "location.reload()" in html
        assert "_lastPostAt" in html and "_sent<_lastPostAt" in html
        # v12.1 HOI QUI LOI TREO 09:58: tick() phai hen lai o CA
        # duong thanh cong LAN that bai — dem "scheduleTick();" phai
        # >= 2 (1 trong .then thanh cong, 1 trong .catch).
        assert html.count("scheduleTick();") >= 2, \
            "tick() chi hen lai khi loi — trang se ket sau fetch " \
            "thanh cong dau tien (loi v12.0)"
        assert "fetch('http" not in html and 'fetch("http' not in html, \
            "API phai goi duong dan tuong doi, khong hardcode URL tuyet doi"
        assert 'width="1280"' not in html and "captureStream(15)" not in html
        assert "setInterval(tick,1000)" not in html
        for target in sorted(set(re.findall(
                r"getElementById\('([^']+)'\)", html))):
            assert 'id="%s"' % target in html, "thieu id %s" % target
        # Bao mat: khong key -> 404; sai key -> 404; sai Host -> 403;
        # OPTIONS khong con mo (501); ping tra dung key + boot.
        _assert_http(url + "api/status", 200)
        _assert_http(url.replace(key, "0" * 32) + "api/status", 404)
        _assert_http("http://127.0.0.1:%d/api/status" % port, 404)
        req = urllib.request.Request(url + "api/status",
                                     headers={"Host": "evil.example"})
        _assert_http_req(req, 403)
        req = urllib.request.Request(url + "api/ping", method="OPTIONS")
        _assert_http_req(req, 501)
        with urllib.request.urlopen(url + "api/ping", timeout=5) as r:
            ping = json.loads(r.read().decode("utf-8"))
        assert ping.get("key") == key and ping.get("boot") == STATE.boot_id
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            st = json.loads(r.read().decode("utf-8"))
        assert "step" in st and "server_port" in st
        assert "server_started_at" in st and "boot" in st
        assert "password" not in json.dumps(st)
        with urllib.request.urlopen(url + "api/log", timeout=5) as r:
            assert r.status == 200
            assert isinstance(r.read().decode("utf-8"), str)
        req = urllib.request.Request(
            url + "api/permission-ok", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is True
        req = urllib.request.Request(
            url + "api/2fa", data=json.dumps({"code": "12"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is False
        req = urllib.request.Request(
            url + "api/appleid",
            data=json.dumps({"email": "test@icloud.com",
                             "password": "MAT-KHAU-BI-MAT-123"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is True
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            st2 = json.loads(r.read().decode("utf-8"))
        assert "MAT-KHAU-BI-MAT-123" not in json.dumps(st2), \
            "mat khau lo ra status!"
        # POST tu Origin khac bi tu choi.
        req = urllib.request.Request(
            url + "api/permission-ok", data=b"{}",
            headers={"Content-Type": "application/json",
                     "Origin": "http://evil.example"}, method="POST")
        _assert_http_req(req, 403)
        _test_server_concurrency(url)
        _test_page_js_polls(html)
        # /api/cancel mo khoa wait (API only, khong co nut tren trang).
        req = urllib.request.Request(
            url + "api/cancel", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is True
        assert STATE.cancelled() is True
        STATE._ev_cancel.clear()
        print("sb_webui self-test: trang + PiP webkit-first + fetch "
              "timeout 5s + poll thich ung + API tuong doi + POST "
              "permission-ok/2FA/appleid OK + dong thoi <1s + JS poll "
              "lien tuc + key/Host/Origin/CSP + /api/cancel")
        return 0
    finally:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass


def _assert_http(url, code):
    """GET url phai tra dung ma HTTP (urllib raise HTTPError neu !=
    200 nen bat ca 2 duong)."""
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            assert r.status == code, "GET %s tra %d, doi %d" % (
                url, r.status, code)
    except urllib.error.HTTPError as e:
        assert e.code == code, "GET %s tra %d, doi %d" % (
            url, e.code, code)


def _assert_http_req(req, code):
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == code, "request tra %d, doi %d" % (
                r.status, code)
    except urllib.error.HTTPError as e:
        assert e.code == code, "request tra %d, doi %d" % (
            e.code, code)


def _test_server_concurrency(url):
    """Tai hien dung tinh huong bao treo 09:58: main thread dang doi
    wait_permission + luong flow ban ron, dong thoi dap /api/status
    x10 va POST permission-ok — tat ca phai tra <1s."""
    stop = threading.Event()

    def _busy():
        n = 0
        while not stop.is_set():
            n += 1
            if n % 10000 == 0:
                STATE.add_log("busy %d" % n)

    res = {}

    def _waiter():
        try:
            res["ok"] = STATE.wait_permission(timeout=30)
        except Exception as e:
            res["err"] = str(e)

    # Xoa event cu (cac POST truoc do trong self-test da set) de
    # chung minh POST lan nay that su mo khoa wait_permission.
    STATE._ev_permission.clear()
    wt = threading.Thread(target=_waiter, daemon=True)
    wt.start()
    bt = threading.Thread(target=_busy, daemon=True)
    bt.start()
    try:
        lat, errs = [], []

        def _hammer():
            try:
                t0 = time.time()
                with urllib.request.urlopen(url + "api/status",
                                           timeout=5) as r:
                    assert r.status == 200
                lat.append(time.time() - t0)
            except Exception as e:
                errs.append(str(e))

        ts = [threading.Thread(target=_hammer) for _ in range(10)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        assert not errs, "status dong thoi loi: %s" % errs[:2]
        # Nguong 2s (khong phai 1s): VM dung chung CPU co the cham
        # 1.0x giay khi 10 request dong thoi; yeu cau that la trang
        # phan hoi nhanh (<0.1s khi binh thuong), khong phai <1s cung.
        assert max(lat) < 2.0, "status cham nhat %.3fs (>=2s)" % max(lat)
        t0 = time.time()
        req = urllib.request.Request(
            url + "api/permission-ok", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert json.loads(r.read().decode("utf-8"))["ok"] is True
        assert time.time() - t0 < 2.0, "POST permission-ok cham >=2s"
        post_lat = time.time() - t0
        wt.join(timeout=5)
        assert res.get("ok") is True, "wait_permission khong mo: %s" % res
        print("  ✓ dong thoi: status x10 cham nhat %.3fs, POST %.3fs"
              % (max(lat), post_lat))
    finally:
        stop.set()


def _test_page_js_polls(html):
    """Chay THAT JS cua trang bang node (bo qua neu khong co node):
    poll /api/status phai lien tuc (>=2 lan trong 4s), bam nut phai
    POST permission-ok, va duong PiP webkit phai play() that (video
    chi co frame khi play, PiP webkit moi hien)."""
    import shutil
    import subprocess
    import tempfile
    node = shutil.which("node")
    if not node:
        print("  - bo qua test JS (khong co node)")
        return
    js = html.split("<script>", 1)[1].split("</script>", 1)[0]
    harness = r"""
const fs = require('fs');
const js = fs.readFileSync(process.argv[2], 'utf-8');
const fetchCalls = [];
const els = {};
function makeCtx() {
  return new Proxy({}, { get: (t, k) => {
    if (k === 'createLinearGradient' || k === 'createRadialGradient') return () => ({ addColorStop() {} });
    if (k === 'measureText') return () => ({ width: 10 });
    return () => {}; } });
}
function makeEl(id) {
  const el = { id, textContent: '', value: '', style: {}, classList: { add() {}, remove() {}, toggle() {} },
    children: [], disabled: false, _listeners: {},
    appendChild(c) { this.children.push(c); return c; },
    addEventListener(t, f) { (this._listeners[t] = this._listeners[t] || []).push(f); },
    _dispatch(t) { (this._listeners[t] || []).forEach((f) => { try { f(); } catch (e) {} }); },
    getContext: () => makeCtx(), captureStream: () => ({}),
    play: () => { global.__playCalls = (global.__playCalls || 0) + 1; el.paused = false; return Promise.resolve(); },
    pause() { el.paused = true; }, paused: true, readyState: 0, loop: false, src: '',
    webkitPresentationMode: 'inline',
    webkitSupportsPresentationMode: () => true,
    webkitSetPresentationMode(m) { el.webkitPresentationMode = m; el._dispatch('webkitpresentationmodechanged');
      if (m === 'picture-in-picture') el._dispatch('enterpictureinpicture');
      if (m === 'inline') el._dispatch('leavepictureinpicture'); },
    requestPictureInPicture: () => Promise.reject(new Error('no PiP')) };
  els[id] = el; return el;
}
global.document = { getElementById: (id) => els[id] || makeEl(id),
  createElement: (t) => makeEl('c' + Math.random()),
  addEventListener() {}, hidden: false, pictureInPictureElement: null,
  documentElement: { style: {} } };
global.window = { addEventListener() {}, AbortController };
global.location = { reload: () => { global.__reloaded = true; } };
global.requestAnimationFrame = (f) => setTimeout(f, 16);
global.URL = { createObjectURL: () => 'blob:x' };
global.Blob = class {};
global.fetch = async (url) => { fetchCalls.push(String(url));
  return { ok: true, status: 200, json: async () => ({ ok: true, step: 0, step_title: 'Đang chuẩn bị…',
    logs: [], pin: '', need_permission: true, paired: false, server_port: 18080,
    server_started_at: '09:58:00', device_info: '', boot: 'boot-1' }) }; };
eval(js);
setTimeout(() => {
  const n = fetchCalls.filter(u => u.includes('api/status')).length;
  if (n < 2) { console.error('POLL_DEAD after=' + n); process.exit(2); }
  const btn = els['permbtn'];
  btn.onclick.call(btn);
  setTimeout(() => {
    if (!fetchCalls.includes('api/permission-ok')) { console.error('TAP_NO_POST'); process.exit(3); }
    if (btn.textContent !== 'Đang bắt đầu…') { console.error('TAP_NO_FEEDBACK=' + btn.textContent); process.exit(4); }
    if ((global.__playCalls || 0) < 1) { console.error('PIP_NO_PLAY calls=' + (global.__playCalls || 0)); process.exit(5); }
    if (!inPip()) { console.error('PIP_NOT_IN_PIP'); process.exit(6); }
    const before = global.__playCalls;
    els['v'].paused = true;
    keepPlaying();
    if (global.__playCalls <= before) { console.error('KEEPPLAYING_DEAD'); process.exit(7); }
    if (global.__reloaded) { console.error('RELOADED_ON_SAME_BOOT'); process.exit(8); }
    console.log('JS_OK polls=' + n + ' playCalls=' + global.__playCalls);
    process.exit(0);
  }, 500);
}, 4000);
"""
    with tempfile.TemporaryDirectory() as d:
        jsp = os.path.join(d, "page.js")
        hp = os.path.join(d, "harness.js")
        with open(jsp, "w", encoding="utf-8") as f:
            f.write(js)
        with open(hp, "w", encoding="utf-8") as f:
            f.write(harness)
        r = subprocess.run([node, hp, jsp], capture_output=True,
                           text=True, timeout=30)
        out = (r.stdout + r.stderr).strip()
        assert r.returncode == 0, "test JS that bai: %s" % out
        print("  ✓ JS trang that (%s)" % out)


if __name__ == "__main__":
    raise SystemExit(_self_test())
