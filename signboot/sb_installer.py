# sb_installer.py — signboot v2: cai IPA da ky len iPhone qua lockdownd (tu chu).
#
# Luong (theo ideviceinstaller / libimobiledevice, mo ta cong khai):
#   1) Tren phien lockdownd da mo (sb_pairing.start_session): gui
#      {"Request": "StartService", "Service": "com.apple.afc"} ->
#      nhan Port (+ EnableServiceSSL). Mo ket noi moi toi dich vu do
#      QUA DUONG HAM CDTunnel (v8.1: stream TCP ao moi tren mux cua
#      phien, toi ::1:port — giong pymobiledevice3/go-ios); chi khi
#      phien khong co tunnel moi roi ve usbmux Connect (DeviceID 1,
#      PortNumber = htons(port)) roi noi thang TCP toi 10.7.0.1:<port>
#      (duong cu, chua kiem chung tren iOS 27).
#   2) AFC: goi tin 32 byte "CFA6LPAA" + entire_len + this_len +
#      packet_num (u64 little-endian), roi body = operation (u64) +
#      du lieu. FileOpen("w") -> Write tung chunk 64KB -> FileClose.
#      Upload len /PublicStaging/<bundle>.ipa.
#   3) StartService "com.apple.mobile.installation_proxy" tuong tu,
#      gui plist {"Command": "Install", "PackagePath": ...} (do dai
#      4 byte big-endian + plist), doc tien trinh cho toi khi
#      Status == "Complete". Neu dich vu doi SSL thi thu bat SSL
#      bang chung chi ghep noi (neu co trong pairing record); khong
#      co chung chi thi BAO LOI RO chu khong gia vo cai xong.
#
# GHI CHU THAN THAT: code nay da tu test offline voi mock server
# (xem signboot.py --selftest), nhung CHUA test tren iPhone that.
# Giao thuc AFC / InstallationProxy co the khac o chi tiet (so
# hieu operation, SSL) — lan chay dau tren may that neu loi thi
# gui log lai (ma loi + goi tin tra ve) de sua. Chi tinh la xong
# khi InstallationProxy tra Status == "Complete".

import os
import plistlib
import socket
import struct
import subprocess
import tempfile

import sb_pairing
from sb_common import DEVICE_HOST, HOME, SignBootError, log, ok, warn

# --- AFC ---
AFC_MAGIC = b"CFA6LPAA"
AFC_OP_STATUS = 0x01
AFC_OP_DATA = 0x02
AFC_OP_MAKE_DIR = 0x09
AFC_OP_FILE_OPEN = 0x0D
AFC_OP_FILE_OPEN_RESULT = 0x0E
AFC_OP_READ = 0x0F
AFC_OP_WRITE = 0x10
AFC_OP_FILE_CLOSE = 0x13

AFC_FOPEN_RDONLY = 0
AFC_FOPEN_RW = 1
AFC_FOPEN_WRONLY = 2
AFC_FOPEN_WR = 3
AFC_FOPEN_APPEND = 4
AFC_FOPEN_RDAPPEND = 5

# Header AFC = magic(8) + entire_len(8) + this_length(8) + packet_num(8)
AFC_HEADER_SIZE = 32

_CHUNK = 65536


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SignBootError("Ket noi dich vu bi dong giua chung")
        buf += chunk
    return buf


# ---------------------------------------------------------------- StartService

def _start_service(session_sock, session_id, service):
    """Goi lockdownd StartService tren phien da mo. Tra (port, enable_ssl).
    v3: session_sock la socket lockdownd nen PHAI dung framing big-endian
    (_lockdown_send_recv), khong dung _send_recv (usbmuxd, little-endian)."""
    resp = sb_pairing._lockdown_send_recv(
        session_sock,
        {"Request": "StartService", "Service": service,
         "SessionID": session_id, "Label": "signboot"})
    if resp.get("Error"):
        raise SignBootError(
            "StartService %s loi: %s (tra ve: %s)"
            % (service, resp.get("Error"), str(resp)[:300]))
    port = resp.get("Port")
    if not port:
        raise SignBootError(
            "StartService %s khong tra ve Port (tra ve: %s)"
            % (service, str(resp)[:300]))
    return int(port), bool(resp.get("EnableServiceSSL"))


def _connect_service(port, session_sock=None):
    """Mo ket noi toi 1 dich vu lockdownd o cong port.
    v8.1 — DUONG CHINH LA DUONG HAM: mo stream TCP ao moi tren mux
    CDTunnel cua phien hien tai (toi ::1:port). Tren iOS 17+, cong
    dich vu ma StartService tra ve chi noi duoc ben trong duong ham;
    noi thang TCP toi 10.7.0.1:port la duong cu (truoc iOS 17) va
    usbmuxd Connect can usbmuxd tren may — tren iPhone thuong khong
    co. Chi khi phien khong co tunnel (socket cu / chay test) moi roi
    ve 2 duong cu, va ghi warn RO de log cho biet dang dung duong
    chua kiem chung."""
    if session_sock is not None and getattr(session_sock, "tunnel", None) is not None:
        return sb_pairing.open_service_stream(session_sock, port)
    warn("Dich vu o cong %d: phien khong co CDTunnel — roi ve duong cu "
         "(usbmuxd Connect roi noi thang TCP), CHUA KIEM CHUNG tren "
         "iOS 27; neu loi, hay chay lai tu buoc Pair-Setup de co tunnel"
         % port)
    # Cach 1: usbmux Connect (DeviceID 1 — may dau tien thay qua VPN)
    try:
        sock = sb_pairing.connect()
        resp = sb_pairing._send_recv(sock, {
            "MessageType": "Connect", "DeviceID": 1,
            "PortNumber": socket.htons(port), "ProtocolVersion": "2"})
        if resp.get("Result") == "Success" or resp.get("Number") == 0:
            return sock
        warn("usbmux Connect tra ve %s, thu noi thang TCP" % str(resp)[:200])
        sock.close()
    except Exception as e:
        warn("usbmux Connect loi (%s), thu noi thang TCP" % e)
    # Cach 2: noi thang toi cong dich vu
    try:
        return socket.create_connection((DEVICE_HOST, port), timeout=15)
    except Exception as e:
        raise SignBootError(
            "Khong noi duoc dich vu o cong %d: %s" % (port, e))


def _maybe_wrap_ssl(sock, service):
    """Neu dich vu doi SSL: thu bat SSL bang chung chi ghep noi.
    Chung chi nam trong pairing record (DER) — chuyen sang PEM bang
    openssl roi dung ssl.SSLContext. Khong co chung chi thi bao loi."""
    record = sb_pairing.load_pair_record()
    if not record:
        raise SignBootError(
            "Dich vu %s doi SSL nhung khong co file ghep noi — chay buoc Pair truoc"
            % service)
    host_cert = record.get("HostCertificate")
    host_key = record.get("HostPrivateKey")
    root_cert = record.get("RootCertificate")
    if not host_cert or not host_key:
        raise SignBootError(
            "Dich vu %s doi SSL nhung pairing record khong co chung chi "
            "— file ghep noi cu co the khong du, hay xoa pairing.plist "
            "roi ghep lai." % service)
    import ssl
    tmpdir = tempfile.mkdtemp(prefix="signboot-ssl-")
    try:
        cert_pem = os.path.join(tmpdir, "host-cert.pem")
        key_pem = os.path.join(tmpdir, "host-key.pem")
        ca_pem = os.path.join(tmpdir, "root-cert.pem")

        def _der_to_pem(der_bytes, out_pem, kind):
            der_path = os.path.join(tmpdir, "in.der")
            with open(der_path, "wb") as f:
                f.write(der_bytes)
            r = subprocess.run(
                ["openssl", "x509", "-inform", "DER", "-in", der_path,
                 "-out", out_pem] if kind == "cert" else
                ["openssl", "pkcs8", "-inform", "DER", "-in", der_path,
                 "-out", out_pem, "-nocrypt"],
                capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                raise SignBootError("Chuyen chung chi DER->PEM loi: %s"
                                    % (r.stderr or r.stdout)[:200])

        _der_to_pem(host_cert, cert_pem, "cert")
        _der_to_pem(host_key, key_pem, "key")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if root_cert:
            _der_to_pem(root_cert, ca_pem, "cert")
            ctx.load_verify_locations(cafile=ca_pem)
        ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
        return ctx.wrap_socket(sock, server_hostname=DEVICE_HOST)
    except SignBootError:
        raise
    except Exception as e:
        raise SignBootError("Bat SSL cho %s loi: %s" % (service, e))


def _open_service(session_sock, session_id, service):
    """StartService + ket noi + (SSL neu can). Tra socket dich vu."""
    port, enable_ssl = _start_service(session_sock, session_id, service)
    log("Dich vu %s o cong %d (SSL=%s)" % (service, port, enable_ssl))
    sock = _connect_service(port, session_sock)
    if enable_ssl:
        sock = _maybe_wrap_ssl(sock, service)
    return sock


# ---------------------------------------------------------------- AFC client

class AFCClient:
    """Client AFC toi thieu: MakeDir / FileOpen / Write / FileClose."""

    def __init__(self, sock):
        self.sock = sock
        self.packet_num = 0

    def _send(self, op, payload=b""):
        body = struct.pack("<Q", op) + payload
        total = AFC_HEADER_SIZE + len(body)
        hdr = AFC_MAGIC + struct.pack("<QQQ", total, total, self.packet_num)
        self.packet_num += 1
        self.sock.sendall(hdr + body)

    def _recv(self):
        hdr = _recv_exact(self.sock, AFC_HEADER_SIZE)
        if hdr[:8] != AFC_MAGIC:
            raise SignBootError("Goi tin AFC sai magic: %r" % hdr[:8])
        _entire, this_len, _num = struct.unpack_from("<QQQ", hdr, 8)
        if this_len < AFC_HEADER_SIZE:
            raise SignBootError("Goi tin AFC qua ngan: %d" % this_len)
        body = _recv_exact(self.sock, this_len - AFC_HEADER_SIZE)
        op = struct.unpack_from("<Q", body, 0)[0]
        return op, body[8:]

    def _expect_status(self, what):
        op, data = self._recv()
        if op == AFC_OP_STATUS:
            status = struct.unpack_from("<Q", data, 0)[0] if len(data) >= 8 else -1
            if status != 0:
                raise SignBootError("AFC %s loi, status=%d" % (what, status))
            return
        if op == AFC_OP_DATA:
            return  # mot so lenh tra Data thay vi Status
        raise SignBootError("AFC %s tra ve operation la 0x%x" % (what, op))

    def make_dir(self, path):
        self._send(AFC_OP_MAKE_DIR, path.encode("utf-8") + b"\x00")
        try:
            self._expect_status("MakeDir %s" % path)
        except SignBootError as e:
            # Thu muc da ton tai thi bo qua
            if "status=" in str(e):
                warn("MakeDir %s: %s (co the da ton tai, bo qua)" % (path, e))
            else:
                raise

    def file_open(self, path, mode=AFC_FOPEN_WRONLY):
        self._send(AFC_OP_FILE_OPEN,
                   path.encode("utf-8") + b"\x00" + struct.pack("<Q", mode))
        op, data = self._recv()
        if op == AFC_OP_FILE_OPEN_RESULT:
            if len(data) < 8:
                raise SignBootError("FileOpen tra ve handle thieu")
            return struct.unpack_from("<Q", data, 0)[0]
        if op == AFC_OP_STATUS:
            status = struct.unpack_from("<Q", data, 0)[0] if len(data) >= 8 else -1
            raise SignBootError("AFC FileOpen %s loi, status=%d" % (path, status))
        raise SignBootError("AFC FileOpen tra ve operation la 0x%x" % op)

    def file_write(self, handle, data):
        self._send(AFC_OP_WRITE, struct.pack("<Q", handle) + data)
        self._expect_status("Write")

    def file_close(self, handle):
        self._send(AFC_OP_FILE_CLOSE, struct.pack("<Q", handle))
        self._expect_status("FileClose")

    def upload(self, local_path, remote_path):
        """Upload 1 file len dich vu AFC."""
        handle = self.file_open(remote_path, AFC_FOPEN_WRONLY)
        try:
            size = os.path.getsize(local_path)
            sent = 0
            with open(local_path, "rb") as f:
                while True:
                    chunk = f.read(_CHUNK)
                    if not chunk:
                        break
                    self.file_write(handle, chunk)
                    sent += len(chunk)
            log("  Da upload %d/%d byte" % (sent, size))
        finally:
            self.file_close(handle)


def afc_upload(service_sock, local_path, remote_path):
    """Upload qua socket AFC da mo san (dung cho selftest + goi truc tiep)."""
    client = AFCClient(service_sock)
    try:
        client.make_dir("/PublicStaging")
    except SignBootError:
        pass
    client.upload(local_path, remote_path)
    return remote_path


def upload_via_afc(sock, session_id, local_ipa, remote_path):
    """Upload IPA len /PublicStaging qua AFC (mo dich vu tu phien lockdownd)."""
    if not os.path.exists(local_ipa):
        raise SignBootError("Khong tim thay IPA de upload: %s" % local_ipa)
    svc = _open_service(sock, session_id, "com.apple.afc")
    try:
        afc_upload(svc, local_ipa, remote_path)
    finally:
        try:
            svc.close()
        except Exception:
            pass
    ok("Da upload %s len %s" % (os.path.basename(local_ipa), remote_path))


# ---------------------------------------------------------------- InstallationProxy

def _send_plist_be(sock, obj):
    data = plistlib.dumps(obj, fmt=plistlib.FMT_BINARY)
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_plist_be(sock):
    hdr = _recv_exact(sock, 4)
    (n,) = struct.unpack(">I", hdr)
    if n <= 0 or n > 16 * 1024 * 1024:
        raise SignBootError("Goi tin InstallationProxy dai bat thuong: %d" % n)
    return plistlib.loads(_recv_exact(sock, n))


def install_via_proxy(service_sock, remote_path):
    """Gui lenh Install, doc tien trinh toi khi Status == Complete."""
    _send_plist_be(service_sock, {
        "Command": "Install",
        "PackagePath": remote_path,
        "ClientOptions": {"PackageType": "Developer"},
    })
    while True:
        resp = _recv_plist_be(service_sock)
        status = resp.get("Status")
        if status == "Complete":
            return True
        if "Error" in resp:
            raise SignBootError(
                "InstallationProxy loi: %s" % str(resp.get("Error"))[:500])
        pct = resp.get("PercentComplete")
        if pct is not None:
            log("  Dang cai... %s%%" % pct)
        elif status:
            log("  InstallationProxy: %s" % status)


def install_signed_ipa(sock, session_id, signed_ipa_path, bundle_id):
    """Cai IPA da ky: upload qua AFC roi lenh Install qua InstallationProxy."""
    remote = "/PublicStaging/%s.ipa" % bundle_id
    log("Dang upload %s len %s ..." % (os.path.basename(signed_ipa_path), remote))
    upload_via_afc(sock, session_id, signed_ipa_path, remote)
    svc = _open_service(sock, session_id, "com.apple.mobile.installation_proxy")
    try:
        install_via_proxy(svc, remote)
    finally:
        try:
            svc.close()
        except Exception:
            pass
    ok("Da cai %s xong (InstallationProxy: Complete)" % bundle_id)


# ---------------------------------------------------------------- Tu test offline

def _mock_afc_server(port_holder, received):
    """Mock AFC server (chi de test): nhan FileOpen/Write/Close/MakeDir."""
    import socket as _socket
    import threading as _threading
    srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port_holder.append(srv.getsockname()[1])
    srv.listen(1)
    conn, _addr = srv.accept()
    handle = 7
    try:
        while True:
            hdr = _recv_exact(conn, AFC_HEADER_SIZE)
            if hdr[:8] != AFC_MAGIC:
                raise SignBootError("Mock AFC: sai magic")
            _entire, this_len, num = struct.unpack_from("<QQQ", hdr, 8)
            body = _recv_exact(conn, this_len - AFC_HEADER_SIZE)
            op = struct.unpack_from("<Q", body, 0)[0]

            def _reply(rop, payload=b""):
                rbody = struct.pack("<Q", rop) + payload
                total = AFC_HEADER_SIZE + len(rbody)
                conn.sendall(AFC_MAGIC + struct.pack("<QQQ", total, total, num)
                             + rbody)

            if op == AFC_OP_MAKE_DIR:
                _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
            elif op == AFC_OP_FILE_OPEN:
                _reply(AFC_OP_FILE_OPEN_RESULT, struct.pack("<Q", handle))
            elif op == AFC_OP_WRITE:
                received.append(body[16:])  # bo operation(8) + handle(8)
                _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
            elif op == AFC_OP_FILE_CLOSE:
                _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
                break
            else:
                _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
    finally:
        conn.close()
        srv.close()


def _mock_proxy_server(port_holder):
    """Mock InstallationProxy: doc lenh Install, tra tien trinh roi Complete."""
    import socket as _socket
    srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port_holder.append(srv.getsockname()[1])
    srv.listen(1)
    conn, _addr = srv.accept()
    try:
        req = _recv_plist_be(conn)
        if req.get("Command") != "Install":
            raise SignBootError("Mock proxy: lenh khong phai Install: %s" % req)
        for resp in ({"Status": "Install", "PercentComplete": 50},
                     {"Status": "Complete"}):
            _send_plist_be(conn, resp)
    finally:
        conn.close()
        srv.close()


def selftest_installer(tmpdir):
    """Tu test cai dat offline voi mock server (khong can iPhone).
    Tra True neu upload AFC + Install deu dat."""
    import socket as _socket
    import threading as _threading
    # 1) AFC upload
    data = os.urandom(200000)  # > 3 chunk 64KB
    local = os.path.join(tmpdir, "test.ipa")
    with open(local, "wb") as f:
        f.write(data)
    received = []
    ports = []
    t = _threading.Thread(target=_mock_afc_server, args=(ports, received),
                         daemon=True)
    t.start()
    while not ports:
        import time as _time
        _time.sleep(0.01)
    sock = _socket.create_connection(("127.0.0.1", ports[0]), timeout=10)
    try:
        afc_upload(sock, local, "/PublicStaging/com.hoang.signdev.ipa")
    finally:
        sock.close()
    t.join(timeout=10)
    got = b"".join(received)
    if got != data:
        raise SignBootError(
            "Tu test AFC: du lieu nhan duoc khac file goc (%d != %d byte)"
            % (len(got), len(data)))
    # 2) InstallationProxy Install
    ports2 = []
    t2 = _threading.Thread(target=_mock_proxy_server, args=(ports2,),
                          daemon=True)
    t2.start()
    while not ports2:
        import time as _time
        _time.sleep(0.01)
    sock2 = _socket.create_connection(("127.0.0.1", ports2[0]), timeout=10)
    try:
        install_via_proxy(sock2, "/PublicStaging/com.hoang.signdev.ipa")
    finally:
        sock2.close()
    t2.join(timeout=10)
    # 3) v8.1 — _connect_service QUA DUONG HAM: session co tunnel thi
    #    phai mo stream ao tren mux (khong dung usbmux/TCP thang).
    from sb_cdtunnel import CDTunnel, _FakePeerStream
    from sb_rppairing import _TunnelSocket

    class _FakeSession:
        def __init__(self, tunnel):
            self.tunnel = tunnel

    fake = _FakePeerStream()
    tun = CDTunnel(fake, "fd00::1", "fd00::2")
    svc = _connect_service(62078, _FakeSession(tun))
    assert isinstance(svc, _TunnelSocket), type(svc)
    svc.sendall(b"ping-svc")
    assert svc.recv(8) == b"ping-svc", "dich vu qua tunnel phai echo duoc"
    svc.close()
    # 4) v8.1 — khong co tunnel thi roi ve duong cu va bao loi ro
    #    (khong gia vo thanh cong): usbmux bi gia lap loi ngay.
    orig_connect = sb_pairing.connect
    try:
        def _no_usbmux():
            raise SignBootError("gia lap: khong co usbmuxd")
        sb_pairing.connect = _no_usbmux
        try:
            _connect_service(59999, _FakeSession(None))
            raise AssertionError("phai bao loi khi ca 2 duong cu deu hong")
        except SignBootError as e:
            assert "59999" in str(e), str(e)
    finally:
        sb_pairing.connect = orig_connect
    return True
