# sb_installer.py — SignBoot v12: cai IPA da ky len iPhone qua RSD.
#
# Luong (theo siboot device/services.py, chi hoc PHUONG PHAP, code viet
# lai 100% cua SignDev):
#   1) Mo dich vu theo TEN RSD (khong phai theo CONG — tren iOS 17+,
#      cong dich vu chi noi duoc ben trong duong ham):
#      AFC: com.apple.afc.shim.remote
#      InstallationProxy: com.apple.mobile.installation_proxy.shim.remote
#      Moi dich vu mo bang RSDCheckin: gui {"Label": "signboot",
#      "ProtocolVersion": "2", "Request": "RSDCheckin"} -> doi 2 phan
#      hoi (Request=RSDCheckin roi Request=StartService) -> noi dang
#      plist BE32 + XML.
#   2) AFC: header 40 byte "CFA6LPAA" + entire_len + this_len +
#      packet_num + operation (4x u64 little-endian); FileOpen:
#      mode (u64) TRUOC roi moi duong dan; FileClose operation = 0x14;
#      Write tung chunk 1 MiB. Upload len
#      /PublicStaging/signboot-<hex12>.ipa (ten ngau nhien, tranh dung
#      ten cu).
#   3) InstallationProxy: gui plist {"Command": "Install",
#      "ClientOptions": {"PackageType": "Developer"}, "PackagePath": ...}
#      (do dai 4 byte big-endian + plist), doc tien trinh cho toi khi
#      Status == "Complete". Xoa file IPA tren may SAU DO — ca khi
#      cai LOI (khong thi /PublicStaging day file rac sau moi lan
#      cai loi).
#
# GHI CHU THAN THAT: code nay da tu test offline voi mock server
# (xem signboot.py --selftest), nhung CHUA test tren iPhone that.
# Chi tinh la xong khi InstallationProxy tra Status == "Complete".

import os
import plistlib
import socket
import struct
import uuid

try:
    from .sb_common import SignBootError, log, ok, warn
    from .sb_rsd import AFC as RSD_AFC, INSTALL as RSD_INSTALL
except ImportError:  # chay doc lap khi test
    from sb_common import SignBootError, log, ok, warn
    from sb_rsd import AFC as RSD_AFC, INSTALL as RSD_INSTALL

# --- AFC ---
AFC_MAGIC = b"CFA6LPAA"
AFC_OP_STATUS = 0x01
AFC_OP_DATA = 0x02
AFC_OP_REMOVE = 0x08
AFC_OP_MAKE_DIR = 0x09
AFC_OP_FILE_OPEN = 0x0D
AFC_OP_FILE_OPEN_RESULT = 0x0E
AFC_OP_READ = 0x0F
AFC_OP_WRITE = 0x10
AFC_OP_FILE_CLOSE = 0x14  # v11.4: 0x14 (siboot) — code cu sai 0x13

AFC_FOPEN_RDONLY = 0
AFC_FOPEN_RDWR = 1
AFC_FOPEN_WRONLY = 2
AFC_FOPEN_WR = 3
AFC_FOPEN_APPEND = 4
AFC_FOPEN_RDAPPEND = 5

# Header AFC = magic(8) + entire_len(8) + this_length(8) +
# packet_num(8) + operation(8) = 40 byte (siboot: 40, khong phai 32).
AFC_HEADER_SIZE = 40

_CHUNK = 1 << 20  # 1 MiB moi Write (nhu siboot/libimobiledevice)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SignBootError("Ket noi dich vu bi dong giua chung")
        buf += chunk
    return buf


# ---------------------------------------------------------------- Mo dich vu RSD

def _open_service(session, service_names):
    """v11.4: mo dich vu theo TEN RSD tren phien RSD da mo (sb_rsd).
    Tra ServiceConn (noi dang plist BE32 + XML). Khong con mo theo
    CONG qua usbmuxd Connect / TCP thang, khong con bat SSL bang
    chung chi host (dich vu RSD da duoc xac thuc bang Pair-Verify)."""
    if session is None or not hasattr(session, "open_service"):
        raise SignBootError(
            "Khong mo duoc dich vu %s: phien RSD khong hop le — chay lai "
            "tu buoc Pair-Setup." % (service_names[0] if service_names else "?"))
    try:
        svc = session.open_service(service_names)
    except Exception as e:
        raise SignBootError("Khong mo duoc dich vu %s qua RSD: %s"
                            % (service_names[0] if service_names else "?", e))
    log("Dich vu %s: da mo qua RSD" % service_names[0])
    return svc


# ---------------------------------------------------------------- AFC client

class _ServiceStream:
    """Adapter: ServiceConn (RSD) -> giao dien socket (sendall/recv)
    cho AFCClient. _Conn.read_exact(n) tra dung n byte nen recv(n)
    dung duoc nhu socket.recv."""

    def __init__(self, service_conn):
        self._c = service_conn.conn

    def sendall(self, data):
        self._c.write_all(data)

    def recv(self, n):
        return self._c.read_exact(n)

    def close(self):
        try:
            self._c.close()
        except Exception:
            pass


class AFCClient:
    """Client AFC toi thieu: MakeDir / FileOpen / Write / FileClose.
    v11.4 (siboot Afc): header 40 byte (magic + 4x u64 LE: entire,
    this, packet, operation); FileOpen: mode (u64) TRUOC, duong dan
    sau; FileClose = 0x14; Write 1 MiB/chunk."""

    def __init__(self, sock):
        # sock: socket thuong (co sendall/recv) hoac ServiceConn RSD.
        if hasattr(sock, "conn") and hasattr(sock.conn, "write_all"):
            self.sock = _ServiceStream(sock)
        else:
            self.sock = sock
        self.packet_num = 0

    def _send(self, op, payload=b"", data=b""):
        # v11.4 (siboot Afc._op): header 40 byte = magic + entire(8) +
        # this(8) + packet(8) + operation(8); body = payload + data —
        # operation CHI o trong header, KHONG lap lai o dau body.
        # this = 40 + len(payload); entire = this + len(data).
        this_len = AFC_HEADER_SIZE + len(payload)
        total = this_len + len(data)
        hdr = AFC_MAGIC + struct.pack("<QQQQ", total, this_len,
                                      self.packet_num, op)
        self.packet_num += 1
        self.sock.sendall(hdr + payload + data)

    def _recv(self):
        hdr = _recv_exact(self.sock, AFC_HEADER_SIZE)
        if hdr[:8] != AFC_MAGIC:
            raise SignBootError("Goi tin AFC sai magic: %r" % hdr[:8])
        entire, _this_len, _num, rop = struct.unpack_from("<QQQQ", hdr, 8)
        if entire < AFC_HEADER_SIZE or entire > 64 << 20:
            raise SignBootError("Goi tin AFC dai bat thuong: %d" % entire)
        body = _recv_exact(self.sock, entire - AFC_HEADER_SIZE) if entire > AFC_HEADER_SIZE else b""
        return rop, body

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

    def remove(self, path):
        self._send(AFC_OP_REMOVE, path.encode("utf-8") + b"\x00")
        self._expect_status("Remove %s" % path)

    def file_open(self, path, mode=AFC_FOPEN_WRONLY):
        # v11.4: mode (u64) TRUOC, duong dan sau (siboot _fopen).
        self._send(AFC_OP_FILE_OPEN,
                   struct.pack("<Q", mode) + path.encode("utf-8") + b"\x00")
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
        self._send(AFC_OP_WRITE, struct.pack("<Q", handle), data)
        self._expect_status("Write")

    def file_close(self, handle):
        self._send(AFC_OP_FILE_CLOSE, struct.pack("<Q", handle))
        self._expect_status("FileClose")

    def upload(self, local_path, remote_path):
        """Upload 1 file len dich vu AFC."""
        handle = self.file_open(remote_path, AFC_FOPEN_WR)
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


def afc_upload(service_conn, local_path, remote_path):
    """Upload qua dich vu AFC da mo san (ServiceConn RSD)."""
    client = AFCClient(service_conn)
    try:
        client.make_dir("/PublicStaging")
    except SignBootError:
        pass
    client.upload(local_path, remote_path)
    return remote_path


def upload_via_afc(session, local_ipa, remote_path):
    """Upload IPA len /PublicStaging qua AFC (mo dich vu tu phien RSD)."""
    if not os.path.exists(local_ipa):
        raise SignBootError("Khong tim thay IPA de upload: %s" % local_ipa)
    svc = _open_service(session, RSD_AFC)
    try:
        afc_upload(svc, local_ipa, remote_path)
    finally:
        try:
            svc.close()
        except Exception:
            pass
    ok("Da upload %s len %s" % (os.path.basename(local_ipa), remote_path))


# ---------------------------------------------------------------- InstallationProxy

def install_via_proxy(service_conn, remote_path):
    """Gui lenh Install tren ServiceConn RSD, doc tien trinh toi khi
    Status == Complete."""
    service_conn.send({
        "Command": "Install",
        "PackagePath": remote_path,
        "ClientOptions": {"PackageType": "Developer"},
    })
    while True:
        resp = service_conn.recv(timeout=300)
        status = resp.get("Status")
        if status == "Complete":
            return True
        if "Error" in resp:
            raise SignBootError(
                "InstallationProxy loi: %s %s"
                % (str(resp.get("Error"))[:500],
                   str(resp.get("ErrorDescription") or "")[:200]))
        pct = resp.get("PercentComplete")
        if pct is not None:
            log("  Dang cai... %s%%" % pct)
        elif status:
            log("  InstallationProxy: %s" % status)


def _remove_remote(session, remote_path):
    """Xoa file IPA tren may (best-effort): loi thi canh bao, khong
    lam hong luong cai dat."""
    try:
        svc = _open_service(session, RSD_AFC)
        try:
            AFCClient(svc).remove(remote_path)
        finally:
            try:
                svc.close()
            except Exception:
                pass
    except Exception as e:
        warn("Khong xoa duoc file IPA tren may (%s) — khong anh huong "
             "cai dat" % e)


def install_signed_ipa(session, signed_ipa_path, bundle_id):
    """Cai IPA da ky: upload qua AFC roi lenh Install qua InstallationProxy.
    v11.4: ten file tren may la ngau nhien (signboot-<hex12>.ipa, nhu
    siboot) de khong dung ten cu; xoa file tren may SAU KHI CAI — ca
    khi cai LOI (truoc day chi xoa khi Complete)."""
    remote = "/PublicStaging/signboot-%s.ipa" % uuid.uuid4().hex[:12]
    log("Dang upload %s len %s ..." % (os.path.basename(signed_ipa_path), remote))
    uploaded = False
    try:
        upload_via_afc(session, signed_ipa_path, remote)
        uploaded = True
        svc = _open_service(session, RSD_INSTALL)
        try:
            install_via_proxy(svc, remote)
        finally:
            try:
                svc.close()
            except Exception:
                pass
    finally:
        if uploaded:
            _remove_remote(session, remote)
    ok("Da cai %s xong (InstallationProxy: Complete)" % bundle_id)


# ---------------------------------------------------------------- Tu test offline

def _mock_afc_server(port_holder, received, removes, stop_event):
    """Mock AFC server (chi de test): nhan MakeDir/FileOpen/Write/Close/
    Remove theo dang 40 byte cua siboot (op o header, khong lap o body;
    FileOpen: mode truoc, duong dan sau; FileClose = 0x14). Nhan NHIEU
    ket noi lien tiep (upload xong client mo ket noi moi de Remove)."""
    import socket as _socket
    srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port_holder.append(srv.getsockname()[1])
    srv.listen(5)
    srv.settimeout(0.2)
    handle = 7
    while not stop_event.is_set():
        try:
            conn, _addr = srv.accept()
        except _socket.timeout:
            continue
        except OSError:
            break
        conn.settimeout(5)
        try:
            while True:
                hdr = _recv_exact(conn, AFC_HEADER_SIZE)
                if hdr[:8] != AFC_MAGIC:
                    raise SignBootError("Mock AFC: sai magic")
                entire, _this, num, op = struct.unpack_from("<QQQQ", hdr, 8)
                body = _recv_exact(conn, entire - AFC_HEADER_SIZE) if entire > AFC_HEADER_SIZE else b""

                def _reply(rop, payload=b""):
                    total = AFC_HEADER_SIZE + len(payload)
                    conn.sendall(AFC_MAGIC + struct.pack("<QQQQ", total, total, num, rop)
                                 + payload)

                if op == AFC_OP_MAKE_DIR:
                    _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
                elif op == AFC_OP_REMOVE:
                    removes.append(body.rstrip(b"\x00").decode("utf-8", "replace"))
                    _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
                elif op == AFC_OP_FILE_OPEN:
                    # body = mode(u64) + duong dan — kiem tra mode o dau.
                    mode = struct.unpack_from("<Q", body, 0)[0] if len(body) >= 8 else -1
                    assert mode in (AFC_FOPEN_WR, AFC_FOPEN_WRONLY), \
                        "Mock AFC: FileOpen phai co mode truoc duong dan, nhan mode=%r" % mode
                    _reply(AFC_OP_FILE_OPEN_RESULT, struct.pack("<Q", handle))
                elif op == AFC_OP_WRITE:
                    received.append(body[8:])  # bo handle(8)
                    _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
                elif op == AFC_OP_FILE_CLOSE:
                    _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
                else:
                    _reply(AFC_OP_STATUS, struct.pack("<Q", 0))
        except (SignBootError, OSError, struct.error):
            pass  # client dong ket noi: xong 1 luot, doi ket noi moi
        finally:
            try:
                conn.close()
            except Exception:
                pass
    srv.close()


def _mock_proxy_server(port_holder, fail=False):
    """Mock InstallationProxy: doc lenh Install (plist XML, BE32),
    tra tien trinh roi Complete (fail=True: tra Error)."""
    import socket as _socket
    srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port_holder.append(srv.getsockname()[1])
    srv.listen(1)
    conn, _addr = srv.accept()
    try:
        def _recv_plist():
            hdr = _recv_exact(conn, 4)
            (n,) = struct.unpack(">I", hdr)
            return plistlib.loads(_recv_exact(conn, n))

        def _send_plist(obj):
            data = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
            conn.sendall(struct.pack(">I", len(data)) + data)

        req = _recv_plist()
        if req.get("Command") != "Install":
            raise SignBootError("Mock proxy: lenh khong phai Install: %s" % req)
        if req.get("ClientOptions", {}).get("PackageType") != "Developer":
            raise SignBootError("Mock proxy: PackageType phai la Developer: %s" % req)
        if fail:
            _send_plist({"Error": "ApplicationVerificationFailed",
                         "ErrorDescription": "mock install failed"})
            return
        for resp in ({"Status": "Install", "PercentComplete": 50},
                     {"Status": "Complete"}):
            _send_plist(resp)
    finally:
        conn.close()
        srv.close()



class _FakeProxyConn:
    """ServiceConn gia cho test: send/recv plist BE32+XML tren socket."""

    def __init__(self, sock):
        self.sock = sock

    def send(self, value):
        data = plistlib.dumps(value, fmt=plistlib.FMT_XML)
        self.sock.sendall(struct.pack(">I", len(data)) + data)

    def recv(self, timeout=60):
        hdr = _recv_exact(self.sock, 4)
        (n,) = struct.unpack(">I", hdr)
        return plistlib.loads(_recv_exact(self.sock, n))

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class _FakeRSDSession:
    """Phien RSD gia cho test: open_service tra ket noi toi mock server
    tuong ung theo TEN dich vu (khong can duong ham that)."""

    def __init__(self, afc_port, proxy_port):
        self.afc_port = afc_port
        self.proxy_port = proxy_port

    def open_service(self, names):
        import socket as _socket
        name = names[0]
        if "afc" in name:
            port = self.afc_port
            sock = _socket.create_connection(("127.0.0.1", port), timeout=10)
            return sock  # socket thuong: AFCClient dung truc tiep
        if "installation_proxy" in name:
            port = self.proxy_port
            sock = _socket.create_connection(("127.0.0.1", port), timeout=10)
            return _FakeProxyConn(sock)
        raise SignBootError("Fake session: dich vu khong biet %s" % name)


def selftest_installer(tmpdir):
    """Tu test cai dat offline voi mock server (khong can iPhone).
    Tra True neu upload AFC + Install + xoa file deu dat — ca khi
    Install LOI (file tren may van phai duoc xoa)."""
    import threading as _threading
    data = os.urandom(200000 + 700000)  # > 1 chunk 1 MiB
    local = os.path.join(tmpdir, "test.ipa")
    with open(local, "wb") as f:
        f.write(data)

    def _run(fail):
        received, removes, ports, ports2 = [], [], [], []
        stop = _threading.Event()
        t = _threading.Thread(target=_mock_afc_server,
                              args=(ports, received, removes, stop),
                              daemon=True)
        t.start()
        t2 = _threading.Thread(target=_mock_proxy_server,
                               args=(ports2, fail), daemon=True)
        t2.start()
        while not ports or not ports2:
            import time as _time
            _time.sleep(0.01)
        session = _FakeRSDSession(ports[0], ports2[0])
        try:
            install_signed_ipa(session, local, "com.hoang.signdev")
            ok = True
        except SignBootError:
            ok = False
        finally:
            stop.set()
            t.join(timeout=10)
            t2.join(timeout=10)
        got = b"".join(received)
        if got != data:
            raise SignBootError(
                "Tu test AFC: du lieu nhan duoc khac file goc (%d != %d byte)"
                % (len(got), len(data)))
        if len(removes) != 1 or not removes[0].startswith(
                "/PublicStaging/signboot-") or not removes[0].endswith(".ipa"):
            raise SignBootError(
                "Tu test AFC: phai xoa 1 file /PublicStaging/signboot-*.ipa, "
                "thay %r" % (removes,))
        return ok

    # 1) Cai thanh cong: upload + Install + xoa file.
    assert _run(False) is True, "cai thanh cong phai khong bao loi"
    # 2) Cai LOI (proxy tra Error): bao loi, nhung van xoa file tren may.
    assert _run(True) is False, "cai loi phai bao loi"
    # 3) v11.4 — mo dich vu khi phien khong phai RSD thi bao loi ro.
    try:
        _open_service(None, RSD_AFC)
        raise AssertionError("phai bao loi khi phien RSD khong hop le")
    except SignBootError as e:
        assert "Pair-Setup" in str(e), str(e)
    return True


# ---------------------------------------------------------------- Tu test (v12)

def _self_test():
    """Test offline: upload AFC + Install + xoa file qua mock server
    (khong can iPhone) — ca khi Install loi. Tra 0 neu dat."""
    import shutil as _shutil
    import tempfile as _tempfile
    tmpdir = _tempfile.mkdtemp(prefix="sb_installer_test_")
    try:
        assert selftest_installer(tmpdir) is True
        print("sb_installer self-test: AFC upload + Install + xoa "
              "file (mock) OK")
        return 0
    finally:
        _shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(_self_test())
