# sb_anisette.py — SignBoot v12.2: header Anisette v3 cho GSA.
#
# Anisette la du lieu dinh danh may ma Apple doi khi dang nhap GSA.
# Mat khau Apple ID KHONG BAO GIO gui cho server anisette, chi gui
# cho Apple (gsa.apple.com / idmsa.apple.com).
# Phuong phap theo siboot apple/anisette.py (chi hoc phuong phap,
# code viet lai): server Mac/Windows-library, provision adi_pb truoc
# qua WebSocket /v3/provisioning_session, roi POST /v3/get_headers
# voi keychain_id 16 byte base64. Moi cap (server, client_info) giu
# 1 identity rieng. Server dung thu vien Android bi Apple tu choi
# voi -80046. Khong con fallback v1 (header v1 bi Apple tu choi).

import base64
import hashlib
import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
import uuid

try:
    from .sb_common import (SignBootError, home_dir, load_json, log, ok,
                            plist_decode, plist_encode, save_json, warn)
except ImportError:  # chay doc lap khi test
    from sb_common import (SignBootError, home_dir, load_json, log, ok,
                           plist_decode, plist_encode, save_json, warn)

# Server macOS-library truoc, roi Windows-library (thu tu siboot).
SERVERS = [
    "https://new.ani.sidestore.io",
    "https://mac-ani.jkcoxson.com",
    "https://ani.iloader.app",
    "https://ani3.stikstore.app",
    "https://ani.jkcoxson.com",
    "https://ani2.stikstore.app",
    "https://win.ani.sidestore.io",
]
ANISSETTE_SERVERS = [s.split("://", 1)[1] for s in SERVERS]
SERVER_LIST = "https://servers.sidestore.io/servers.json"
BAG_URL = "https://gsa.apple.com/grandslam/GsService2/lookup"

AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
CURRENT_MAC_CLIENT_INFO = ("<MacBookPro18,3> <Mac OS X;26.6;25F84> "
                           "<com.apple.AuthKit/1 (com.apple.akd/1.0)>")
CURRENT_MAC_USER_AGENT = ("AuthKit/1 (Macintosh; OS X 26.6) "
                          "(com.apple.akd/1.0)")
# Client info cua server chay thu vien Android — Apple tu choi (-80046).
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>",
                 "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")
CURRENT_MAC, ADVERTISED = "current-mac", "advertised"
CLAIMS = (CURRENT_MAC, ADVERTISED)

_LAST_CLAIM = {"client_info": CURRENT_MAC_CLIENT_INFO,
               "user_agent": CURRENT_MAC_USER_AGENT}


class AnisetteRejected(SignBootError):
    pass


# ---------- identity: 1 cap (server, client_info) = 1 identity ----------
def _pair_path(server, client_info):
    host = server.split("://", 1)[-1].replace("/", "_").replace(":", "_")
    kind = hashlib.sha256(client_info.encode()).hexdigest()[:8]
    return os.path.join(home_dir(), "anisette-%s-%s.json" % (host, kind))


def _load_identity(server, client_info):
    d = load_json(_pair_path(server, client_info), {}) or {}
    try:
        kid = base64.b64decode(d.get("keychain_id", ""))
        adi = base64.b64decode(d.get("adi_pb", "")) if d.get("adi_pb") \
            else None
    except Exception:
        kid, adi = b"", None
    if len(kid) != 16:
        kid, adi = os.urandom(16), None
    return {"keychain_id": kid, "adi_pb": adi}


def _save_identity(server, client_info, ident):
    d = {"keychain_id": base64.b64encode(ident["keychain_id"]).decode()}
    if ident.get("adi_pb"):
        d["adi_pb"] = base64.b64encode(ident["adi_pb"]).decode()
    try:
        save_json(_pair_path(server, client_info), d)
    except Exception:
        pass


def _forget_identity(server, client_info):
    try:
        os.remove(_pair_path(server, client_info))
    except OSError:
        pass
    return {"keychain_id": os.urandom(16), "adi_pb": None}


def machine_id():
    """keychain_id 16 byte ngau nhien, base64 — KHONG phai UUID.
    Identity mac dinh: server dau tien + client Mac hien tai."""
    ident = _load_identity(SERVERS[0], CURRENT_MAC_CLIENT_INFO)
    _save_identity(SERVERS[0], CURRENT_MAC_CLIENT_INFO, ident)
    return base64.b64encode(ident["keychain_id"]).decode()


def device_id(keychain_id):
    """X-Mme-Device-Id: UUID suy tu 16 byte keychain_id."""
    return str(uuid.UUID(bytes=bytes(keychain_id)))


def local_user(keychain_id):
    return hashlib.sha256(bytes(keychain_id)).hexdigest()


def current_claim():
    """(client_info, user_agent) cua lan get_headers thanh cong cuoi."""
    return dict(_LAST_CLAIM)


def mac_version(client):
    """(major, minor) macOS ma client_info neu ten, khong thi None."""
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            rest = client.split(marker, 1)[1].replace(">", ";")
            parts = rest.split(";")[0].strip().split(".")
            try:
                return (int(parts[0]),
                        int(parts[1]) if len(parts) > 1
                        and parts[1].isdigit() else 0)
            except ValueError:
                return None
    return None


def android_adi(info):
    c = info.get("client_info", "").strip()
    return any(c.startswith(s) for s in STOCK_CLIENTS) or "<Android;" in c


def claim_info(claim, advertised):
    if claim == ADVERTISED:
        ua = advertised.get("user_agent", "").strip() or AKD_USER_AGENT
        return {"client_info": advertised["client_info"].strip(),
                "user_agent": ua}
    return {"client_info": CURRENT_MAC_CLIENT_INFO,
            "user_agent": CURRENT_MAC_USER_AGENT}


def cpd(headers):
    """cpd cho GSA: gia tri CHUOI, khoa dung la 'icscrec'."""
    d = {"bootstrap": "true", "icscrec": "true", "loc": "en_US",
         "pbe": "false", "prkgen": "true", "svct": "iCloud"}
    for k in ("X-Mme-Device-Id", "X-Apple-I-MD", "X-Apple-I-MD-M"):
        if headers.get(k):
            d[k] = headers[k]
    return d


# ---------- HTTP JSON / plist nho ----------
def _post_json(url, body, timeout=30):
    """POST JSON, tra (status, dict). Loi mang/HTTP -> SignBootError."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        raise SignBootError("HTTP %d tu %s" % (e.code, url))
    except Exception as e:
        raise SignBootError("Khong ket noi duoc %s: %s" % (url, e))


def _get_json(url, timeout=30):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        raise SignBootError("HTTP %d tu %s" % (e.code, url))
    except Exception as e:
        raise SignBootError("Khong ket noi duoc %s: %s" % (url, e))


def _bag_urls(client_info, user_agent):
    """Lay bag GSA (chi can urls midStart/midFinishProvisioning)."""
    req = urllib.request.Request(BAG_URL, method="GET")
    req.add_header("Content-Type", "text/x-xml-plist")
    req.add_header("X-Mme-Client-Info", client_info)
    req.add_header("User-Agent", user_agent)
    req.add_header("X-Xcode-Version", "14.2 (14C18)")
    with urllib.request.urlopen(req, timeout=30) as r:
        bag = plist_decode(r.read())
    urls = bag.get("urls") if isinstance(bag, dict) else None
    if not isinstance(urls, dict):
        raise SignBootError("Bag GSA khong co urls")
    return urls


def _plist_post(url, body, client_info, user_agent, extra=None):
    """POST plist len GSA, tra dict Response (hoac dict goc)."""
    req = urllib.request.Request(url, data=plist_encode(body),
                                 method="POST")
    req.add_header("Content-Type", "text/x-xml-plist")
    req.add_header("X-Mme-Client-Info", client_info)
    req.add_header("User-Agent", user_agent)
    req.add_header("X-Xcode-Version", "14.2 (14C18)")
    req.add_header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
    for k, v in (extra or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            d = plist_decode(r.read())
    except urllib.error.HTTPError as e:
        raise SignBootError("GSA HTTP %d" % e.code)
    return d.get("Response") if isinstance(d.get("Response"), dict) else d


# ---------- WebSocket toi thieu (stdlib: socket + ssl) ----------
class _WS:
    """Client WebSocket text-frame toi thieu: handshake, frame co
    mask (client bat buoc mask), ping -> pong, close."""

    def __init__(self, url, headers, timeout=30):
        rest = url.split("://", 1)[1]
        hostport, _, path = rest.partition("/")
        host, _, port = hostport.partition(":")
        self.sock = socket.create_connection(
            (host, int(port) if port else 443), timeout=timeout)
        if url.startswith("wss://"):
            self.sock = ssl.create_default_context().wrap_socket(
                self.sock, server_hostname=host)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = ["GET /%s HTTP/1.1" % path, "Host: %s" % hostport,
                 "Upgrade: websocket", "Connection: Upgrade",
                 "Sec-WebSocket-Key: %s" % key,
                 "Sec-WebSocket-Version: 13"]
        for k, v in headers.items():
            lines.append("%s: %s" % (k, v))
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise SignBootError("WebSocket anisette dong ket noi")
            head += chunk
        if b"101" not in head.split(b"\r\n", 1)[0]:
            raise SignBootError("WebSocket anisette tu choi handshake")

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise SignBootError("WebSocket anisette dong ket noi")
            buf += chunk
        return buf

    def send_text(self, text):
        data = text.encode("utf-8")
        mask = os.urandom(4)
        head = bytearray([0x81])
        n = len(data)
        if n < 126:
            head.append(0x80 | n)
        elif n < 65536:
            head.append(0x80 | 126)
            head += n.to_bytes(2, "big")
        else:
            head.append(0x80 | 127)
            head += n.to_bytes(8, "big")
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(head) + mask + masked)

    def recv_text(self):
        payload = b""
        while True:
            b1, b2 = self._recv_exact(2)
            fin = b1 & 0x80
            op = b1 & 0x0F
            ln = b2 & 0x7F
            if ln == 126:
                ln = int.from_bytes(self._recv_exact(2), "big")
            elif ln == 127:
                ln = int.from_bytes(self._recv_exact(8), "big")
            if b2 & 0x80:
                mask = self._recv_exact(4)
                raw = self._recv_exact(ln)
                raw = bytes(x ^ mask[i % 4] for i, x in enumerate(raw))
            else:
                raw = self._recv_exact(ln)
            if op == 9:  # ping -> pong
                self.sock.sendall(bytes([0x8A, 0x80]) + os.urandom(4))
                continue
            if op == 8:
                return None
            payload += raw
            if fin:
                return payload.decode("utf-8", "replace")

    def close(self):
        try:
            self.sock.sendall(bytes([0x88, 0x80]) + os.urandom(4))
            self.sock.close()
        except Exception:
            pass


# ---------- provision + get_headers ----------
def _fetch_client_info(server):
    """GET /v3/client_info; server Android -> loi (Apple tu choi)."""
    status, info = _get_json(server + "/v3/client_info")
    if status != 200:
        raise SignBootError("%s tra HTTP %d" % (server, status))
    if not isinstance(info, dict) or not isinstance(
            info.get("client_info"), str):
        raise SignBootError("%s: client_info sai" % server)
    info = {"client_info": info["client_info"],
            "user_agent": str(info.get("user_agent") or "")}
    if android_adi(info) or not info["client_info"].strip():
        raise AnisetteRejected(
            "%s dung thu vien Android cua Apple, bi tu choi (-80046)"
            % server)
    return info


def _provision(server, ident, client_info, user_agent):
    """Provision adi_pb qua WebSocket; can GSA midStart/midFinish."""
    urls = _bag_urls(client_info, user_agent)
    start = urls.get("midStartProvisioning")
    finish = urls.get("midFinishProvisioning")
    if not isinstance(start, str) or not isinstance(finish, str):
        raise SignBootError("Bag GSA thieu midStart/midFinishProvisioning")
    ws_url = "ws" + server[len("http"):] + "/v3/provisioning_session"
    extra = {"X-Apple-I-MD-LU": local_user(ident["keychain_id"]),
             "X-Mme-Device-Id": device_id(ident["keychain_id"])}
    try:
        ws = _WS(ws_url, extra)
    except Exception as e:
        raise SignBootError("Khong mo duoc provisioning socket %s: %s"
                            % (server, e))
    try:
        while True:
            text = ws.recv_text()
            if text is None:
                raise SignBootError("Provisioning socket dong")
            m = json.loads(text)
            result = m.get("result")
            if result == "GiveIdentifier":
                reply = {"identifier": base64.b64encode(
                    ident["keychain_id"]).decode()}
            elif result == "GiveStartProvisioningData":
                r = _plist_post(start, {"Header": {}, "Request": {}},
                                client_info, user_agent, extra)
                reply = {"spim": str(r.get("spim") or "")}
            elif result == "GiveEndProvisioningData":
                r = _plist_post(finish, {"Header": {}, "Request": {
                    "cpim": str(m.get("cpim") or "")}},
                    client_info, user_agent, extra)
                reply = {"ptm": str(r.get("ptm") or ""),
                         "tk": str(r.get("tk") or "")}
            elif result == "ProvisioningSuccess":
                ident["adi_pb"] = base64.b64decode(m.get("adi_pb") or "")
                _save_identity(server, client_info, ident)
                log("Anisette: da provision voi %s" % server)
                return
            else:
                raise SignBootError(
                    "Provision anisette that bai: %s %s"
                    % (result, m.get("message") or ""))
            ws.send_text(json.dumps(reply))
    finally:
        ws.close()


def _get_headers_once(server, body):
    """POST /v3/get_headers; 5xx hoi lai toi 3 lan."""
    for asked in range(1, 4):
        status, reply = _post_json(server + "/v3/get_headers", body)
        if status >= 500 and asked < 3:
            log("Anisette: %s tra %d, hoi lai" % (server, status))
            time.sleep(1)
            continue
        if status != 200:
            raise SignBootError("Server %s tra HTTP %d" % (server, status))
        return reply if isinstance(reply, dict) else {}
    raise SignBootError("%s: khong tra loi" % server)


def _headers_from_json(obj):
    """Loc header tu phan hoi /v3/get_headers. GIU X-Apple-I-MD-RINFO
    va X-Mme-Device-Id (ban cu lam mat 2 truong nay)."""
    if isinstance(obj, dict) and isinstance(obj.get("headers"), dict):
        obj = obj["headers"]
    msg = str(obj.get("message") or obj.get("error") or "")
    if "80045" in msg or "80046" in msg:
        raise AnisetteRejected("Server anisette bi Apple tu choi (%s)"
                               % msg[:80])
    if not isinstance(obj, dict):
        raise SignBootError("Server anisette tra ve sai dinh dang")
    fields = {k: v for k, v in obj.items()
              if isinstance(v, str)
              and (k.startswith("X-Apple-I-") or k == "X-Mme-Device-Id")}
    if "X-Apple-I-MD" not in fields:
        raise SignBootError("Server anisette khong tra X-Apple-I-MD")
    fields.setdefault("X-Apple-I-MD-RINFO", "17106176")
    return fields


def _server_headers(server, claim, sim=None):
    """Header cho 1 server + 1 claim; provision truoc neu can;
    -45061 -> provision lai (toi 3 lan)."""
    adv = claim["advertised"]
    info = claim_info(claim["name"], adv)
    ident = _load_identity(server, info["client_info"])
    for _ in range(3):
        if ident.get("adi_pb") is None:
            _provision(server, ident, info["client_info"],
                       info["user_agent"])
        body = {"identifier": base64.b64encode(
            ident["keychain_id"]).decode(),
            "adi_pb": base64.b64encode(ident["adi_pb"]).decode()}
        if sim is not None:
            body.update({"sim": sim,
                         "device_id": device_id(ident["keychain_id"]),
                         "md_lu": local_user(ident["keychain_id"])})
        reply = _get_headers_once(server, body)
        if reply.get("result") == "Headers":
            fields = _headers_from_json(reply)
            fields["X-Mme-Device-Id"] = device_id(ident["keychain_id"])
            return fields, info
        msg = str(reply.get("message") or json.dumps(reply))
        log("Anisette: %s get_headers: %s" % (server, msg[:120]))
        if "-45061" in msg:
            ident = _forget_identity(server, info["client_info"])
            continue
        raise AnisetteRejected("Server anisette tu choi: %s" % msg[:120])
    raise SignBootError("Provision anisette cu that bai")


def _live_servers():
    """Danh sach server song tu servers.sidestore.io (kind 1, 2)."""
    try:
        status, obj = _get_json(SERVER_LIST, timeout=10)
        listed = obj.get("servers") if status == 200 else []
    except Exception:
        listed = []
    out = []
    for s in listed if isinstance(listed, list) else []:
        if isinstance(s, dict) and s.get("kind") in (1, 2):
            a = str(s.get("address") or "").rstrip("/")
            if a.startswith("https://") and a not in out:
                out.append(a)
    return out


def _saved_route():
    d = load_json(os.path.join(home_dir(), "anisette-route.json"),
                  {}) or {}
    srv, claim = d.get("server", ""), d.get("claim", "")
    if srv.startswith("https://") and claim in CLAIMS:
        return srv, claim
    return None


def _save_route(server, claim):
    try:
        save_json(os.path.join(home_dir(), "anisette-route.json"),
                  {"server": server, "claim": claim})
    except Exception:
        pass


def get_headers(preferred=None, sim=None):
    """Thu lan luot cac server, tra dict header X-Apple-I-*.
    preferred: host hoac URL day du (chi server do)."""
    servers = []
    if preferred:
        p = preferred if "://" in preferred else "https://" + preferred
        servers.append(p.rstrip("/"))
    route = _saved_route()
    if route and route[0] not in servers:
        servers.append(route[0])
    servers += [s for s in SERVERS if s not in servers]
    servers += [s for s in _live_servers() if s not in servers]
    last = SignBootError("Khong co server anisette")
    for server in servers:
        try:
            adv = _fetch_client_info(server)
        except Exception as e:
            last = e
            warn("%s: %s" % (server, e))
            continue
        claims = []
        if mac_version(adv["client_info"]) is not None:
            claims.append(CURRENT_MAC)
        claims.append(ADVERTISED)
        if route and route[0] == server and route[1] in claims:
            claims.remove(route[1])
            claims.insert(0, route[1])
        for name in claims:
            try:
                fields, info = _server_headers(
                    server, {"name": name, "advertised": adv}, sim)
            except Exception as e:
                last = e
                warn("%s (%s): %s" % (server, name, e))
                continue
            _LAST_CLAIM.update(info)
            _save_route(server, name)
            ok("Anisette OK • %s • %s • MD:%s..."
               % (server.split("://", 1)[1], name,
                  fields["X-Apple-I-MD"][:12]))
            return fields
    raise last


def _self_test():
    """Test offline (mock HTTP/WebSocket, khong ra mang that)."""
    # 1) Loc header: giu MD/MD-M/RINFO/Mme-Device-Id, bo loai khac.
    h = _headers_from_json(
        {"result": "Headers", "X-Apple-I-MD": "QUJD",
         "X-Apple-I-MD-M": "eA==", "X-Apple-I-MD-RINFO": "17106176",
         "X-Mme-Device-Id": "DEV-1",
         "X-Apple-I-TimeZone": "Asia/Ho_Chi_Minh",
         "Content-Type": "application/json"})
    assert h["X-Apple-I-MD"] == "QUJD" and h["X-Apple-I-MD-RINFO"] \
        == "17106176" and h["X-Mme-Device-Id"] == "DEV-1", h
    assert "Content-Type" not in h
    # 2) Thieu RINFO -> mac dinh 17106176.
    h2 = _headers_from_json({"X-Apple-I-MD": "QUJD"})
    assert h2["X-Apple-I-MD-RINFO"] == "17106176", h2
    # 3) Thieu MD -> loi; -80045/-80046 -> AnisetteRejected.
    try:
        _headers_from_json({"X-Apple-I-MD-M": "eA=="})
        raise AssertionError("thieu X-Apple-I-MD ma khong loi")
    except SignBootError:
        pass
    for code in ("80045", "80046"):
        try:
            _headers_from_json({"error": code})
            raise AssertionError("loi -%s ma khong bi tu choi" % code)
        except AnisetteRejected:
            pass
    # 4) machine_id: base64 cua 16 byte, on dinh, KHONG phai UUID.
    mid = machine_id()
    assert len(base64.b64decode(mid)) == 16 and machine_id() == mid, mid
    try:
        uuid.UUID(mid)
        raise AssertionError("machine_id van la UUID")
    except ValueError:
        pass
    # 5) cpd: gia tri chuoi, khoa 'icscrec' (khong phai 'icscre').
    c = cpd({"X-Apple-I-MD": "QUJD", "X-Mme-Device-Id": "DEV-1"})
    assert c == {"bootstrap": "true", "icscrec": "true", "loc": "en_US",
                 "pbe": "false", "prkgen": "true", "svct": "iCloud",
                 "X-Mme-Device-Id": "DEV-1", "X-Apple-I-MD": "QUJD"}, c
    # 6) Server Android bi tu choi o _fetch_client_info (mock _get_json).
    global _get_json, _post_json, _provision
    old_get, old_post, old_prov = _get_json, _post_json, _provision
    try:
        _get_json = lambda url, timeout=30: (200, {
            "client_info": STOCK_CLIENTS[0], "user_agent": ""})
        try:
            _fetch_client_info("https://x.example")
            raise AssertionError("server Android ma khong bi tu choi")
        except AnisetteRejected:
            pass
        # 7) _get_headers_once: 502 hoi lai roi 200.
        calls = {"n": 0}

        def _fake_post(url, body, timeout=30):
            calls["n"] += 1
            if calls["n"] < 3:
                return 502, {}
            return 200, {"result": "Headers", "X-Apple-I-MD": "QUJD"}

        _post_json = _fake_post
        r = _get_headers_once("https://x.example", {"identifier": "AA"})
        assert r["result"] == "Headers" and calls["n"] == 3, calls
        # 8) _server_headers: -45061 -> provision lai roi OK.
        _get_json = lambda url, timeout=30: (200, {
            "client_info": CURRENT_MAC_CLIENT_INFO,
            "user_agent": CURRENT_MAC_USER_AGENT})
        prov_calls = {"n": 0}

        def _fake_prov(server, ident, ci, ua):
            prov_calls["n"] += 1
            ident["adi_pb"] = b"ADI-GIA"

        _provision = _fake_prov
        seq = [{"result": "Error", "message": "het han -45061"},
               {"result": "Headers", "X-Apple-I-MD": "QUJD",
                "X-Apple-I-MD-M": "eA=="}]

        def _fake_post2(url, body, timeout=30):
            return 200, seq.pop(0)

        _post_json = _fake_post2
        fields, _info = _server_headers(
            "https://x.example",
            {"name": CURRENT_MAC,
             "advertised": {"client_info": CURRENT_MAC_CLIENT_INFO,
                            "user_agent": CURRENT_MAC_USER_AGENT}})
        assert fields["X-Apple-I-MD"] == "QUJD", fields
        assert prov_calls["n"] >= 1, prov_calls
        # 9) get_headers: server dau tien loi client_info, server sau OK.
        _get_json = lambda url, timeout=30: (200, {
            "client_info": CURRENT_MAC_CLIENT_INFO,
            "user_agent": CURRENT_MAC_USER_AGENT})

        def _fake_post3(url, body, timeout=30):
            return 200, {"result": "Headers", "X-Apple-I-MD": "QUJD",
                         "X-Apple-I-MD-M": "eA==",
                         "X-Apple-I-MD-RINFO": "17106176"}

        _post_json = _fake_post3
        got = get_headers(preferred="https://x.example")
        assert got["X-Apple-I-MD"] == "QUJD", got
    finally:
        _get_json, _post_json, _provision = old_get, old_post, old_prov
    print("sb_anisette self-test: header v3 + machine_id 16B + "
          "provision/-45061 + doi server OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
