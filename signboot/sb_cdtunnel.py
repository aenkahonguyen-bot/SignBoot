"""signboot v5 part: CDTunnel IPv6 + minimal userspace TCP to RSD.

Pure stdlib. Wraps an already-established TLS-PSK byte stream
(.send(bytes)/.recv(n)) and speaks raw IPv6/TCP inside it, so the
caller can open a TCP connection to RSD (the remote side inside the
tunnel) without a kernel TCP stack.

Framing: each IPv6 packet is written verbatim to the TLS stream.
On read, the 40-byte IPv6 header is read first, then exactly
payload_length more bytes -- the IPv6 header itself carries the
length, so no extra framing is needed.

This module does NOT connect to any device, does NOT do TLS-PSK,
lockdownd pairing or RPPairing itself. The caller must supply a
connected, decrypted TLS-PSK stream. If the handshake cannot be
completed, cdtunnel_connect() raises -- it never returns a fake
stream.

Honest limits (see bottom / README notes):
 - No congestion control, no SACK, no window scaling, no TCP
   retransmission of DATA segments (only SYN is retransmitted).
   A lost data segment stalls recv() until the peer retransmits
   or the caller retries; send() does not wait for ACKs.
 - recv() depends on the underlying stream raising a timeout
   (socket.timeout / TimeoutError) when idle; a stream that
   blocks forever will block this code forever.
 - IPv6 addresses are passed as 16-byte packed addresses
   (socket.inet_pton(AF_INET6, ...) output) or as text.
"""
import random
import socket
import struct
import time

__all__ = [
    "FLAG_FIN", "FLAG_SYN", "FLAG_RST", "FLAG_PSH", "FLAG_ACK",
    "ipv6_addr", "ipv6_build", "ipv6_parse", "tcp_checksum",
    "tcp_build", "tcp_parse", "CDTunnelStream", "cdtunnel_connect",
    "CDTunnel", "CDTunnelError", "HandshakeError",
]

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10

IPPROTO_TCP = 6
IPV6_HDR_LEN = 40
TCP_HDR_LEN = 20
# 1280 (IPv6 minimum MTU) - 40 (IPv6) - 20 (TCP) = 1220.
DEFAULT_MSS = 1220


class CDTunnelError(Exception):
    """Base error for this module."""


class HandshakeError(CDTunnelError):
    """TCP 3-way handshake could not be completed."""


def ipv6_addr(addr):
    """str -> 16-byte packed IPv6 address; bytes pass through."""
    if isinstance(addr, (bytes, bytearray)):
        if len(addr) != 16:
            raise ValueError("IPv6 address must be 16 bytes")
        return bytes(addr)
    if isinstance(addr, str):
        return socket.inet_pton(socket.AF_INET6, addr)
    raise TypeError("IPv6 address must be str or 16 bytes")


def _checksum(data):
    """Internet checksum (RFC 2460 / RFC 793), over even-length data."""
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv6_build(src, dst, payload, next_header=IPPROTO_TCP, hop_limit=64,
               traffic_class=0, flow_label=0):
    """Build one IPv6 packet. src/dst: str or 16-byte packed address."""
    src_b, dst_b = ipv6_addr(src), ipv6_addr(dst)
    first = (6 << 28) | ((traffic_class & 0xFF) << 20) | (flow_label & 0xFFFFF)
    hdr = struct.pack(">IHBB16s16s", first, len(payload), next_header,
                      hop_limit, src_b, dst_b)
    return hdr + payload


def ipv6_parse(packet):
    """Parse an IPv6 packet -> dict. Raises ValueError on bad input."""
    if len(packet) < IPV6_HDR_LEN:
        raise ValueError("packet shorter than IPv6 header (%d bytes)" % len(packet))
    first, plen, nxt, hop, src, dst = struct.unpack(">IHBB16s16s", packet[:IPV6_HDR_LEN])
    if (first >> 28) != 6:
        raise ValueError("not an IPv6 packet (version %d)" % (first >> 28))
    if len(packet) < IPV6_HDR_LEN + plen:
        raise ValueError("truncated IPv6 packet: need %d, got %d"
                         % (IPV6_HDR_LEN + plen, len(packet)))
    return {"version": 6, "traffic_class": (first >> 20) & 0xFF,
            "flow_label": first & 0xFFFFF, "payload_length": plen,
            "next_header": nxt, "hop_limit": hop, "src": src, "dst": dst,
            "payload": packet[IPV6_HDR_LEN:IPV6_HDR_LEN + plen]}


def tcp_checksum(src, dst, segment):
    """TCP checksum over the IPv6 pseudo-header + segment."""
    pseudo = ipv6_addr(src) + ipv6_addr(dst) + struct.pack(">I3xB", len(segment), IPPROTO_TCP)
    return _checksum(pseudo + segment)


def tcp_build(src_port, dst_port, seq, ack, flags, window, payload=b"",
              options=b"", src="::1", dst="::1"):
    """Build a TCP segment (header + options + payload) with checksum."""
    if len(options) % 4:
        options += b"\x01" * (4 - len(options) % 4)  # NOP pad
    doff = (TCP_HDR_LEN + len(options)) // 4
    hdr = struct.pack(">HHIIBBHHH", src_port, dst_port, seq & 0xFFFFFFFF,
                      ack & 0xFFFFFFFF, (doff << 4), flags, window & 0xFFFF,
                      0, 0)
    seg = hdr + options + payload
    csum = tcp_checksum(src, dst, seg)
    hdr = struct.pack(">HHIIBBHHH", src_port, dst_port, seq & 0xFFFFFFFF,
                      ack & 0xFFFFFFFF, (doff << 4), flags, window & 0xFFFF,
                      csum, 0)
    return hdr + options + payload


def tcp_parse(segment, src="::1", dst="::1", verify_checksum=True):
    """Parse a TCP segment -> dict. Raises ValueError on bad input."""
    if len(segment) < TCP_HDR_LEN:
        raise ValueError("segment shorter than TCP header")
    sport, dport, seq, ack, doff_flags, flags, win, csum, urg = struct.unpack(
        ">HHIIBBHHH", segment[:TCP_HDR_LEN])
    doff = (doff_flags >> 4) * 4
    if doff < TCP_HDR_LEN or doff > len(segment):
        raise ValueError("bad TCP data offset %d" % doff)
    if verify_checksum and tcp_checksum(src, dst, segment) != 0:
        raise ValueError("TCP checksum mismatch")
    return {"src_port": sport, "dst_port": dport, "seq": seq, "ack": ack,
            "flags": flags, "window": win, "checksum": csum, "urgent": urg,
            "options": segment[TCP_HDR_LEN:doff],
            "payload": segment[doff:]}


def _mss_option(mss=DEFAULT_MSS):
    return struct.pack(">BBH", 2, 4, mss)


class CDTunnelStream:
    """One TCP connection carried as IPv6 packets over a TLS stream.

    Underlying stream must provide .send(bytes) -> int/None and
    .recv(n) -> bytes, and ideally .settimeout(seconds) so handshake
    retransmits and recv() can time out. After connect(), the peer
    is in ESTABLISHED state from this side's point of view.

    v8.1: co the chay QUA 1 CDTunnel (mux) thay vi truc tiep tren TLS
    stream — truyen mux=CDTunnel(...). Khi do moi goi tin IPv6 di/ve
    deu qua mux, mux dem goi tin ve dung stream theo cong dich
    (local_port). Nhieu stream (lockdownd + AFC + InstallationProxy)
    chia se 1 ket noi TLS duy nhat, dung nhu pymobiledevice3/go-ios.
    """

    def __init__(self, tls_stream, local_ipv6, remote_ipv6,
                 local_port, remote_port, mss=DEFAULT_MSS, mux=None):
        for m in ("send", "recv"):
            if not hasattr(tls_stream, m):
                raise CDTunnelError("tls_stream has no .%s() method" % m)
        self.tls = tls_stream
        self._mux = mux
        self.local_ip = ipv6_addr(local_ipv6)
        self.remote_ip = ipv6_addr(remote_ipv6)
        self.local_port = int(local_port)
        self.remote_port = int(remote_port)
        self.mss = int(mss)
        self.seq = random.getrandbits(31)  # next seq number to send
        self.ack = 0                       # next seq number expected from peer
        self._inbuf = bytearray()          # in-order, undelivered bytes
        self._ooo = {}                     # seq -> bytes, out-of-order segments
        self._peer_fin = False
        self._closed = False
        self._have_ack = False

    # -- low-level I/O -------------------------------------------------
    def _recv_exact(self, n, timeout=None):
        buf = bytearray()
        # v8.1: chi doi timeout trong luc doc goi nay, xong TRA LAI
        # timeout cu (thuong la 15 giay cua socket) — khong dat None
        # (None = cho vo han, recv() sau do se treo neu peer im lang).
        prev = None
        if timeout is not None and hasattr(self.tls, "settimeout"):
            try:
                prev = self.tls.gettimeout() if hasattr(self.tls, "gettimeout") else None
            except Exception:
                prev = None
            try:
                self.tls.settimeout(timeout)
            except Exception:
                pass
        try:
            while len(buf) < n:
                chunk = self.tls.recv(n - len(buf))
                if not chunk:
                    raise CDTunnelError("TLS stream closed (EOF) while reading packet")
                buf += chunk
        except (ConnectionResetError, BrokenPipeError,
                ConnectionAbortedError, OSError) as e:
            # v9.1: duong ham TLS RST giua chung — recv nem OSError tho
            # (connect() chi bat TimeoutError/CDTunnelError/ValueError).
            # Doi thanh CDTunnelError 1 dong de lop tren thu lai / bao loi sach.
            raise CDTunnelError("TLS stream reset by peer (%s: %s)"
                                % (type(e).__name__, e))
        finally:
            if timeout is not None and hasattr(self.tls, "settimeout"):
                try:
                    self.tls.settimeout(prev)
                except Exception:
                    pass
        return bytes(buf)

    def _read_packet(self, timeout=None):
        # v8.1: qua mux thi nhan 1 goi IPv6 NGUYEN VEN danh cho stream
        # nay (mux da dem goi cua stream khac vao hang doi rieng).
        if self._mux is not None:
            raw = self._mux.next_packet(self.local_port, timeout=timeout)
            return ipv6_parse(raw)
        hdr = self._recv_exact(IPV6_HDR_LEN, timeout=timeout)
        plen = struct.unpack(">H", hdr[4:6])[0]
        body = self._recv_exact(plen, timeout=timeout) if plen else b""
        return ipv6_parse(hdr + body)

    def _send_raw(self, data):
        # v9.1: gui tren duong ham chet (RST) nem OSError tho — doi thanh
        # CDTunnelError 1 dong de lop tren xu ly sach.
        try:
            if self._mux is not None:
                return self._mux.send(data)
            return self.tls.send(data)
        except OSError as e:
            raise CDTunnelError("TLS stream send failed (%s: %s)"
                                % (type(e).__name__, e))

    def _send_segment(self, flags, payload=b"", seq=None, ack=None, options=b""):
        if seq is None:
            seq = self.seq
        if ack is None:
            ack = self.ack
        seg = tcp_build(self.local_port, self.remote_port, seq, ack, flags,
                        65535, payload, options, self.local_ip, self.remote_ip)
        self._send_raw(ipv6_build(self.local_ip, self.remote_ip, seg))
        return seg

    def _send_ack(self):
        self._send_segment(FLAG_ACK)

    # -- handshake -----------------------------------------------------
    def connect(self, retries=3, timeout=2.0):
        """TCP 3-way handshake. Raises HandshakeError on failure."""
        isn = self.seq
        for attempt in range(retries + 1):
            self._send_segment(FLAG_SYN, seq=isn, ack=0, options=_mss_option(self.mss))
            try:
                while True:
                    pkt = self._read_packet(timeout=timeout)
                    if pkt["next_header"] != IPPROTO_TCP:
                        continue  # ignore non-TCP packets in the tunnel
                    seg = tcp_parse(pkt["payload"], pkt["src"], pkt["dst"])
                    if seg["dst_port"] != self.local_port or seg["src_port"] != self.remote_port:
                        continue
                    if seg["flags"] & FLAG_RST:
                        raise HandshakeError("peer sent RST during handshake")
                    if (seg["flags"] & (FLAG_SYN | FLAG_ACK)) == (FLAG_SYN | FLAG_ACK) \
                            and seg["ack"] == (isn + 1) & 0xFFFFFFFF:
                        self.ack = (seg["seq"] + 1) & 0xFFFFFFFF
                        self.seq = (isn + 1) & 0xFFFFFFFF
                        self._have_ack = True
                        self._send_segment(FLAG_ACK)
                        return self
                    # Not our SYN-ACK: keep waiting within this timeout.
            except (TimeoutError, socket.timeout, CDTunnelError, ValueError) as e:
                # v8.1: het thoi gian / goi tin loi / TLS dong deu la
                # "lan thu nay hong", thu lai SYN thay vi chet ngay —
                # tru RST (peer tu choi ro rang) thi bao ngay.
                if isinstance(e, HandshakeError):
                    raise
                if attempt == retries:
                    raise HandshakeError(
                        "no SYN-ACK after %d SYN attempts (%.0fs timeout each); "
                        "peer/RSD did not answer inside the tunnel "
                        "(lan cuoi: %s)" % (retries + 1, timeout, e))
                continue
        raise HandshakeError("handshake failed (unreachable)")

    # -- data ----------------------------------------------------------
    def _handle_segment(self, seg):
        """Process one incoming TCP segment; buffer payload in order."""
        if seg["flags"] & FLAG_RST:
            raise CDTunnelError("peer sent RST (connection reset)")
        payload = seg["payload"]
        if payload:
            s = seg["seq"]
            end = (s + len(payload)) & 0xFFFFFFFF
            # Drop fully-duplicate data; keep only new bytes.
            if s == self.ack:
                self._inbuf += payload
                self.ack = end
                # Drain any buffered segments that now follow in order.
                while self.ack in self._ooo:
                    nxt = self._ooo.pop(self.ack)
                    self._inbuf += nxt
                    self.ack = (self.ack + len(nxt)) & 0xFFFFFFFF
            elif s not in self._ooo and len(payload) > 0:
                # Out-of-order (or a retransmit we already have in-order):
                # buffer it only if it is ahead of what we expect.
                # Sequence wrap-around is ignored here (32-bit compare
                # would be needed for a full implementation).
                if s > self.ack:
                    self._ooo[s] = payload
            self._send_ack()
        if seg["flags"] & FLAG_FIN:
            # FIN consumes one sequence number after any payload.
            fin_seq = (seg["seq"] + len(payload)) & 0xFFFFFFFF
            if fin_seq == self.ack:
                self.ack = (self.ack + 1) & 0xFFFFFFFF
                self._peer_fin = True
                self._send_ack()

    def _pump(self, timeout=None):
        """Read one IPv6/TCP packet from the tunnel and handle it."""
        pkt = self._read_packet(timeout=timeout)
        if pkt["next_header"] != IPPROTO_TCP:
            return
        seg = tcp_parse(pkt["payload"], pkt["src"], pkt["dst"])
        if seg["dst_port"] != self.local_port or seg["src_port"] != self.remote_port:
            return
        self._handle_segment(seg)

    def send(self, data):
        """Send bytes as MSS-sized PSH+ACK segments. Returns len(data).

        Does NOT wait for ACKs and does NOT retransmit lost data
        segments -- see module docstring. Raises if closed.
        """
        if self._closed:
            raise CDTunnelError("send on closed CDTunnelStream")
        if not data:
            return 0
        sent = 0
        while sent < len(data):
            chunk = bytes(data[sent:sent + self.mss])
            self._send_segment(FLAG_PSH | FLAG_ACK, chunk, seq=self.seq)
            self.seq = (self.seq + len(chunk)) & 0xFFFFFFFF
            sent += len(chunk)
        return sent

    def recv(self, n, timeout=None):
        """Return up to n reassembled in-order bytes (may be fewer).

        Blocks reading tunnel packets until at least 1 byte is
        available, peer FIN arrives, or the underlying stream times
        out (raises TimeoutError/socket.timeout in that case).
        """
        if n <= 0:
            return b""
        while not self._inbuf:
            if self._peer_fin:
                return b""
            self._pump(timeout=timeout)
        out = bytes(self._inbuf[:n])
        del self._inbuf[:len(out)]
        return out

    def close(self):
        """Send FIN+ACK. Best-effort: never raises on a dead peer."""
        if self._closed:
            return
        self._closed = True
        try:
            self._send_segment(FLAG_FIN | FLAG_ACK, seq=self.seq)
            self.seq = (self.seq + 1) & 0xFFFFFFFF
        except Exception:
            pass


def cdtunnel_connect(tls_stream, local_ipv6, remote_ipv6, remote_port,
                     local_port=0, retries=3, timeout=2.0):
    """Open a TCP connection to remote_port inside the CDTunnel.

    local_ipv6/remote_ipv6: str or 16-byte packed IPv6 addresses.
    remote_port: RSD port exposed inside the tunnel (parameter, not
    hardcoded). Returns an established CDTunnelStream, or raises
    HandshakeError / CDTunnelError -- never a fake stream.
    """
    if local_port == 0:
        local_port = random.randint(49152, 65535)
    stream = CDTunnelStream(tls_stream, local_ipv6, remote_ipv6,
                            local_port, remote_port)
    return stream.connect(retries=retries, timeout=timeout)


def cdtunnel_handshake(tls_stream, mtu=16000):
    """v11.4 — CDTunnel handshake (theo siboot device/session.py Tunnel):
    gui b"CDTunnel" + BE16(len) + JSON {"mtu": 16000, "type":
    "clientHandshakeRequest"} len TLS stream, doc phan hoi cung dang
    (magic + BE16 len + JSON) roi tra dict phan hoi do:
    {"clientParameters": {"address": "fd00::.../128", "mtu": ...},
     "serverAddress": "fd00::.../128", "serverRSDPort": <port>, ...}.
    v11.3 TRO VE TRUOC: code cu KHONG GUI handshake nay — mo thang
    CDTunnel roi gui goi IPv6 luon, may se khong dinh tuyen goi nao
    (khong co dia chi client/server, khong biet cong RSD). Day la buoc
    bat buoc truoc khi mo stream TCP ao nao. Tra dict phan hoi; loi thi
    nem HandshakeError/CDTunnelError, KHONG gia vo thanh cong."""
    import json as _json
    req = _json.dumps({"mtu": mtu, "type": "clientHandshakeRequest"},
                      separators=(",", ":")).encode()
    tls_stream.send(b"CDTunnel" + struct.pack(">H", len(req)) + req)
    buf = bytearray()
    while len(buf) < 10:
        chunk = tls_stream.recv(10 - len(buf))
        if not chunk:
            raise HandshakeError("CDTunnel: dong ket noi khi doi phan hoi handshake")
        buf += chunk
    if bytes(buf[:8]) != b"CDTunnel":
        raise HandshakeError("CDTunnel: phan hoi khong co magic (nhan %r)" % bytes(buf[:8]))
    n = struct.unpack(">H", bytes(buf[8:10]))[0]
    while len(buf) < 10 + n:
        chunk = tls_stream.recv(10 + n - len(buf))
        if not chunk:
            raise HandshakeError("CDTunnel: dong ket noi giua phan hoi handshake")
        buf += chunk
    try:
        info = _json.loads(bytes(buf[10:10 + n]).decode())
    except Exception as e:
        raise HandshakeError("CDTunnel: phan hoi handshake khong phai JSON: %s" % e)
    if not isinstance(info, dict):
        raise HandshakeError("CDTunnel: phan hoi handshake khong phai dict: %r" % (info,))
    return info


class CDTunnel:
    """v8.1 — Bo dem ghep kenh (multiplexer) cho duong ham TLS-PSK.

    Mot ket noi TLS-PSK duy nhat (toi cong listener cua createListener)
    co the cho NHIEU ket noi TCP ao: lockdownd (62078) + AFC +
    InstallationProxy + ... — dung nhu pymobiledevice3/go-ios (ho dem
    goi tin IPv6 theo cong dich). Moi CDTunnelStream dang ky 1 cong
    cuc bo; goi tin ve khong dung cong se duoc dem vao hang doi cua
    stream do thay vi bi vut (code cu: moi stream doc thang TLS stream
    nen 2 stream se an goi cua nhau).
    """

    def __init__(self, tls_stream, local_ipv6="::1", remote_ipv6="::1"):
        for m in ("send", "recv"):
            if not hasattr(tls_stream, m):
                raise CDTunnelError("tls_stream has no .%s() method" % m)
        self.tls = tls_stream
        self.local_ip = ipv6_addr(local_ipv6)
        self.remote_ip = ipv6_addr(remote_ipv6)
        self._queues = {}       # local_port -> [raw IPv6 packet, ...]
        self._streams = {}      # local_port -> CDTunnelStream
        self._used_ports = set()

    def send(self, data):
        return self.tls.send(data)

    def settimeout(self, t):
        if hasattr(self.tls, "settimeout"):
            return self.tls.settimeout(t)

    def gettimeout(self):
        if hasattr(self.tls, "gettimeout"):
            return self.tls.gettimeout()
        return None

    def _read_one_raw(self, timeout):
        """Doc 1 goi IPv6 NGUYEN VEN tu TLS stream (co timeout)."""
        prev = None
        if timeout is not None and hasattr(self.tls, "settimeout"):
            try:
                prev = self.tls.gettimeout() if hasattr(self.tls, "gettimeout") else None
            except Exception:
                prev = None
            try:
                self.tls.settimeout(timeout)
            except Exception:
                pass
        try:
            buf = bytearray()
            while len(buf) < IPV6_HDR_LEN:
                chunk = self.tls.recv(IPV6_HDR_LEN - len(buf))
                if not chunk:
                    raise CDTunnelError("TLS stream closed (EOF) while reading packet")
                buf += chunk
            plen = struct.unpack(">H", buf[4:6])[0]
            while len(buf) < IPV6_HDR_LEN + plen:
                chunk = self.tls.recv(IPV6_HDR_LEN + plen - len(buf))
                if not chunk:
                    raise CDTunnelError("TLS stream closed (EOF) while reading packet")
                buf += chunk
            return bytes(buf)
        finally:
            if timeout is not None and hasattr(self.tls, "settimeout"):
                try:
                    self.tls.settimeout(prev)
                except Exception:
                    pass

    def next_packet(self, local_port, timeout=None):
        """Tra goi IPv6 tiep theo danh cho local_port. Goix cua cong
        khac duoc dem vao hang doi cua cong do. Het thoi gian thi nem
        TimeoutError/socket.timeout (de CDTunnelStream.connect thu lai)."""
        q = self._queues.setdefault(local_port, [])
        if q:
            return q.pop(0)
        deadline = None if timeout is None else time.time() + timeout
        while True:
            remaining = None if deadline is None else max(0.0, deadline - time.time())
            if remaining is not None and remaining <= 0:
                raise TimeoutError("CDTunnel: het %.1fs cho goi toi cong %d"
                                   % (timeout, local_port))
            raw = self._read_one_raw(remaining)
            try:
                pkt = ipv6_parse(raw)
            except ValueError:
                continue  # goi hong: bo qua, doc goi tiep
            if pkt["next_header"] != IPPROTO_TCP or len(pkt["payload"]) < TCP_HDR_LEN:
                continue  # khong phai TCP: bo qua (khong phai cua ai)
            dst_port = struct.unpack(">H", pkt["payload"][2:4])[0]
            if dst_port == local_port:
                return raw
            self._queues.setdefault(dst_port, []).append(raw)
            if deadline is not None and time.time() >= deadline:
                raise TimeoutError("CDTunnel: het %.1fs cho goi toi cong %d"
                                   % (timeout, local_port))

    def connect(self, remote_port, local_port=0, retries=3, timeout=2.0):
        """Mo 1 ket noi TCP ao moi tren duong ham nay. Tra
        CDTunnelStream da ESTABLISHED."""
        if local_port == 0:
            for _ in range(100):
                cand = random.randint(49152, 65535)
                if cand not in self._used_ports:
                    local_port = cand
                    break
            else:
                raise CDTunnelError("CDTunnel: het cong cuc bo de mo stream moi")
        if local_port in self._used_ports:
            raise CDTunnelError("CDTunnel: cong cuc bo %d dang duoc dung" % local_port)
        self._used_ports.add(local_port)
        stream = CDTunnelStream(self.tls, self.local_ip, self.remote_ip,
                                local_port, remote_port, mux=self)
        self._streams[local_port] = stream
        try:
            return stream.connect(retries=retries, timeout=timeout)
        except Exception:
            self._used_ports.discard(local_port)
            self._streams.pop(local_port, None)
            raise

    def close_stream(self, local_port):
        st = self._streams.pop(local_port, None)
        self._used_ports.discard(local_port)
        self._queues.pop(local_port, None)
        if st is not None:
            try:
                st.close()
            except Exception:
                pass


# ----------------------------------------------------------------------
# Offline self-test only: no network, no device. Run:
#   python3 sb_cdtunnel.py
# ----------------------------------------------------------------------
class _FakePeerStream:
    """In-memory TLS-stream stand-in with a tiny TCP peer.

    send() parses the outgoing IPv6/TCP packet and queues the peer's
    reply bytes; recv(n) returns queued bytes or raises TimeoutError
    when the queue is empty (like a socket timeout).
    """

    def __init__(self):
        self._in = bytearray()
        # v8.1: so seq rieng cho tung ket noi (khoa = (sport, dport)
        # cua segment toi) — truoc day dung chung 1 bien nen 2 stream
        # tren 1 mux bi lech seq va goi echo bi coi la out-of-order.
        self._seqs = {}
        self._established = False
        self._timeout = None

    def settimeout(self, t):
        self._timeout = t

    def _peer_seq(self, key):
        return self._seqs.get(key, 5000)

    def send(self, data):
        pkt = ipv6_parse(data)
        seg = tcp_parse(pkt["payload"], pkt["src"], pkt["dst"])
        src, dst = pkt["dst"], pkt["src"]  # peer's view: swap
        key = (seg["src_port"], seg["dst_port"])
        peer_seq = self._peer_seq(key)
        if seg["flags"] & FLAG_SYN and not (seg["flags"] & FLAG_ACK):
            reply = tcp_build(seg["dst_port"], seg["src_port"], peer_seq,
                              (seg["seq"] + 1) & 0xFFFFFFFF,
                              FLAG_SYN | FLAG_ACK, 65535, b"", b"",
                              src, dst)
            self._in += ipv6_build(src, dst, reply)
            self._seqs[key] = (peer_seq + 1) & 0xFFFFFFFF  # SYN consumes 1 seq
        elif seg["flags"] & FLAG_ACK and not self._established and not seg["payload"]:
            self._established = True
        elif seg["payload"]:
            # ACK the data, then echo it back as PSH+ACK.
            ack = tcp_build(seg["dst_port"], seg["src_port"], peer_seq,
                            (seg["seq"] + len(seg["payload"])) & 0xFFFFFFFF,
                            FLAG_ACK, 65535, b"", b"", src, dst)
            echo = tcp_build(seg["dst_port"], seg["src_port"], peer_seq,
                             (seg["seq"] + len(seg["payload"])) & 0xFFFFFFFF,
                             FLAG_PSH | FLAG_ACK, 65535, seg["payload"], b"",
                             src, dst)
            self._seqs[key] = (peer_seq + len(seg["payload"])) & 0xFFFFFFFF
            self._in += ipv6_build(src, dst, ack) + ipv6_build(src, dst, echo)
        return len(data)

    def recv(self, n):
        if not self._in:
            raise TimeoutError("fake peer: no data (simulated timeout)")
        out, self._in = bytes(self._in[:n]), self._in[n:]
        return out


def _self_test():
    ok = []

    def check(name, cond):
        assert cond, name
        ok.append(name)

    # IPv6 round-trip.
    a, b = "fd00::1", "fd00::2"
    pkt = ipv6_build(a, b, b"hello", hop_limit=64)
    p = ipv6_parse(pkt)
    check("ipv6 round-trip", p["payload"] == b"hello" and p["src"] == ipv6_addr(a)
          and p["dst"] == ipv6_addr(b) and p["next_header"] == 6 and p["hop_limit"] == 64)
    try:
        ipv6_parse(b"\x00" * 10)
        raise AssertionError("short packet not rejected")
    except ValueError:
        ok.append("ipv6 rejects short packet")

    # TCP round-trip + checksum correctness (parse verifies checksum==0).
    seg = tcp_build(12345, 62078, 100, 200, FLAG_PSH | FLAG_ACK, 65535,
                    b"RSD?", _mss_option(), a, b)
    s = tcp_parse(seg, a, b)
    check("tcp round-trip", s["src_port"] == 12345 and s["dst_port"] == 62078
          and s["seq"] == 100 and s["ack"] == 200 and s["payload"] == b"RSD?"
          and s["flags"] == (FLAG_PSH | FLAG_ACK) and len(s["options"]) == 4)
    bad = bytearray(seg)
    bad[-1] ^= 0xFF
    try:
        tcp_parse(bytes(bad), a, b)
        raise AssertionError("bad checksum not rejected")
    except ValueError:
        ok.append("tcp rejects bad checksum")

    # Handshake + echo against the fake in-memory peer.
    fake = _FakePeerStream()
    stream = cdtunnel_connect(fake, a, b, 62078, local_port=40000)
    check("handshake established", fake._established and stream._have_ack)
    check("send returns length", stream.send(b"ping-rsd") == 8)
    check("recv echo", stream.recv(8, timeout=2.0) == b"ping-rsd")
    # Out-of-order / duplicate handling, exercised directly.
    stream2 = CDTunnelStream(fake, a, b, 40001, 62078)
    stream2.ack = 1000
    stream2._handle_segment({"flags": FLAG_ACK, "seq": 1003, "payload": b"def",
                             "src_port": 62078, "dst_port": 40001})
    check("out-of-order buffered, nothing delivered yet", bytes(stream2._inbuf) == b"")
    stream2._handle_segment({"flags": FLAG_ACK, "seq": 1000, "payload": b"abc",
                             "src_port": 62078, "dst_port": 40001})
    check("in-order fill drains buffered segment", bytes(stream2._inbuf) == b"abcdef")
    stream2._handle_segment({"flags": FLAG_ACK, "seq": 1000, "payload": b"abc",
                             "src_port": 62078, "dst_port": 40001})
    check("duplicate dropped", bytes(stream2._inbuf) == b"abcdef")
    stream.close()
    check("close sends FIN without raising", True)

    # v8.1 — CDTunnel mux: 2 stream tren 1 TLS stream, goi cua stream
    # khac phai duoc dem chu khong bi an mat.
    fake2 = _FakePeerStream()
    tun = CDTunnel(fake2, a, b)
    st1 = tun.connect(62078, local_port=40010)
    st2 = tun.connect(62078, local_port=40011)
    check("mux: 2 stream deu ESTABLISHED", st1._have_ack and st2._have_ack)
    st2.send(b"hello-2")
    try:
        st1.recv(8, timeout=1.0)
        raise AssertionError("st1 phai het thoi gian (khong co goi cua no)")
    except (TimeoutError, socket.timeout):
        pass
    check("mux dem goi cua stream khac, khong mat",
          st2.recv(7, timeout=1.0) == b"hello-2")
    st1.send(b"hi-1")
    check("mux: stream 1 van dung duoc sau khi dem goi",
          st1.recv(4, timeout=1.0) == b"hi-1")

    print("sb_cdtunnel self-test OK (%d checks): %s" % (len(ok), ", ".join(ok)))
    return True


if __name__ == "__main__":
    _self_test()
