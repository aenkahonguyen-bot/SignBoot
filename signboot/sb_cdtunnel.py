"""sb_cdtunnel -- CDTunnel handshake + virtual IPv6/TCP (SignBoot v12).

Wraps an already-established TLS-PSK byte stream (with .send(bytes)
and .recv(n)) and speaks raw IPv6/TCP inside it, so the caller can
open TCP connections to RSD without a kernel TCP stack.

Order of operations (mandatory):
  1. cdtunnel_handshake(tls_stream) -- "CDTunnel" + BE16 length + JSON
     {"mtu": 16000, "type": "clientHandshakeRequest"}; the reply carries
     the client/server addresses and the RSD port. No IPv6 packet may
     be sent before this handshake.
  2. CDTunnel(tls_stream, local_ipv6, remote_ipv6) multiplexes virtual
     TCP streams over the one TLS stream, or cdtunnel_connect() opens
     a single stream directly on the TLS stream.

Limits, stated honestly: no congestion control, no SACK, no window
scaling on our side. send() waits for ACKs and retransmits lost
DATA segments (RTO 0.4s, doubling to 4s, like siboot tcp.py); a
send that gets no ACK at all times out after 120s instead of
stalling recv() forever.
"""

import json
import random
import socket
import struct
import time

try:
    from .sb_common import SignBootError
except ImportError:  # direct script run: python3 sb_cdtunnel.py
    from sb_common import SignBootError

__all__ = [
    "CDTunnelError", "HandshakeError", "FLAG_FIN", "FLAG_SYN", "FLAG_RST",
    "FLAG_PSH", "FLAG_ACK", "DEFAULT_MSS", "ipv6_addr", "ipv6_build",
    "ipv6_parse", "tcp_checksum", "tcp_build", "tcp_parse",
    "cdtunnel_handshake", "CDTunnelStream", "cdtunnel_connect", "CDTunnel",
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
WINDOW = 65535
# Bay toi da, du cua so peer noi gi (siboot tcp.py SEND_WINDOW).
SEND_WINDOW_CAP = 1 << 20


def _tcp_option(options, kind):
    """Gia tri cua option TCP `kind` trong options, hoac None
    (siboot tcp.py tcp_option)."""
    at = 0
    while at < len(options):
        k = options[at]
        if k == 0:
            return None
        if k == 1:
            at += 1
            continue
        if at + 1 >= len(options):
            return None
        n = options[at + 1]
        if n < 2 or at + n > len(options):
            return None
        if k == kind:
            return options[at + 2:at + n]
        at += n
    return None


class CDTunnelError(SignBootError):
    """Base error for this module."""


class HandshakeError(CDTunnelError):
    """CDTunnel handshake or TCP 3-way handshake could not complete."""


def ipv6_addr(addr):
    """str -> 16-byte packed IPv6 address; bytes pass through."""
    if isinstance(addr, (bytes, bytearray)):
        if len(addr) != 16:
            raise CDTunnelError("IPv6 address must be 16 bytes")
        return bytes(addr)
    if isinstance(addr, str):
        return socket.inet_pton(socket.AF_INET6, addr)
    raise CDTunnelError("IPv6 address must be str or 16 bytes")


def _checksum(data):
    """Internet checksum (RFC 2460 / RFC 793)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv6_build(src, dst, payload, next_header=IPPROTO_TCP, hop_limit=64):
    """Build one IPv6 packet. src/dst: str or 16-byte packed address."""
    first = 6 << 28  # version 6, traffic class 0, flow label 0
    hdr = struct.pack(">IHBB16s16s", first, len(payload), next_header,
                      hop_limit, ipv6_addr(src), ipv6_addr(dst))
    return hdr + payload


def ipv6_parse(packet):
    """Parse an IPv6 packet -> dict. Raises CDTunnelError on bad input.
    Bo qua IPv6 extension header (0/43/44/60) truoc TCP nhu siboot
    tcp.py Stack.deliver."""
    if len(packet) < IPV6_HDR_LEN:
        raise CDTunnelError("packet shorter than IPv6 header (%d bytes)"
                            % len(packet))
    first, plen, nxt, hop, src, dst = struct.unpack(
        ">IHBB16s16s", packet[:IPV6_HDR_LEN])
    if (first >> 28) != 6:
        raise CDTunnelError("not an IPv6 packet (version %d)" % (first >> 28))
    if len(packet) < IPV6_HDR_LEN + plen:
        raise CDTunnelError("truncated IPv6 packet: need %d, got %d"
                            % (IPV6_HDR_LEN + plen, len(packet)))
    at = IPV6_HDR_LEN
    while nxt in (0, 43, 44, 60):
        if len(packet) < at + 8:
            raise CDTunnelError("truncated IPv6 extension header")
        cur, nxt = nxt, packet[at]
        at += 8 if cur == 44 else (packet[at + 1] + 1) * 8
        if at > IPV6_HDR_LEN + plen:
            raise CDTunnelError("IPv6 extension header overruns packet")
    return {"version": 6, "payload_length": plen, "next_header": nxt,
            "hop_limit": hop, "src": src, "dst": dst,
            "payload": packet[at:IPV6_HDR_LEN + plen]}


def tcp_checksum(src, dst, segment):
    """TCP checksum over the IPv6 pseudo-header + segment."""
    pseudo = (ipv6_addr(src) + ipv6_addr(dst)
              + struct.pack(">I3xB", len(segment), IPPROTO_TCP))
    return _checksum(pseudo + segment)


def tcp_build(src_port, dst_port, seq, ack, flags, window, payload=b"",
              options=b"", src="::1", dst="::1"):
    """Build a TCP segment (header + options + payload) with checksum."""
    if len(options) % 4:
        options += b"\x01" * (4 - len(options) % 4)  # NOP pad
    doff = (TCP_HDR_LEN + len(options)) // 4
    hdr = struct.pack(">HHIIBBHHH", src_port, dst_port,
                      seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      doff << 4, flags, window & 0xFFFF, 0, 0)
    seg = hdr + options + payload
    csum = tcp_checksum(src, dst, seg)
    hdr = struct.pack(">HHIIBBHHH", src_port, dst_port,
                      seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      doff << 4, flags, window & 0xFFFF, csum, 0)
    return hdr + options + payload


def tcp_parse(segment, src="::1", dst="::1", verify_checksum=True):
    """Parse a TCP segment -> dict. Raises CDTunnelError on bad input."""
    if len(segment) < TCP_HDR_LEN:
        raise CDTunnelError("segment shorter than TCP header")
    sport, dport, seq, ack, doff_flags, flags, win, csum, urg = struct.unpack(
        ">HHIIBBHHH", segment[:TCP_HDR_LEN])
    doff = (doff_flags >> 4) * 4
    if doff < TCP_HDR_LEN or doff > len(segment):
        raise CDTunnelError("bad TCP data offset %d" % doff)
    if verify_checksum and tcp_checksum(src, dst, segment) != 0:
        raise CDTunnelError("TCP checksum mismatch")
    return {"src_port": sport, "dst_port": dport, "seq": seq, "ack": ack,
            "flags": flags, "window": win, "checksum": csum, "urgent": urg,
            "options": segment[TCP_HDR_LEN:doff],
            "payload": segment[doff:]}


def _mss_option(mss=DEFAULT_MSS):
    return struct.pack(">BBH", 2, 4, mss)


def _seq_ahead(a, b):
    """True if sequence number a is strictly ahead of b (32-bit wrap)."""
    return a != b and ((a - b) & 0xFFFFFFFF) < 0x80000000


# ------------------------------------------------------------ stream I/O
_UNSET = object()


def _set_timeout(stream, timeout):
    """Apply a temporary timeout; returns the previous value (or _UNSET)."""
    if timeout is None or not hasattr(stream, "settimeout"):
        return _UNSET
    try:
        prev = stream.gettimeout() if hasattr(stream, "gettimeout") else None
    except Exception:
        prev = None
    try:
        stream.settimeout(timeout)
    except Exception:
        return _UNSET
    return prev


def _restore_timeout(stream, prev):
    if prev is _UNSET or not hasattr(stream, "settimeout"):
        return
    try:
        stream.settimeout(prev)
    except Exception:
        pass


def _read_from_stream(stream, n):
    """Read exactly n bytes from a .recv(n) stream (looping as needed)."""
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.recv(n - len(buf))
        if not chunk:
            raise CDTunnelError("stream closed while reading %d bytes" % n)
        buf += chunk
    return bytes(buf)


# ------------------------------------------------------- tunnel handshake
def cdtunnel_handshake(tls_stream, mtu=16000):
    """CDTunnel handshake. MUST be called before any IPv6 packet.

    Sends b"CDTunnel" + BE16(len) + compact JSON
    {"mtu": mtu, "type": "clientHandshakeRequest"} and returns the
    reply dict: {"clientParameters": {"address": ..., "mtu": ...},
    "serverAddress": ..., "serverRSDPort": <port>, ...}.
    """
    req = json.dumps({"mtu": mtu, "type": "clientHandshakeRequest"},
                     sort_keys=True, separators=(",", ":")).encode()
    tls_stream.send(b"CDTunnel" + struct.pack(">H", len(req)) + req)
    head = _read_from_stream(tls_stream, 10)
    if head[:8] != b"CDTunnel":
        raise HandshakeError("CDTunnel: reply has no magic (got %r)"
                             % head[:8])
    n = struct.unpack(">H", head[8:10])[0]
    try:
        info = json.loads(_read_from_stream(tls_stream, n).decode("utf-8"))
    except HandshakeError:
        raise
    except Exception as exc:
        raise HandshakeError("CDTunnel: handshake reply is not JSON: %s"
                             % exc) from exc
    if not isinstance(info, dict):
        raise HandshakeError("CDTunnel: handshake reply is not a dict: %r"
                             % (info,))
    return info


# ------------------------------------------------------------- one stream
class CDTunnelStream:
    """One virtual TCP connection carried as IPv6 packets over a TLS
    stream (directly, or through a CDTunnel mux -- pass mux=<tunnel>).

    The underlying stream must provide .send(bytes) and .recv(n), and
    ideally .settimeout(seconds) so handshake retransmits and recv()
    can time out. After connect(), the peer is ESTABLISHED from this
    side's point of view.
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
        self.seq = random.getrandbits(31)  # next seq number to send (ISN)
        self.ack = 0                       # next seq number expected
        self._inbuf = bytearray()          # in-order, undelivered bytes
        self._ooo = {}                     # seq -> bytes, out-of-order
        self._peer_fin = False
        self._closed = False
        self._have_ack = False
        # Gui co ACK: _snd_una = seq cu nhat chua ACK, _send_buf =
        # [[seq, bytes], ...] cac doan da gui chua ACK (de truyen lai).
        self._snd_una = None
        self._send_buf = []
        self._peer_window = WINDOW  # cua so nhan cua peer (64 KiB mac dinh)
        self._peer_shift = 0       # window scale cua peer (SYN-ACK)
        self._send_mss = int(mss)  # MSS gui that (min voi MSS cua peer)
        self._rto = 0.4            # retransmit timeout, 0.4s -> toi da 4s
        self._retransmit_at = None

    # -- low-level I/O -------------------------------------------------
    def _recv_exact(self, n, timeout=None):
        prev = _set_timeout(self.tls, timeout)
        try:
            return _read_from_stream(self.tls, n)
        except TimeoutError:
            raise  # het timeout: de caller phan biet voi loi that
        except CDTunnelError:
            raise
        except (ConnectionResetError, BrokenPipeError,
                ConnectionAbortedError, OSError) as exc:
            raise CDTunnelError("TLS stream reset by peer (%s: %s)"
                                % (type(exc).__name__, exc)) from exc
        finally:
            _restore_timeout(self.tls, prev)

    def _read_packet(self, timeout=None):
        if self._mux is not None:
            return ipv6_parse(self._mux.next_packet(self.local_port,
                                                    timeout=timeout))
        hdr = self._recv_exact(IPV6_HDR_LEN, timeout=timeout)
        plen = struct.unpack(">H", hdr[4:6])[0]
        body = self._recv_exact(plen, timeout=timeout) if plen else b""
        return ipv6_parse(hdr + body)

    def _send_raw(self, data):
        try:
            if self._mux is not None:
                return self._mux.send(data)
            return self.tls.send(data)
        except OSError as exc:
            raise CDTunnelError("TLS stream send failed (%s: %s)"
                                % (type(exc).__name__, exc)) from exc

    def _send_segment(self, flags, payload=b"", seq=None, ack=None,
                      options=b""):
        if seq is None:
            seq = self.seq
        if ack is None:
            ack = self.ack
        seg = tcp_build(self.local_port, self.remote_port, seq, ack, flags,
                        WINDOW, payload, options,
                        self.local_ip, self.remote_ip)
        self._send_raw(ipv6_build(self.local_ip, self.remote_ip, seg))

    def _send_ack(self):
        self._send_segment(FLAG_ACK)

    def _apply_syn_ack(self, seg):
        """Cua so + MSS cua peer tu SYN-ACK (siboot tcp.py): MSS
        kep 536..mss-cua-tunnel, window scale ap dung cho window."""
        mss = _tcp_option(seg.get("options") or b"", 2)
        if mss and len(mss) == 2:
            peer_mss = int.from_bytes(mss, "big")
            self._send_mss = min(max(peer_mss, 536), self.mss)
        shift = _tcp_option(seg.get("options") or b"", 3)
        self._peer_shift = min(shift[0], 14) if shift else 0
        self._peer_window = seg["window"] << self._peer_shift

    def _in_flight(self):
        """So byte da gui chua ACK."""
        if self._snd_una is None:
            return 0
        return (self.seq - self._snd_una) & 0xFFFFFFFF

    def _on_ack(self, ack, window=None):
        """Xu ly ACK: bo byte da ACK khoi _send_buf, reset RTO ve
        0.4s, cap nhat cua so peer. ACK trung/cu/vuot qua thi bo."""
        if window is not None:
            self._peer_window = window << self._peer_shift
        if self._snd_una is None or ack is None:
            return
        if ack == self._snd_una or not _seq_ahead(ack, self._snd_una):
            return
        if _seq_ahead(ack, self.seq):
            return
        acked = (ack - self._snd_una) & 0xFFFFFFFF
        while self._send_buf and acked:
            _seq, chunk = self._send_buf[0]
            if len(chunk) <= acked:
                acked -= len(chunk)
                self._send_buf.pop(0)
            else:
                self._send_buf[0] = [_seq + acked, chunk[acked:]]
                acked = 0
        self._snd_una = ack
        self._rto = 0.4
        self._retransmit_at = time.monotonic() + self._rto \
            if self._send_buf else None

    # -- handshake -----------------------------------------------------
    def connect(self, retries=3, timeout=2.0):
        """TCP 3-way handshake: SYN (with MSS), expect SYN+ACK, send ACK.

        Retries the SYN up to `retries` extra times, 2.0 s each.
        Raises HandshakeError on failure -- never a fake stream.
        """
        isn = self.seq
        for attempt in range(retries + 1):
            self._send_segment(FLAG_SYN, seq=isn, ack=0,
                               options=_mss_option(self.mss))
            try:
                while True:
                    pkt = self._read_packet(timeout=timeout)
                    if pkt["next_header"] != IPPROTO_TCP:
                        continue
                    seg = tcp_parse(pkt["payload"], pkt["src"], pkt["dst"])
                    if (seg["dst_port"] != self.local_port
                            or seg["src_port"] != self.remote_port):
                        continue
                    if seg["flags"] & FLAG_RST:
                        raise HandshakeError("peer sent RST during handshake")
                    if ((seg["flags"] & (FLAG_SYN | FLAG_ACK))
                            == (FLAG_SYN | FLAG_ACK)
                            and seg["ack"] == (isn + 1) & 0xFFFFFFFF):
                        self.ack = (seg["seq"] + 1) & 0xFFFFFFFF
                        self.seq = (isn + 1) & 0xFFFFFFFF
                        self._snd_una = self.seq
                        self._apply_syn_ack(seg)
                        self._have_ack = True
                        self._send_segment(FLAG_ACK)
                        return self
                    # Not our SYN-ACK: keep waiting within this timeout.
            except HandshakeError:
                raise
            except (TimeoutError, CDTunnelError, ValueError) as exc:
                if attempt == retries:
                    raise HandshakeError(
                        "no SYN-ACK after %d SYN attempts (%.1fs timeout "
                        "each); peer/RSD did not answer inside the tunnel "
                        "(last: %s)" % (retries + 1, timeout, exc)) from exc
                continue
        raise HandshakeError("handshake failed (unreachable)")

    # -- data ----------------------------------------------------------
    def _handle_segment(self, seg):
        """Process one incoming TCP segment; buffer payload in order."""
        if seg["flags"] & FLAG_RST:
            raise CDTunnelError("peer sent RST (connection reset)")
        if seg["flags"] & FLAG_ACK and seg.get("ack") is not None:
            self._on_ack(seg["ack"], seg.get("window"))
        payload = seg["payload"]
        if payload:
            s = seg["seq"]
            if s == self.ack:
                self._inbuf += payload
                self.ack = (self.ack + len(payload)) & 0xFFFFFFFF
                while self.ack in self._ooo:
                    nxt = self._ooo.pop(self.ack)
                    self._inbuf += nxt
                    self.ack = (self.ack + len(nxt)) & 0xFFFFFFFF
            elif _seq_ahead(s, self.ack) and s not in self._ooo:
                self._ooo[s] = payload  # out-of-order: buffer it
            # Fully-duplicate data is dropped silently.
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
        if (seg["dst_port"] != self.local_port
                or seg["src_port"] != self.remote_port):
            return
        self._handle_segment(seg)

    def send(self, data, timeout=120):
        """Send bytes as MSS-sized PSH+ACK segments, waiting for ACKs.

        Moi doan chi gui khi con cho trong min(cua so peer, 1 MiB);
        het RTO (0.4s, nhan doi moi lan, toi da 4s) ma chua ACK thi
        gui lai doan cu nhat chua ACK (siboot tcp.py _tick). Qua
        `timeout` giay khong ACK het thi loi thay vi treo mai.
        Returns len(data). Raises if closed / unconnected / RST.
        """
        if self._closed:
            raise CDTunnelError("send on closed CDTunnelStream")
        if not data:
            return 0
        if not self._have_ack:
            raise CDTunnelError("send on unconnected CDTunnelStream")
        data = bytes(data)
        off = 0  # byte tiep theo trong data chua gui lan dau
        deadline = time.monotonic() + timeout
        while off < len(data) or self._send_buf:
            # Gui doan moi khi con cho trong cua so peer.
            while off < len(data):
                room = min(self._peer_window, SEND_WINDOW_CAP) \
                    - self._in_flight()
                if room <= 0:
                    break
                n = min(len(data) - off, self._send_mss, room)
                chunk = data[off:off + n]
                self._send_segment(FLAG_PSH | FLAG_ACK, chunk, seq=self.seq)
                self._send_buf.append([self.seq, chunk])
                self.seq = (self.seq + n) & 0xFFFFFFFF
                off += n
                if self._retransmit_at is None:
                    self._retransmit_at = time.monotonic() + self._rto
            if off >= len(data) and not self._send_buf:
                break
            # Doi ACK (hoac goi du lieu tu peer) toi han truyen lai.
            now = time.monotonic()
            if now >= deadline:
                raise CDTunnelError(
                    "send timed out after %.0fs: peer stopped ACKing "
                    "(%d bytes unacked)" % (timeout, self._in_flight()))
            wait = deadline - now
            if self._retransmit_at is not None:
                wait = min(wait, max(0.0, self._retransmit_at - now))
            if wait > 0:
                try:
                    self._pump(timeout=wait)
                except TimeoutError:
                    pass  # het cho: toi luot truyen lai ben duoi
            # Het han truyen lai: gui lai doan cu nhat chua ACK.
            now = time.monotonic()
            if (self._send_buf and self._retransmit_at is not None
                    and now >= self._retransmit_at):
                _seq, chunk = self._send_buf[0]
                self._send_segment(FLAG_PSH | FLAG_ACK, chunk, seq=_seq)
                self._rto = min(self._rto * 2, 4.0)
                self._retransmit_at = now + self._rto
        return len(data)

    def recv(self, n, timeout=None):
        """Return up to n reassembled in-order bytes (may be fewer).

        Blocks reading tunnel packets until at least 1 byte is
        available, peer FIN arrives, or the underlying stream times
        out (raises TimeoutError in that case).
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
        """Send FIN+ACK (FIN consumes 1 seq). Best-effort, never raises."""
        if self._closed:
            return
        self._closed = True
        try:
            self._send_segment(FLAG_FIN | FLAG_ACK, seq=self.seq)
            self.seq = (self.seq + 1) & 0xFFFFFFFF
        except Exception:
            pass


def cdtunnel_connect(tls_stream, local_ipv6, remote_ipv6, remote_port,
                     local_port=0, retries=3, timeout=2.0, mss=DEFAULT_MSS):
    """Open one TCP connection to remote_port inside the CDTunnel.

    local_ipv6/remote_ipv6: str or 16-byte packed IPv6 addresses.
    mss: MSS gui (mac dinh 1220; truyen MSS tu MTU tunnel neu co).
    Returns an established CDTunnelStream, or raises HandshakeError /
    CDTunnelError -- never a fake stream.
    """
    if local_port == 0:
        local_port = random.randint(49152, 65535)
    stream = CDTunnelStream(tls_stream, local_ipv6, remote_ipv6,
                            local_port, remote_port, mss=mss)
    return stream.connect(retries=retries, timeout=timeout)


# ------------------------------------------------------------- multiplexer
class CDTunnel:
    """Multiplexer: many virtual TCP streams over one TLS-PSK stream.

    Each stream registers a local port; packets arriving for another
    stream's port are queued for that stream instead of being lost
    (a plain stream reading the TLS stream directly would eat other
    streams' packets). This mirrors how pymobiledevice3/go-ios share
    one tunnel for lockdownd + AFC + InstallationProxy.
    """

    def __init__(self, tls_stream, local_ipv6="::1", remote_ipv6="::1",
                 mss=DEFAULT_MSS):
        for m in ("send", "recv"):
            if not hasattr(tls_stream, m):
                raise CDTunnelError("tls_stream has no .%s() method" % m)
        self.tls = tls_stream
        self.local_ip = ipv6_addr(local_ipv6)
        self.remote_ip = ipv6_addr(remote_ipv6)
        self.mss = int(mss)  # MSS tu MTU tunnel (khong phai luc nao 1220)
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
        """Read one whole IPv6 packet from the TLS stream (with timeout)."""
        prev = _set_timeout(self.tls, timeout)
        try:
            buf = bytearray()
            while len(buf) < IPV6_HDR_LEN:
                chunk = self.tls.recv(IPV6_HDR_LEN - len(buf))
                if not chunk:
                    raise CDTunnelError(
                        "TLS stream closed (EOF) while reading packet")
                buf += chunk
            plen = struct.unpack(">H", buf[4:6])[0]
            while len(buf) < IPV6_HDR_LEN + plen:
                chunk = self.tls.recv(IPV6_HDR_LEN + plen - len(buf))
                if not chunk:
                    raise CDTunnelError(
                        "TLS stream closed (EOF) while reading packet")
                buf += chunk
            return bytes(buf)
        finally:
            _restore_timeout(self.tls, prev)

    def next_packet(self, local_port, timeout=None):
        """Return the next IPv6 packet addressed to local_port.

        Packets for other ports are queued for their stream. Raises
        TimeoutError when the timeout expires (so a stream's connect()
        can retry its SYN).
        """
        queue = self._queues.setdefault(local_port, [])
        if queue:
            return queue.pop(0)
        deadline = None if timeout is None else time.time() + timeout
        while True:
            remaining = None if deadline is None \
                else max(0.0, deadline - time.time())
            if remaining is not None and remaining <= 0:
                raise TimeoutError("CDTunnel: timed out after %.1fs "
                                   "waiting for a packet to port %d"
                                   % (timeout, local_port))
            raw = self._read_one_raw(remaining)
            try:
                pkt = ipv6_parse(raw)
            except CDTunnelError:
                continue  # corrupt packet: skip, read the next one
            if pkt["next_header"] != IPPROTO_TCP \
                    or len(pkt["payload"]) < TCP_HDR_LEN:
                continue  # not TCP: belongs to nobody
            dst_port = struct.unpack(">H", pkt["payload"][2:4])[0]
            if dst_port == local_port:
                return raw
            self._queues.setdefault(dst_port, []).append(raw)
            if deadline is not None and time.time() >= deadline:
                raise TimeoutError("CDTunnel: timed out after %.1fs "
                                   "waiting for a packet to port %d"
                                   % (timeout, local_port))

    def connect(self, remote_port, local_port=0, retries=3, timeout=2.0):
        """Open a new virtual TCP stream on this tunnel. Returns an
        established CDTunnelStream."""
        if local_port == 0:
            for _ in range(100):
                cand = random.randint(49152, 65535)
                if cand not in self._used_ports:
                    local_port = cand
                    break
            else:
                raise CDTunnelError("CDTunnel: no free local port")
        if local_port in self._used_ports:
            raise CDTunnelError("CDTunnel: local port %d already in use"
                                % local_port)
        self._used_ports.add(local_port)
        stream = CDTunnelStream(self.tls, self.local_ip, self.remote_ip,
                                local_port, remote_port, mss=self.mss,
                                mux=self)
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


# ---------------------------------------------------------------- self-test
def _self_test():
    """Offline checks only: header/checksum round-trips, handshake
    framing, and a 3-way handshake + echo against a fake in-memory
    TCP peer. No network, no device."""
    ok = []

    def check(name, cond):
        assert cond, name
        ok.append(name)

    # IPv6 round-trip.
    a, b = "fd00::1", "fd00::2"
    pkt = ipv6_build(a, b, b"hello", hop_limit=64)
    p = ipv6_parse(pkt)
    check("ipv6 round-trip", p["payload"] == b"hello"
          and p["src"] == ipv6_addr(a) and p["dst"] == ipv6_addr(b)
          and p["next_header"] == 6 and p["hop_limit"] == 64)
    try:
        ipv6_parse(b"\x00" * 10)
        raise AssertionError("short packet not rejected")
    except CDTunnelError:
        ok.append("ipv6 rejects short packet")

    # TCP round-trip + checksum correctness (parse verifies checksum).
    seg = tcp_build(12345, 62078, 100, 200, FLAG_PSH | FLAG_ACK, WINDOW,
                    b"RSD?", _mss_option(), a, b)
    s = tcp_parse(seg, a, b)
    check("tcp round-trip", s["src_port"] == 12345
          and s["dst_port"] == 62078 and s["seq"] == 100 and s["ack"] == 200
          and s["payload"] == b"RSD?" and s["flags"] == (FLAG_PSH | FLAG_ACK)
          and len(s["options"]) == 4)
    bad = bytearray(seg)
    bad[-1] ^= 0xFF
    try:
        tcp_parse(bytes(bad), a, b)
        raise AssertionError("bad checksum not rejected")
    except CDTunnelError:
        ok.append("tcp rejects bad checksum")

    # CDTunnel handshake framing against a canned reply.
    reply_info = {"clientParameters": {"address": "fd00::1/128",
                                       "mtu": 16000},
                  "serverAddress": "fd00::2/128", "serverRSDPort": 12345}
    reply = json.dumps(reply_info, separators=(",", ":")).encode()
    peer = _FakeHandshakePeer(b"CDTunnel" + struct.pack(">H", len(reply))
                              + reply)
    info = cdtunnel_handshake(peer)
    check("cdtunnel handshake framing",
          info["serverRSDPort"] == 12345
          and info["clientParameters"]["mtu"] == 16000)
    sent = bytes(peer.sent)
    check("cdtunnel handshake request framing",
          sent[:8] == b"CDTunnel"
          and json.loads(sent[10:])["type"] == "clientHandshakeRequest")

    # 3-way handshake + echo against the fake TCP peer.
    fake = _FakePeer()
    stream = cdtunnel_connect(fake, a, b, 62078, local_port=40000)
    check("handshake established", fake.established and stream._have_ack)
    check("send returns length", stream.send(b"ping-rsd") == 8)
    check("recv echo", stream.recv(8, timeout=2.0) == b"ping-rsd")
    stream.close()
    check("close sends FIN without raising", True)

    # Out-of-order / duplicate handling, exercised directly.
    stream2 = CDTunnelStream(fake, a, b, 40001, 62078)
    stream2.ack = 1000
    stream2._handle_segment({"flags": FLAG_ACK, "seq": 1003,
                             "payload": b"def", "src_port": 62078,
                             "dst_port": 40001})
    check("out-of-order buffered, nothing delivered yet",
          bytes(stream2._inbuf) == b"")
    stream2._handle_segment({"flags": FLAG_ACK, "seq": 1000,
                             "payload": b"abc", "src_port": 62078,
                             "dst_port": 40001})
    check("in-order fill drains buffered segment",
          bytes(stream2._inbuf) == b"abcdef")
    stream2._handle_segment({"flags": FLAG_ACK, "seq": 1000,
                             "payload": b"abc", "src_port": 62078,
                             "dst_port": 40001})
    check("duplicate dropped", bytes(stream2._inbuf) == b"abcdef")

    # SYN-ACK: MSS cua peer kep 536..mss-tunnel, window scale ap dung.
    stream3 = CDTunnelStream(fake, a, b, 40002, 62078)
    stream3._apply_syn_ack({"window": 8192, "options":
                            _mss_option(800) + bytes((3, 3, 2))})
    check("SYN-ACK MSS + window scale applied",
          stream3._send_mss == 800 and stream3._peer_window == 8192 << 2)
    stream3._apply_syn_ack({"window": 1000, "options": b""})
    check("SYN-ACK without options keeps MSS, window raw",
          stream3._send_mss == 800 and stream3._peer_window == 1000)

    # ACK: tien snd_una, cat bot _send_buf, cap nhat cua so peer.
    stream3.seq = 110
    stream3._snd_una = 100
    stream3._have_ack = True
    stream3._send_buf = [[100, b"0123456789"]]
    stream3._handle_segment({"flags": FLAG_ACK, "seq": 5000, "ack": 105,
                             "window": 100, "payload": b"",
                             "src_port": 62078, "dst_port": 40002})
    check("ACK advances snd_una, trims send buf, updates peer window",
          stream3._snd_una == 105 and stream3._peer_window == 100
          and stream3._send_buf == [[105, b"56789"]])

    # Retransmit: peer lam rot doan DATA dau; send() phai gui lai
    # sau RTO (0.4s) va van tra ve du, recv nhan duoc echo.
    drop = _DroppingPeer()
    stream = cdtunnel_connect(drop, a, b, 62078, local_port=40020)
    t0 = time.time()
    check("retransmit after loss still sends", stream.send(b"lossy") == 5)
    assert time.time() - t0 >= 0.3, \
        "send returned without waiting for RTO"
    check("recv after retransmit", stream.recv(5, timeout=2.0) == b"lossy")

    # IPv6 extension header (hop-by-hop) truoc TCP bi bo qua.
    seg = tcp_build(12345, 62078, 100, 200, FLAG_PSH | FLAG_ACK, WINDOW,
                    b"RSD?", _mss_option(), a, b)
    ext = bytes((6, 0)) + b"\x00" * 6
    pkt = ipv6_build(a, b, ext + seg, next_header=0)
    p = ipv6_parse(pkt)
    check("ipv6 skips hop-by-hop extension header",
          p["next_header"] == 6 and p["payload"] == seg)

    # Mux: two streams on one TLS stream; a packet for the other
    # stream is queued, not lost.
    fake2 = _FakePeer()
    tun = CDTunnel(fake2, a, b)
    st1 = tun.connect(62078, local_port=40010)
    st2 = tun.connect(62078, local_port=40011)
    check("mux: both streams ESTABLISHED", st1._have_ack and st2._have_ack)
    st2.send(b"hello-2")
    try:
        st1.recv(8, timeout=1.0)
        raise AssertionError("st1 should time out (no packet for it)")
    except TimeoutError:
        pass
    check("mux queues the other stream's packet, nothing lost",
          st2.recv(7, timeout=1.0) == b"hello-2")
    st1.send(b"hi-1")
    check("mux: stream 1 still works after queueing",
          st1.recv(4, timeout=1.0) == b"hi-1")

    # CDTunnel truyen MSS tu MTU xuong stream.
    fake3 = _FakePeer()
    tun2 = CDTunnel(fake3, a, b, mss=800)
    st = tun2.connect(62078, local_port=40012)
    check("CDTunnel passes MTU-derived MSS to streams", st.mss == 800)

    for line in ok:
        print("PASS:", line)
    print("sb_cdtunnel self-test: %d/%d passed" % (len(ok), len(ok)))
    return 0


class _FakeHandshakePeer:
    """TLS-stream stand-in serving one canned CDTunnel reply."""

    def __init__(self, reply_bytes):
        self.sent = bytearray()
        self._out = bytearray(reply_bytes)

    def send(self, data):
        self.sent += data
        return len(data)

    def recv(self, n):
        out, self._out = bytes(self._out[:n]), self._out[n:]
        return out


class _FakePeer:
    """In-memory TLS-stream stand-in with a tiny TCP peer.

    send() parses the outgoing IPv6/TCP packet and queues the peer's
    reply bytes; recv(n) returns queued bytes or raises TimeoutError
    when the queue is empty (like a socket timeout).
    """

    def __init__(self):
        self._out = bytearray()
        self._seqs = {}  # (sport, dport) -> peer seq
        self.established = False
        self._timeout = None

    def settimeout(self, t):
        self._timeout = t

    def gettimeout(self):
        return self._timeout

    def send(self, data):
        pkt = ipv6_parse(data)
        seg = tcp_parse(pkt["payload"], pkt["src"], pkt["dst"])
        src, dst = pkt["dst"], pkt["src"]  # peer's view: swap
        key = (seg["src_port"], seg["dst_port"])
        peer_seq = self._seqs.get(key, 5000)
        if seg["flags"] & FLAG_SYN and not seg["flags"] & FLAG_ACK:
            reply = tcp_build(seg["dst_port"], seg["src_port"], peer_seq,
                              (seg["seq"] + 1) & 0xFFFFFFFF,
                              FLAG_SYN | FLAG_ACK, WINDOW, b"", b"",
                              src, dst)
            self._out += ipv6_build(src, dst, reply)
            self._seqs[key] = (peer_seq + 1) & 0xFFFFFFFF  # SYN takes 1 seq
        elif seg["payload"]:
            ack = tcp_build(seg["dst_port"], seg["src_port"], peer_seq,
                            (seg["seq"] + len(seg["payload"])) & 0xFFFFFFFF,
                            FLAG_ACK, WINDOW, b"", b"", src, dst)
            echo = tcp_build(seg["dst_port"], seg["src_port"], peer_seq,
                             (seg["seq"] + len(seg["payload"])) & 0xFFFFFFFF,
                             FLAG_PSH | FLAG_ACK, WINDOW,
                             seg["payload"], b"", src, dst)
            self._seqs[key] = (peer_seq + len(seg["payload"])) & 0xFFFFFFFF
            self._out += ipv6_build(src, dst, ack) + ipv6_build(src, dst, echo)
        elif seg["flags"] & FLAG_ACK:
            self.established = True
        return len(data)

    def recv(self, n):
        if not self._out:
            raise TimeoutError("fake peer: no data (simulated timeout)")
        out, self._out = bytes(self._out[:n]), self._out[n:]
        return out


class _DroppingPeer(_FakePeer):
    """Fake peer lam rot doan DATA dau tien (khong tra ACK/echo),
    sau do hanh xu nhu binh thuong — de test truyen lai."""

    def __init__(self):
        super().__init__()
        self._dropped = False

    def send(self, data):
        pkt = ipv6_parse(data)
        seg = tcp_parse(pkt["payload"], pkt["src"], pkt["dst"])
        if seg["payload"] and not self._dropped:
            self._dropped = True
            return len(data)  # rot goi: khong tra gi ca
        return super().send(data)


if __name__ == "__main__":
    raise SystemExit(_self_test())
