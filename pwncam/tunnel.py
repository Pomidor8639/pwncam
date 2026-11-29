import os
import socket
import struct
import threading
import time

from . import config, ptcp

DISC, HEARTBEAT, PAYLOAD = 0x12, 0x13, 0x10

class Conn:

    def __init__(self, tunnel: "Tunnel", realm: int) -> None:
        self.tunnel = tunnel
        self.realm = realm
        self.ready = threading.Event()
        self._buf = bytearray()
        self._cond = threading.Condition()
        self._error: Exception | None = None
        self._closed = False
        self._timeout: float | None = None

    def settimeout(self, value) -> None:
        with self._cond:
            self._timeout = value

    def gettimeout(self):
        with self._cond:
            return self._timeout

    def sendall(self, data: bytes) -> None:
        self.tunnel._write_realm(self.realm, data)

    def send(self, data: bytes) -> int:
        self.sendall(data)
        return len(data)

    def recv(self, size: int) -> bytes:
        with self._cond:
            if not self._buf and not self._closed and self._error is None:

                wait_for = self._timeout if self._timeout is not None else 30.0
                self._cond.wait(wait_for)
            if self._buf:
                out = bytes(self._buf[:size])
                del self._buf[:size]
                return out
            if self._closed or self._error is not None:
                return b""
        raise socket.timeout("таймаут чтения")

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
        try:
            self.tunnel._send(ptcp.disc(self.realm))
        except Exception:
            pass
        self.tunnel._forget(self.realm)

    def fileno(self) -> int:
        return self.tunnel.udp.fileno()

    def mark_ready(self) -> None:
        self.ready.set()

    def feed(self, data: bytes) -> None:
        with self._cond:
            if self._closed:
                return
            self._buf += data
            self._cond.notify_all()

    def fail(self, error: Exception) -> None:
        with self._cond:
            self._error = error
            self._closed = True
            self._cond.notify_all()
        self.ready.set()

class Tunnel:
    def __init__(self, udp: socket.socket, addr, session: ptcp.Session) -> None:
        self.udp = udp
        self.addr = addr
        self.session = session
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._conns: dict[int, Conn] = {}
        self._closed = threading.Event()
        self.dead = threading.Event()
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._heartbeat, daemon=True).start()

    def __enter__(self) -> "Tunnel":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def address(self) -> str:
        return "%s:%d" % self.addr

    def _send(self, body: bytes) -> None:
        if self._closed.is_set():
            return
        packet = self.session.packet(body)
        with self._send_lock:
            try:
                self.udp.sendto(packet, self.addr)
            except OSError:
                pass

    def _forget(self, realm: int) -> None:
        with self._lock:
            self._conns.pop(realm, None)

    def _write_realm(self, realm: int, data: bytes) -> None:
        for offset in range(0, len(data), config.SEGMENT):
            self._send(ptcp.payload(realm, data[offset:offset + config.SEGMENT]))

    def _ack(self) -> None:
        self._send(b"")

    def _reader(self) -> None:
        while not self._closed.is_set():
            try:
                self.udp.settimeout(1.0)
                data, _ = self.udp.recvfrom(config.UDP_BUF)
            except socket.timeout:
                continue
            except OSError:
                if self._closed.is_set():
                    return
                continue
            if len(data) < 24 or data[:4] != ptcp.MAGIC:
                continue
            self.session.received(data)
            body = data[24:]
            if not body:
                self._ack()
                continue
            kind = body[0]
            if kind == HEARTBEAT:
                self._ack()
                continue
            if kind == DISC:
                realm = struct.unpack(">I", body[4:8])[0] if len(body) >= 8 else 0
                if len(body) >= 16 and body[12:16] == b"DISC":
                    with self._lock:
                        conn = self._conns.get(realm)
                    if conn is not None:
                        conn.fail(ConnectionError("камера разорвала realm"))
                        self._forget(realm)
                else:
                    with self._lock:
                        conn = self._conns.get(realm)
                    if conn is not None:
                        conn.mark_ready()
                self._ack()
                continue
            if kind & 0xF0 == PAYLOAD:
                parsed = ptcp.parse_payload(body)
                if parsed is None:
                    self._ack()
                    continue
                realm, chunk = parsed
                with self._lock:
                    conn = self._conns.get(realm)
                if conn is not None:
                    conn.feed(chunk)
                self._ack()
                continue
            self._ack()

    def _heartbeat(self) -> None:
        while not self._closed.is_set():
            time.sleep(5)
            self._send(ptcp.heartbeat())

    def dial(self, port: int, timeout: float = config.BIND_TIMEOUT) -> Conn:
        if self.dead.is_set():
            raise TimeoutError("туннель не жив")
        realm = struct.unpack("<I", os.urandom(4))[0]
        conn = Conn(self, realm)
        with self._lock:
            self._conns[realm] = conn
        self._send(ptcp.bind(realm, port))
        if not conn.ready.wait(timeout):
            self._forget(realm)
            self.dead.set()
            raise TimeoutError("порт %d: нет подтверждения bind" % port)
        self.dead.clear()
        return conn

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        with self._lock:
            conns = list(self._conns.values())
            self._conns.clear()
        for conn in conns:
            conn.fail(ConnectionError("туннель закрыт"))
        try:
            self.udp.close()
        except Exception:
            pass
