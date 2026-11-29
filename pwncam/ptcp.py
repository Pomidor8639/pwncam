import struct
import threading

MAGIC = b"PTCP"

def syn() -> bytes:
    return b"\x00\x03\x01\x00"

def sign_req() -> bytes:
    return b"\x17" + b"\x00" * 11

def final() -> bytes:
    return b"\x1b" + b"\x00" * 11

def heartbeat() -> bytes:
    return b"\x13" + b"\x00" * 11

def auth_req(token: bytes) -> bytes:
    return b"\x19" + b"\x00" * 11 + token

def bind(realm: int, port: int) -> bytes:
    return (
        b"\x11\x00\x00\x00" + struct.pack(">I", realm)
        + b"\x00" * 4 + struct.pack(">I", port) + b"\x7f\x00\x00\x01"
    )

def disc(realm: int) -> bytes:
    return b"\x12\x00\x00\x00" + struct.pack(">I", realm) + b"\x00" * 4 + b"DISC"

def payload(realm: int, data: bytes) -> bytes:
    return struct.pack(">I", len(data) | 0x10000000) + struct.pack(">I", realm) + b"\x00" * 4 + data

def parse_payload(body: bytes):
    if len(body) < 12:
        return None
    length = struct.unpack(">I", body[0:4])[0] & 0x0FFFFFFF
    realm = struct.unpack(">I", body[4:8])[0]
    data = body[12:]
    if len(data) != length:
        return None
    return realm, data

def is_syn(body: bytes) -> bool:
    return body == b"\x00\x03\x01\x00"

class Session:

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.sent = 0
        self.recv = 0
        self.count = 0
        self.lmid = 0
        self.rmid = 0

    def packet(self, body: bytes) -> bytes:
        with self._lock:
            pid = 0x0002FFFF if is_syn(body) else (0x0000FFFF - self.count) & 0xFFFFFFFF
            head = MAGIC + struct.pack(">IIIII", self.sent, self.recv, pid, self.lmid, self.rmid)
            self.sent += len(body)
            self.lmid += 1
            if not is_syn(body) and body:
                self.count += 1
            return head + body

    def received(self, head: bytes) -> None:
        sent, _recv, _pid, lmid = struct.unpack(">IIII", head[4:20])
        end = sent + max(0, len(head) - 24)
        with self._lock:
            if end > self.recv:
                self.recv = end
            self.rmid = lmid
