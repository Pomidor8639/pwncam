import hashlib
import re
import socket
import struct
import time

HEADER = 32
MAX_FRAME = 16 << 20
MIN_JPEG = 1000

_FIELDS = set(range(0xB4, 0xC0))
_LOCK_RE = re.compile(rb"(?:remainLockSecond|LockLeftTime)[\"=:\s]+(\d+)")

_GARBAGE = [bytes([0x0A, c, 0, 0, 0x0A, 0, 0, 0]) for c in range(4)]
_GARBAGE2 = [bytes([0xBC, 0, 0, 0, 0, 0x80, 0, 0, c]) for c in range(4)]

class Locked(Exception):
    def __init__(self, seconds: int = 0) -> None:
        super().__init__("аккаунт заблокирован")
        self.seconds = seconds

class LoginFailed(Exception):
    pass

def _md5_upper(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest().upper()

def _gen1(password: str) -> bytes:
    raw = hashlib.md5(password.encode()).digest()
    out = bytearray()
    for i in range(8):
        v = (raw[i * 2] + raw[i * 2 + 1]) % 62
        out.append(v + 48 if v < 10 else v + 55 if v < 36 else v + 61)
    return bytes(out)

def login_packet(user: str, password: str) -> bytes:
    ub, pb = user.encode(), password.encode()

    length = 24 + len(ub) + len(pb)
    head = b"\xa0\x00\x00\x60" + struct.pack("<I", length)
    creds = ub[:8].ljust(8, b"\x00") + pb[:8].ljust(8, b"\x00")
    return (
        head + creds + b"\x04\x01\x00\x00\x00\x00\xa1\xaa"
        + ub + b"&&" + pb
        + b"\x00Random:" + str(int(time.time())).encode() + b"\r\n\r\n"
    )

def hash_login_packet(user: str, digest: str) -> bytes:
    creds = user.encode() + b"&&" + digest.encode()
    return (
        b"\x05\x02\x09\x08" + struct.pack("<H", len(creds)) + b"\x00\x00\xa1\xaa" + creds
    )

_AUTH_RE = re.compile(r"Authorization:([0-9a-fA-F]{20,})")

def realm_request_packet() -> bytes:
    return bytes.fromhex("a0010000") + b"\x00" * 20 + bytes.fromhex("050201010000a1aa")

def realm_hash_packet(user: str, digest: str) -> bytes:
    creds = (user + "&&" + digest).encode("latin-1")
    return (
        bytes.fromhex("a0050000") + struct.pack("<I", len(creds))
        + b"\x00" * 16 + bytes.fromhex("050200080000a1aa") + creds
    )

def auth_login_packet(body: str) -> bytes:
    raw = body.encode()
    return bytes([0x05, 0x02, 0x09, 0x08]) + struct.pack("<H", len(raw)) + bytes([0x00, 0x00, 0xA1, 0xAA]) + raw

def _field(text: str, name: str) -> str:
    for sep in (name + ":", name + "="):
        idx = text.find(sep)
        if idx < 0:
            continue
        rest = text[idx + len(sep):]
        end = min([p for p in (rest.find("\r"), rest.find("\n")) if p >= 0] or [len(rest)])
        value = rest[:end].strip()
        if value:
            return value
    return ""

def read_frame(stream) -> bytes:
    head = _read_exact(stream, HEADER)
    total = struct.unpack("<I", head[4:8])[0]
    if total == 0 or total > MAX_FRAME:
        return head
    body = bytearray()
    while len(body) < total:
        try:
            part = stream.recv(total - len(body))
        except OSError:
            break
        if not part:
            break
        body += part
    return head + bytes(body)

def _read_exact(stream, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = stream.recv(size - len(chunks))
        if not part:
            raise ConnectionError("поток закрыт")
        chunks += part
    return bytes(chunks)

def strip_garbage(data: bytes) -> bytes:
    if len(data) < 32:
        return data
    buf = bytearray(data)
    for marker in _GARBAGE:
        for _ in range(1024):
            idx = bytes(buf).find(marker)
            if idx < 0:
                break
            start = max(0, idx - 24)
            del buf[start:idx + len(marker)]
    for marker in _GARBAGE2:
        for _ in range(1024):
            idx = bytes(buf).find(marker)
            if idx < 0:
                break
            del buf[idx:idx + 32]
    return bytes(buf)

def extract_jpeg(raw: bytes) -> bytes:
    data = strip_garbage(raw)
    best = b""
    off = 0
    while off + 1 < len(data):
        start = data.find(b"\xff\xd8", off)
        if start < 0:
            break
        off = start + 2
        search = start + 512
        if search >= len(data):
            break
        for _ in range(8):
            end = data.find(b"\xff\xd9", search)
            if end < 0:
                break
            end += 2
            search = end
            cand = data[start:end]
            if len(cand) >= MIN_JPEG and len(cand) > len(best):
                best = cand
                break
    if best:
        return best
    start = data.find(b"\xff\xd8")
    end = data.rfind(b"\xff\xd9")
    if start >= 0 and end > start:
        return data[start:end + 2]
    return b""

def _ascii_strings(data: bytes) -> list[str]:
    out, current = [], bytearray()
    for byte in data:
        if 0x30 <= byte <= 0x5A or byte in (0x2D, 0x5F):
            current.append(byte)
            continue
        if len(current) >= 4:
            out.append(current.decode("latin-1"))
        current = bytearray()
    if len(current) >= 4:
        out.append(current.decode("latin-1"))
    return out

def _first_serial(lines) -> str:
    for text in lines:
        if 10 <= len(text) <= 32 and any(c.isdigit() for c in text) and text.isupper():
            return text
    return ""

def _first_model(lines) -> str:
    for text in lines:
        if text.startswith(("DH-", "DHI-", "XVR", "NVR", "HCVR", "IPC")) and len(text) > 5:
            return text
    return ""

class Client:
    def __init__(self, stream, timeout: float, dial=None) -> None:
        self.stream = stream
        self.timeout = timeout
        self.dial = dial
        self.user = ""
        self.password = ""
        self.serial = ""
        self.model = ""
        self.channels = 1
        self.port = 0

    def _deadline(self) -> float:
        return time.monotonic() + self.timeout

    def login(self, user: str, password: str) -> None:
        last: Exception = LoginFailed("нет соединения")
        for path in (self._login_realm, self._login_challenge):
            try:
                path(user, password)
                return
            except Locked:
                raise
            except LoginFailed as exc:

                if "Realm" not in str(exc):
                    raise
                last = exc
            except (TimeoutError, OSError, ConnectionError) as exc:
                last = exc
            if not self._reopen():
                break
        raise last

    def _login_realm(self, user: str, password: str) -> None:
        self.stream.settimeout(self.timeout)
        self.stream.sendall(realm_request_packet())
        frame = read_frame(self.stream)
        text = frame[HEADER:].decode("latin-1", "replace")
        realm, random = _field(text, "Realm"), _field(text, "Random")
        if not realm or not random:
            raise LoginFailed("нет Realm/Random")
        inner = _md5_upper("%s:%s:%s" % (user, realm, password))
        digest = _md5_upper("%s:%s:%s" % (user, random, inner))
        self.stream.settimeout(self.timeout)
        self.stream.sendall(realm_hash_packet(user, digest))
        self._finish(read_frame(self.stream), user, password)

    def _login_challenge(self, user: str, password: str) -> None:
        self.stream.settimeout(self.timeout)
        self.stream.sendall(login_packet(user, password))
        frame = read_frame(self.stream)
        if len(frame) >= 10 and frame[8] == 0 and frame[9] == 8:
            self._set_user(user, password)
            return

        body = frame[HEADER:].decode("latin-1", "replace") if len(frame) > HEADER else ""
        if len(frame) >= 10 and frame[8] == 1 and frame[9] == 4 and ("remainLockSecond" in body or "LockLeftTime" in body):
            raise Locked(self._lock_seconds(body))

        match = _AUTH_RE.search(body)
        if match and len(frame) > 9 and frame[9] != 4:
            digest = _md5_upper("%s:%s:%s" % (user, match.group(1), password))
            self.stream.sendall(realm_hash_packet(user, "Authorization:" + digest))
            self._finish(read_frame(self.stream), user, password)
            return

        realm, random = _field(body, "Realm"), _field(body, "Random")
        if not realm or not random:
            raise LoginFailed("код %d/%d" % (frame[8], frame[9] if len(frame) > 9 else 0))

        digest = _md5_upper("%s:%s:%s" % (user, realm, password))
        digest = _md5_upper("%s:%s:%s" % (user, random, digest))
        digest += _md5_upper("%s:%s:%s" % (user, random, _gen1(password).decode()))
        self.stream.sendall(hash_login_packet(user, digest))
        self._finish(read_frame(self.stream), user, password)

    def _finish(self, frame: bytes, user: str, password: str) -> None:
        if len(frame) < 10:
            raise LoginFailed("короткий ответ логина")
        code = frame[8]
        if code == 0:
            self._set_user(user, password)
            return
        body = frame[HEADER:].decode("latin-1", "replace") if len(frame) > HEADER else ""
        if code == 1 and frame[9] == 4 and ("remainLockSecond" in body or "LockLeftTime" in body):
            raise Locked(self._lock_seconds(body))
        raise LoginFailed("код %d/%d" % (code, frame[9]))

    def _reopen(self) -> bool:
        if not self.dial:
            return False
        try:
            stream = self.dial()
        except Exception:
            return False
        try:
            self.stream.close()
        except Exception:
            pass
        self.stream = stream
        return True

    def _set_user(self, user: str, password: str) -> None:
        self.user, self.password = user, password

    @staticmethod
    def _lock_seconds(body: str) -> int:
        match = _LOCK_RE.search(body.encode("latin-1", "replace"))
        return int(match.group(1)) if match else 0

    def _exchange(self, packet: bytes) -> bytes:
        self.stream.settimeout(self.timeout)
        self.stream.sendall(packet)
        frame = read_frame(self.stream)
        return frame[HEADER:]

    def _read_reply(self) -> bytes:
        head = self.stream.recv(4)
        if not head:
            return b""
        if head[0] not in _FIELDS:
            text = head
            while not text.endswith(b"\r\n") and len(text) < 256:
                part = self.stream.recv(1)
                if not part:
                    break
                text += part
            return text
        rest = b""
        while len(rest) < HEADER - 4:
            part = self.stream.recv(HEADER - 4 - len(rest))
            if not part:
                break
            rest += part
        length = struct.unpack("<I", (head + rest)[4:8])[0]
        limit = min(length, MAX_FRAME)
        body = b""
        while len(body) < limit:
            part = self.stream.recv(limit - len(body))
            if not part:
                break
            body += part
        return body

    def _request(self, op: int) -> bytes:
        head = bytes([0xA4, 0, 0, 0]) + b"\x00" * 4 + bytes([op]) + b"\x00" * 23
        for _ in range(2):
            self.stream.settimeout(self.timeout)
            self.stream.sendall(head)
            for _ in range(3):
                try:
                    body = self._read_reply()
                except (TimeoutError, OSError):
                    break
                if not body:
                    continue
                if body[0] in _FIELDS:
                    return body
                if b"\r\n" not in body:
                    return body
        return b""

    def info(self) -> None:
        for op, attr in ((0x07, "serial"), (0x0B, "model")):
            try:
                body = self._request(op)
            except Exception:
                continue
            lines = _ascii_strings(body)
            if attr == "serial":
                self.serial = _first_serial(lines) or self.serial
            else:
                self.model = _first_model(lines) or self.model
        try:
            body = self._request(0x08)
            count = body.count(b"&&") + 1 if body else 0
            if 1 < count <= 128:
                self.channels = count
        except Exception:
            pass

    def snapshot(self, channel: int = 1, timeout: float | None = None) -> bytes:
        ch = max(0, channel - 1)
        cmd = (
            b"\x11\x00\x00\x00\x28\x00\x00\x00" + b"\x00" * 20
            + b"\x0a\x00\x00\x00" + bytes([ch]) + b"\x00" * 12
            + bytes([ch]) + b"\x00\x00\x00\x01" + b"\x00" * 15
        )
        limit = time.monotonic() + (timeout or self.timeout)
        self.stream.settimeout(max(0.2, limit - time.monotonic()))
        self.stream.sendall(cmd)
        data = bytearray()
        while time.monotonic() < limit and len(data) < 8 << 20:
            self.stream.settimeout(max(0.2, limit - time.monotonic()))
            if data.endswith(b"\xff\xd9") and len(data) > MIN_JPEG:
                break
            try:
                part = self.stream.recv(16384)
            except socket.timeout:
                break
            except OSError:
                break
            if not part:
                break
            data += part
        return extract_jpeg(bytes(data))

    def close(self) -> None:
        try:
            self.stream.close()
        except Exception:
            pass

def connect(host: str, port: int, timeout: float) -> Client:
    sock = socket.create_connection((host, port), timeout)
    return Client(sock, timeout, lambda: socket.create_connection((host, port), timeout))
