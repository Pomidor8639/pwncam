import base64
import os
import struct
import threading

XOR_CONST = 0x33941615D
MASK = 0xFFFFFFFF

TAIL = b"V2.02.1"
EXTRA = bytes([
    0x71, 0xa1, 0x6b, 0x61, 0x91, 0x1c, 0xb7, 0x5a, 0xf8, 0xc0,
    0x38, 0xd2, 0x4d, 0x8b, 0x05, 0x6b, 0x61, 0x61,
])
SEED0 = 0x1A7795F2

def _next(seed: int) -> int:
    return (seed + XOR_CONST) & MASK

def _apply(buf: bytearray, seed0: int) -> None:
    seed = _next(seed0)
    n = len(buf)
    i = 0
    while i < n - 3:
        word = struct.unpack_from("<I", buf, i)[0] ^ seed
        struct.pack_into("<I", buf, i, word)
        i += 1
        seed = _next(seed)
    tail = n - 3
    while tail < n:
        sb = struct.pack("<I", seed)
        for j in range(4):
            pos = tail + j
            if pos >= n:
                pos %= n
            buf[pos] ^= sb[j]
        tail += 1
        seed = _next(seed)

def encode(password: str) -> str:
    buf = bytearray(password.encode())
    buf += TAIL
    buf += struct.pack("<I", len(TAIL))
    buf += EXTRA
    buf += struct.pack("<I", len(EXTRA))
    _apply(buf, SEED0)
    buf += struct.pack("<I", SEED0)
    return base64.b64encode(bytes(buf)).decode()

def decode(blob: str) -> str:
    data = base64.b64decode(blob.strip())
    if len(data) < 12:
        raise ValueError("блоб слишком короткий")
    seed0 = struct.unpack("<I", data[-4:])[0]
    buf = bytearray(data[:-4])
    _apply(buf, seed0)
    extra = struct.unpack("<I", buf[-4:])[0]
    buf = buf[:-4]
    if extra > len(buf):
        raise ValueError("битый блоб: extra")
    buf = buf[:len(buf) - extra]
    tail = struct.unpack("<I", buf[-4:])[0]
    buf = buf[:-4]
    if tail > len(buf):
        raise ValueError("битый блоб: tail")
    return bytes(buf[:len(buf) - tail]).decode("utf-8", "replace")

def _esc(text: str) -> str:
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;"), ("'", "&apos;")):
        text = text.replace(a, b)
    return text

class XMLWriter:

    def __init__(self, directory: str) -> None:
        self.dir = directory
        self.count = 0
        self._lock = threading.Lock()
        if directory:
            os.makedirs(directory, exist_ok=True)

    def add(self, serial: str, login: str, password: str) -> None:
        with self._lock:
            chunk = self.count // 64 + 1
            name = "import_%d.xml" % chunk
            path = os.path.join(self.dir, name) if self.dir else name
            row = (
                '\t<Device name="%s" domain="%s" port="37777" username="%s" '
                'password="%s" protocol="1" connect="19" />\n'
                % (_esc(serial), _esc(serial), _esc(login), _esc(encode(password)))
            )
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    body = fh.read().replace("</DeviceManager>\n", "")
            else:
                body = '<?xml version="1.0" encoding="UTF-8"?>\n<DeviceManager version="2.0">\n'
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body + row + "</DeviceManager>\n")
            self.count += 1
