import base64
import hashlib
import socket
import time

class Response:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body

    def has(self, needle: str) -> bool:
        return needle.encode() in self.body

def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()

class Client:
    def __init__(self, dial, user: str = "", password: str = "", timeout: float = 8.0) -> None:
        self.dial = dial
        self.user = user
        self.password = password
        self.timeout = timeout

    def do(self, method: str, path: str, body: str = "", headers: dict | None = None) -> Response:
        stream = self.dial()
        try:
            stream.settimeout(self.timeout)
            head = ["%s %s HTTP/1.1" % (method, path), "Host: 127.0.0.1"]
            for key, value in (headers or {}).items():
                head.append("%s: %s" % (key, value))
            if body:
                head.append("Content-Type: application/json")
                head.append("Content-Length: %d" % len(body))
            head.append("Connection: close")
            stream.sendall(("\r\n".join(head) + "\r\n\r\n" + body).encode())

            raw = bytearray()
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                stream.settimeout(max(0.2, deadline - time.monotonic()))
                try:
                    chunk = stream.recv(8192)
                except (socket.timeout, OSError):
                    break
                if not chunk:
                    break
                raw += chunk
                head_end = raw.find(b"\r\n\r\n")
                if head_end >= 0:
                    length = _content_length(bytes(raw[:head_end]))
                    if length is not None and len(raw) - head_end - 4 >= length:
                        break
        finally:
            stream.close()

        text = bytes(raw)
        head_end = text.find(b"\r\n\r\n")
        if head_end < 0:
            head_end = len(text)
        lines = text[:head_end].decode("latin-1", "replace").split("\r\n")
        status = 0
        for token in lines[0].split(" "):
            if token.isdigit():
                status = int(token)
                break
        headers_out = {}
        for line in lines[1:]:
            key, _, value = line.partition(":")
            headers_out.setdefault(key.strip().lower(), value.strip())
        return Response(status, headers_out, text[head_end + 4:])

    def do_auth(self, method: str, path: str, body: str = "") -> Response:
        resp = self.do(method, path, body)
        if resp.status != 401:
            return resp
        raw = resp.headers.get("www-authenticate", "")
        scheme = raw.split(" ")[0].lower() if raw else ""
        if scheme == "digest":
            challenge = _digest(raw, method, path, self.user, self.password)
        elif scheme == "basic":
            challenge = "Basic " + base64.b64encode(
                ("%s:%s" % (self.user, self.password)).encode()
            ).decode()
        if not challenge:
            return resp
        return self.do(method, path, body, {"Authorization": challenge})

def _content_length(head: bytes):
    for line in head.decode("latin-1", "replace").split("\r\n"):
        key, _, value = line.partition(":")
        if key.strip().lower() == "content-length":
            try:
                return int(value.strip())
            except ValueError:
                return None
    return None

def _digest(www: str, method: str, uri: str, user: str, password: str) -> str:
    params = {}
    for part in www[len("Digest"):].split(","):
        key, _, value = part.strip().partition("=")
        if key:
            params[key.strip()] = value.strip().strip('"')
    realm, nonce = params.get("realm", ""), params.get("nonce", "")
    if not realm or not nonce:
        return ""
    path = uri.split("?")[0]
    ha1 = _md5("%s:%s:%s" % (user, realm, password))
    ha2 = _md5("%s:%s" % (method, path))
    nc, cnonce = "00000001", _md5(str(time.time()))[:8]
    qop = params.get("qop", "")
    if qop in ("auth", "auth-int"):
        response = _md5("%s:%s:%s:%s:%s:%s" % (ha1, nonce, nc, cnonce, qop, ha2))
    else:
        response = _md5("%s:%s:%s" % (ha1, nonce, ha2))
    out = 'Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"' % (
        user, realm, nonce, path, response
    )
    if params.get("opaque"):
        out += ', opaque="%s"' % params["opaque"]
    if qop:
        out += ", qop=%s, nc=%s, cnonce=\"%s\"" % (qop, nc, cnonce)
    return out
