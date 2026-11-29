import base64
import json
import os
import random
import socket
import struct
import time
import xml.etree.ElementTree as ET

from . import config, crypto, ptcp, tunnel

class CloudError(Exception):
    pass

class AuthRequired(CloudError):
    pass

class NotFound(CloudError):
    pass

def _addr(host, port):
    return (socket.gethostbyname(host), port)

_MAIN = None

def main_addr():
    global _MAIN
    if _MAIN is None:
        try:
            _MAIN = _addr(*config.MAIN_SERVER)
        except OSError as exc:
            raise CloudError("облако недоступно: %s" % exc)
    return _MAIN

def build_request(verb: str, path: str, body: str, auth: bool, cseq: int) -> bytes:
    head = ["%s %s HTTP/1.1" % (verb, path), "CSeq: %d" % cseq]
    if auth:
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        nonce = crypto.wsse_nonce()
        digest = crypto.wsse_digest(nonce, created, config.CLOUD_USER, config.CLOUD_KEY)
        head.append('Authorization: WSSE profile="UsernameToken"')
        head.append(
            'X-WSSE: UsernameToken Username="%s", PasswordDigest="%s", Nonce="%s", Created="%s"'
            % (config.CLOUD_USER, digest, nonce, created)
        )
    if body:
        head.append("Content-Type: ")
        head.append("Content-Length: %d" % len(body))
    return ("\r\n".join(head) + "\r\n\r\n" + body).encode("utf-8", "replace")

def _verb(body: str) -> str:
    return "DHPOST" if body else "DHGET"

class Response:
    def __init__(self, raw: bytes) -> None:
        text = raw.decode("utf-8", "replace")
        head, _, body = text.partition("\r\n\r\n")
        self.code = 0
        self.headers: dict[str, str] = {}
        for token in head.split("\r\n")[0].split(" "):
            if token.isdigit():
                self.code = int(token)
                break
        for line in head.split("\r\n")[1:]:
            key, _, value = line.partition(":")
            self.headers[key.strip().lower()] = value.strip()
        self.body = body.strip()
        self.fields = _xml_fields(self.body)

    def field(self, path: str) -> str:
        return self.fields.get(path, "")

def _xml_fields(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if not body.startswith("<"):
        if body.startswith("{"):
            try:
                data = json.loads(body)
                for key, value in data.items():
                    out["body/" + key] = str(value)
            except Exception:
                pass
        return out
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return out

    def walk(node, prefix):
        path = prefix + "/" + node.tag if prefix else node.tag
        text = (node.text or "").strip()
        if text:
            out[path] = text
        for child in node:
            walk(child, path)

    walk(root, "")
    return out

class Cloud:
    def __init__(self, serial: str, user: str = "", password: str = "",
                 timeout: float = config.CONNECT_TIMEOUT) -> None:
        self.serial = serial.upper().strip()
        self.user = user
        self.password = password
        self.timeout = timeout
        self.salt = ""
        self.ports: set[int] = set()
        self.type1 = bool(user or password)
        self.main = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dev = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for sock in (self.main, self.dev):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            try:
                sock.bind(("0.0.0.0", 0))
            except OSError:
                pass
        self.p2p = None
        self.agent = None
        self.aid = b""
        self.sign = b""
        self.pub = ""
        self.cam_local = ""
        self.session = ptcp.Session()

    def close(self) -> None:
        for sock in (self.main, self.dev):
            try:
                sock.close()
            except Exception:
                pass

    def request(self, sock, addr, path: str, body: str = "", auth: bool = True,
                timeout: float | None = None) -> Response:
        cseq = random.randint(1, 0xFFFFFF)
        packet = build_request(_verb(body), path, body, auth, cseq)
        deadline = time.monotonic() + (timeout or self.timeout)
        for _ in range(2):
            sock.sendto(packet, addr)
            while time.monotonic() < deadline:
                sock.settimeout(max(0.1, deadline - time.monotonic()))
                try:
                    raw, _ = sock.recvfrom(config.UDP_BUF)
                except socket.timeout:
                    break
                except OSError:
                    break
                resp = Response(raw)
                if resp.code == 100:
                    continue
                if resp.headers.get("cseq", str(cseq)) != str(cseq):
                    continue
                return resp
        raise CloudError("нет ответа: %s" % path)

    def discover(self) -> None:
        main = main_addr()
        for attempt in range(2):
            try:
                self.request(self.main, main, "/probe/p2psrv")
            except CloudError:
                pass
            resp = self.request(self.main, main, "/online/p2psrv/%s" % self.serial)
            if resp.code != 404:
                break
            if attempt:
                raise NotFound("серийник не найден")
            time.sleep(0.2)
        if resp.code >= 300:
            raise CloudError("online/p2psrv: код %d" % resp.code)
        us = resp.field("body/US")
        if not us:
            raise CloudError("облако не отдало адрес P2P-сервера")
        host, _, port = us.partition(":")
        self.p2p = (socket.gethostbyname(host), int(port))

    def probe(self) -> None:
        try:
            self.request(self.main, self.p2p, "/probe/device/%s" % self.serial)
        except CloudError:
            pass

        for attempt in range(3):
            try:
                resp = self.request(self.main, self.p2p, "/info/device/%s" % self.serial)
            except CloudError:
                resp = None
            info = resp.field("body/Info") if resp is not None else ""
            if info:
                try:
                    data = json.loads(crypto.decrypt_dev_info(info).decode("utf-8", "replace"))
                except Exception:
                    data = {}
                self.salt = str(data.get("randsalt") or "")
                for key in ("httpport", "privport", "rtspport"):
                    port = data.get(key)
                    if isinstance(port, int) and 0 < port < 65536:
                        self.ports.add(port)
                if self.salt or not self.type1:
                    return
            time.sleep(0.2)

    def relay(self) -> None:
        main = main_addr()
        resp = self.request(self.main, main, "/online/relay")
        host, _, port = resp.field("body/Address").partition(":")
        if not host:
            raise CloudError("нет диспетчера релеев")
        dispatcher = (socket.gethostbyname(host), int(port))
        agent = self.request(self.main, dispatcher, "/relay/agent")
        token, address = agent.field("body/Token"), agent.field("body/Agent")
        if not token or not address:
            raise CloudError("диспетчер не выдал агента")
        host, _, port = address.partition(":")
        self.agent = (socket.gethostbyname(host), int(port))
        body = "<body><Client>:0</Client></body>"
        packet = build_request("DHPOST", "/relay/start/" + token, body, True, random.randint(1, 0xFFFFFF))
        self.main.sendto(packet, self.agent)

    def _local_addr(self) -> str:
        ip = "127.0.0.1"
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(main_addr())
            ip = probe.getsockname()[0]
        except OSError:
            pass
        finally:
            probe.close()
        return "%s:%d" % (ip, self.dev.getsockname()[1])

    def _channel_body(self) -> str:
        self.aid = os.urandom(8)
        identify = " ".join("%02x" % byte for byte in self.aid)
        local = self._local_addr()
        if not self.type1:
            return (
                "<body><Identify>%s</Identify><IpEncrpt>true</IpEncrpt>"
                "<LocalAddr>%s</LocalAddr><version>5.0.0</version></body>" % (identify, local)
            )
        if not self.salt:
            raise CloudError("нет randsalt для Type-1")
        key = crypto.p2p_key(self.user, self.password, self.salt)
        nonce = crypto.p2p_nonce()
        enc = crypto.p2p_enc(key, nonce, local)
        auth = crypto.p2p_auth(self.user, key, nonce, enc, self.salt)
        return (
            "<body>%s<Identify>%s</Identify><IpEncrptV2>true</IpEncrptV2>"
            "<LocalAddr>%s</LocalAddr><version>5.0.0</version></body>" % (auth, identify, enc)
        )

    def channel(self) -> None:
        main = main_addr()
        deadline = time.monotonic() + self.timeout * 2.5
        while time.monotonic() < deadline:
            body = self._channel_body()
            cseq = random.randint(1, 0xFFFFFF)
            packet = build_request("DHPOST", "/device/%s/p2p-channel" % self.serial, body, True, cseq)
            self.dev.sendto(packet, main)
            limit = time.monotonic() + self.timeout + 1.5
            while time.monotonic() < limit:
                self.dev.settimeout(max(0.1, limit - time.monotonic()))
                try:
                    raw, _ = self.dev.recvfrom(config.UDP_BUF)
                except (socket.timeout, OSError):
                    break
                resp = Response(raw)
                if resp.code == 100:
                    continue
                if resp.code == 404:
                    raise NotFound("устройство не найдено")
                if resp.code == 403:
                    raise AuthRequired("нужен пароль")
                if resp.code >= 400:
                    raise CloudError("p2p-channel: код %d" % resp.code)
                self.pub = resp.field("body/PubAddr")
                self.cam_local = resp.field("body/LocalAddr")
                nonce = resp.field("body/Nonce")
                if self.type1 and nonce and self.cam_local:
                    key = crypto.p2p_key(self.user, self.password, self.salt)
                    self.cam_local = crypto.p2p_dec(key, int(nonce), self.cam_local)
                if self.pub:
                    return
        raise CloudError("p2p-channel: нет ответа")

    def relay_channel(self) -> None:
        if not self.agent:
            return
        auth = ""
        if self.type1 and self.salt:
            key = crypto.p2p_key(self.user, self.password, self.salt)
            auth = crypto.p2p_auth(self.user, key, crypto.p2p_nonce(), "", self.salt)
        body = "<body>%s<agentAddr>%s:%d</agentAddr></body>" % (auth, self.agent[0], self.agent[1])
        packet = build_request(
            "DHPOST", "/device/%s/relay-channel" % self.serial, body, True, random.randint(1, 0xFFFFFF)
        )
        main = main_addr()
        for _ in range(2):
            self.main.sendto(packet, main)
            time.sleep(0.15)

    def _read_ptcp(self, sock, deadline: float):
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                raw, _ = sock.recvfrom(config.UDP_BUF)
            except (socket.timeout, OSError):
                return None
            if len(raw) < 24 or raw[:4] != ptcp.MAGIC:
                continue
            self.session.received(raw[4:24])
            return raw[24:]
        return None

    def _fetch_sign_once(self) -> bool:
        session = ptcp.Session()
        session.packet(b"")
        self.session = session
        self.main.sendto(session.packet(ptcp.syn()), self.agent)
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and not self.sign:
            body = self._read_ptcp(self.main, deadline)
            if body is None:
                break
            if len(body) > 12:
                self.sign = body[12:]
                return True
            if len(body) == 4 and body[0] == 0x00:
                self.main.sendto(session.packet(ptcp.syn()), self.agent)
                continue
            if not body:
                break
        self.main.sendto(session.packet(ptcp.sign_req()), self.agent)
        body = self._read_ptcp(self.main, time.monotonic() + 4.0)
        while body is not None:
            if len(body) > 12:
                self.sign = body[12:]
                return True
            body = self._read_ptcp(self.main, time.monotonic() + 1.5)
        return False

    def fetch_sign(self) -> None:
        for _ in range(3):
            if self._fetch_sign_once():
                return
        raise CloudError("агент не выдал токен")

    def punch(self):
        if not (self.pub and self.cam_local):
            return None
        host, _, port = self.pub.partition(":")
        try:
            ip, port = socket.gethostbyname(host), int(port)
        except (OSError, ValueError):
            return None

        cookie, trans = os.urandom(4), os.urandom(12)
        inv = bytes(0xFF - b for b in self.aid)
        eaddr = bytes(0xFF - b for b in struct.pack(">H", port) + socket.inet_aton(ip))
        packet = (
            b"\xff\xfe\xff\xe7" + cookie + trans + b"\x7f\xd5\xff\xf7"
            + inv + b"\xff\xfb\xff\xf7\xff\xfe" + eaddr
        )
        targets = [(ip, port)]
        try:
            cam_host, _, cam_port = self.cam_local.partition(":")
            targets.insert(0, (socket.gethostbyname(cam_host), int(cam_port)))
        except (OSError, ValueError):
            pass
        for target in targets:
            self.dev.sendto(packet, target)

        deadline = time.monotonic() + 2.5
        direct = None
        while time.monotonic() < deadline:
            self.dev.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                raw, src = self.dev.recvfrom(config.UDP_BUF)
            except (socket.timeout, OSError):
                break
            if len(raw) < 4:
                continue
            if raw[:4] == b"\xfe\xfe\xff\xe7":
                direct = src
                break
            if raw[:4] == b"\xff\xfe\xff\xe7" and len(raw) >= 40:
                reply = (
                    b"\xfe\xfe\xff\xe7" + raw[4:8] + raw[8:20] + b"\x7f\xd6\xff\xf7"
                    + inv + b"\xff\xfb\xff\xf7\xff\xfe" + raw[34:40]
                )
                self.dev.sendto(reply, src)
        if not direct:
            return None

        confirm = b"\xfe\xfe\xff\xf3" + cookie + trans + b"\x7f\xd6\xff\xf7" + inv
        for _ in range(5):
            self.dev.sendto(confirm, direct)
        time.sleep(0.12)
        self.dev.settimeout(0.05)
        for _ in range(8):
            try:
                self.dev.recvfrom(config.UDP_BUF)
            except (socket.timeout, OSError):
                break
        self.dev.settimeout(None)
        self.relay_channel()
        return direct

    def _authorize(self, sock, addr, session: ptcp.Session) -> None:
        if self.type1:
            sock.sendto(session.packet(b""), addr)
            sock.sendto(session.packet(ptcp.heartbeat()), addr)
            return
        if not self.sign:
            raise CloudError("нет токена")
        for _ in range(3):
            sock.sendto(session.packet(ptcp.auth_req(self.sign)), addr)
            body = self._read_ptcp(sock, time.monotonic() + min(5.0, self.timeout + 1))
            while body is not None:
                if body and body[0] == 0x1A:
                    sock.sendto(session.packet(ptcp.final()), addr)
                    return
                if len(body) > 12 and body[0] == 0x18:
                    self.sign = body[12:]
                if not body:
                    break
                body = self._read_ptcp(sock, time.monotonic() + 2.0)
        raise CloudError("камера не подтвердила auth")

    def direct_tunnel(self, addr):
        session = ptcp.Session()
        self.dev.sendto(session.packet(ptcp.syn()), addr)
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            self.dev.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                raw, _ = self.dev.recvfrom(config.UDP_BUF)
            except (socket.timeout, OSError):
                break
            if len(raw) >= 28 and ptcp.is_syn(raw[24:]):
                session.received(raw[4:24])
                self._authorize(self.dev, addr, session)
                return tunnel.Tunnel(self.dev, addr, session)
        return None

    def relay_tunnel(self):
        if not self.agent:
            raise CloudError("агент не выделен")
        if self.type1:
            session = ptcp.Session()
            self.main.sendto(session.packet(ptcp.syn()), self.agent)
            deadline = time.monotonic() + self.timeout + 2
            while time.monotonic() < deadline:
                self.main.settimeout(max(0.1, deadline - time.monotonic()))
                try:
                    raw, _ = self.main.recvfrom(config.UDP_BUF)
                except (socket.timeout, OSError):
                    break
                if len(raw) >= 28 and ptcp.is_syn(raw[24:]):
                    session.received(raw[4:24])
                    self.main.sendto(session.packet(b""), self.agent)
                    self.main.sendto(session.packet(ptcp.heartbeat()), self.agent)
                    return tunnel.Tunnel(self.main, self.agent, session)
            raise CloudError("агент не ответил на SYN")
        self._authorize(self.main, self.agent, self.session)
        return tunnel.Tunnel(self.main, self.agent, self.session)

def open_tunnel(serial: str, user: str = "", password: str = "",
                timeout: float = config.CONNECT_TIMEOUT):
    cloud = Cloud(serial, user, password, timeout)
    cloud.discover()
    cloud.probe()
    cloud.channel()
    cloud.relay()
    cloud.relay_channel()

    if cloud.type1:
        return cloud.relay_tunnel()

    cloud.fetch_sign()
    direct = cloud.punch()
    if direct:
        t = cloud.direct_tunnel(direct)
        if t:
            return t
    return cloud.relay_tunnel()

_ = base64
