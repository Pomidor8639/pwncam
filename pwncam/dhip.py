import json
import struct
import time

from . import crypto

MAGIC = b"\x20\x00\x00\x00DHIP"
MAX_BODY = 8 << 20

AUTHORITY = [
    "AuthUserMag", "Monitor_01", "Replay_01", "AuthSysCfg", "AuthSysInfo",
    "AuthManuCtr", "AuthBackup", "AuthStoreCfg", "AuthEventCfg", "AuthNetCfg",
    "AuthPeripheral", "AuthAVParam", "AuthSecurity", "AuthMaintence",
]

class DhipError(Exception):
    pass

class Client:
    def __init__(self, dial, timeout: float = 10.0) -> None:
        self.dial = dial
        self.timeout = timeout
        self.stream = None
        self.session = 0
        self._id = 0

    def _reconnect(self) -> None:
        self.close()
        self.stream = self.dial()
        self.session = 0

    def close(self) -> None:
        if self.stream is not None:
            try:
                self.stream.close()
            except Exception:
                pass
            self.stream = None

    def _read_frame(self) -> bytes:
        head = bytearray()
        while len(head) < 32:
            byte = self.stream.recv(1)
            if not byte:
                raise DhipError("соединение закрыто камерой")
            head += byte
            if len(head) >= 8 and bytes(head[:8]) != MAGIC:
                pos = bytes(head).find(MAGIC)
                head = head[pos:] if pos >= 0 else head[-8:]
        length = struct.unpack("<I", head[16:20])[0]
        if length > MAX_BODY:
            return b""
        body = bytearray()
        while len(body) < length:
            part = self.stream.recv(length - len(body))
            if not part:
                break
            body += part
        return bytes(body)

    def _send(self, payload: bytes) -> None:
        head = MAGIC + struct.pack("<I", self.session) + struct.pack("<I", self._id)
        head += struct.pack("<I", len(payload)) + b"\x00" * 4
        head += struct.pack("<I", len(payload)) + b"\x00" * 4
        self.stream.settimeout(self.timeout)
        self.stream.sendall(head + payload)

    def call(self, method: str, params, object_=None, sid=None, timeout: float | None = None):
        if self.stream is None:
            raise DhipError("нет соединения")
        self._id += 1
        payload = {
            "method": method,
            "params": params,
            "id": self._id,
            "session": self.session,
        }
        if object_ is not None:
            payload["object"] = object_
        if sid is not None:
            payload["SID"] = sid
        self._send(json.dumps(payload).encode())

        limit = time.monotonic() + (timeout or self.timeout)
        notifies = []
        while time.monotonic() < limit:
            self.stream.settimeout(max(0.2, limit - time.monotonic()))
            try:
                body = self._read_frame()
            except (TimeoutError, OSError):
                break
            if not body:
                continue
            try:
                packet = json.loads(body)
            except ValueError:
                continue
            if int(packet.get("id") or 0) == self._id:
                return packet, notifies
            notifies.append(packet)
        raise DhipError("таймаут %s" % method)

    @staticmethod
    def _session_of(packet) -> int:
        value = packet.get("session") or (packet.get("params") or {}).get("session")
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _challenge(packet):
        params = packet.get("params") or {}
        return params.get("realm") or "", params.get("random") or ""

    def _challenge_login(self, user: str, client_type: str, login_type: str) -> tuple[str, str]:
        packet, _ = self.call("global.login", {
            "userName": user,
            "password": "Not Used",
            "clientType": client_type,
            "loginType": login_type,
            "ipAddr": "127.0.0.1" if login_type == "Loopback" else "",
            "authorityType": "Default",
            "passwordType": "Default",
        })
        if packet.get("result"):
            self.session = self._session_of(packet)
            return "", ""
        realm, random = self._challenge(packet)
        self.session = self._session_of(packet)
        return realm, random

    def login_netkeyboard(self) -> None:
        last = "33044: отклонено"
        for password in ("", "admin"):
            self._reconnect()
            realm, random = self._challenge_login("admin", "NetKeyboard", "Direct")
            if not realm:
                if self.session:
                    return
                continue
            if not random:
                continue
            digest = crypto.md5_upper(
                "admin:%s:%s" % (random, crypto.md5_upper("admin:%s:%s" % (realm, password)))
            )
            try:
                answer, _ = self.call("global.login", {
                    "userName": "admin",
                    "password": digest,
                    "clientType": "NetKeyboard",
                    "loginType": "Direct",
                    "passwordType": "Default",
                    "authorityType": "Default",
                })
            except DhipError as exc:
                last = str(exc)
                continue
            if answer.get("result"):
                self.session = self._session_of(answer)
                return
            last = "пароль отклонён"
        raise DhipError(last)

    def login_hash(self, user: str, password: str) -> None:
        self._reconnect()
        packet, _ = self.call("global.login", {
            "userName": user,
            "password": "",
            "clientType": "Web3.0",
            "loginType": "Direct",
        })
        if packet.get("result") and self._session_of(packet):
            self.session = self._session_of(packet)
            return
        realm, random = self._challenge(packet)
        if not realm or not random:
            raise DhipError("логин: нет challenge")
        self.session = self._session_of(packet)
        answer, _ = self.call("global.login", {
            "userName": user,
            "password": crypto.rpc_hash(user, password, realm, random),
            "clientType": "Console",
            "loginType": "Direct",
            "ipAddr": "127.0.0.1",
            "authorityType": "Default",
            "passwordType": "Default",
            "realm": realm,
            "random": random,
        })
        if not answer.get("result"):
            raise DhipError("логин: пароль не подошёл")
        self.session = self._session_of(answer)

    def login_loopback(self, user: str, candidates) -> str:
        realm = ""
        for password in candidates:
            self._reconnect()
            realm, random = self._challenge_login(user, "Local", "Loopback")
            if not realm:
                if self.session:
                    return realm
                continue
            if not random:
                continue
            inner = crypto.md5_upper("%s:%s:%s" % (user, realm, password))
            hashed = crypto.md5_upper("%s:%s:%s" % (user, random, inner))
            for mode, value in (("Plain", password), ("Default", hashed)):
                try:
                    answer, _ = self.call("global.login", {
                        "userName": user,
                        "password": value,
                        "clientType": "Local",
                        "loginType": "Loopback",
                        "ipAddr": "127.0.0.1",
                        "passwordType": mode,
                        "authorityType": "Default",
                    })
                except DhipError:
                    break
                if answer.get("result"):
                    self.session = self._session_of(answer)
                    return realm
        raise DhipError("33045: отклонено")

    def _drain(self, idle: float = 0.4, total: float = 1.3) -> list[dict]:
        out = []
        deadline = time.monotonic() + total
        while time.monotonic() < deadline:
            self.stream.settimeout(idle)
            try:
                body = self._read_frame()
            except (TimeoutError, OSError):
                break
            if not body:
                continue
            try:
                out.append(json.loads(body))
            except ValueError:
                pass
        return out

    def extract_users(self) -> list[dict]:
        packet, _ = self.call("console.factory.instance", None)
        obj = packet.get("result")
        if obj is None:
            raise DhipError("нет console-объекта")
        sid = None
        try:
            attach, _ = self.call("console.attach", {"proc": obj}, obj)
            sid = (attach.get("params") or {}).get("SID")
        except DhipError:
            pass
        for command in ("OnvifUser -u", "OnvifUser -l", "OnvifUser"):
            for target in (obj, None):
                try:
                    answer, notifies = self.call("console.runCmd", {"command": command}, target, sid)
                except DhipError:
                    continue
                notifies = list(notifies) + self._drain()
                users = parse_users(notify_text(notifies))
                if users:
                    return users
                if answer.get("result") and notifies:
                    break
        raise DhipError("пользователи не найдены")

    def add_user(self, login: str, password: str, memo: str, realm: str = "") -> None:
        user = {
            "Name": login,
            "Password": password,
            "Group": "admin",
            "AuthorityList": AUTHORITY,
            "Sharable": True,
            "Reserved": False,
            "Encryption": "Plain",
            "Type": "Normal",
            "Memo": memo,
            "MacOnly": "",
            "MaxMonitorChannels": 0,
        }
        variants = []
        if realm:
            hashed = dict(user)
            hashed["Encryption"] = "Default"
            hashed["Password"] = crypto.md5_upper("%s:%s:%s" % (login, realm, password))
            variants.append(hashed)
        variants.append(user)
        for variant in variants:
            try:
                answer, _ = self.call("userManager.addUser", {"user": variant}, timeout=15)
            except DhipError:
                continue
            if answer.get("result"):
                return
        raise DhipError("addUser отклонён")

def notify_text(notifies) -> str:
    parts = []
    for packet in notifies:
        info = (packet.get("params") or {}).get("info") or {}
        for line in info.get("Data") or []:
            if isinstance(line, str):
                parts.append(line)
    return "".join(parts)

def _clean(text: str) -> str:
    value = text.strip().rstrip(",").strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return value

def parse_users(text: str) -> list[dict]:
    users = []
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            data, _ = json.JSONDecoder().raw_decode(text[index:])
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("Name"):
            users.append({
                "Name": data.get("Name"),
                "Password": data.get("Password") or "",
                "Group": data.get("Group") or "",
            })
    if users:
        return users

    lines = text.split("\n")
    for index, line in enumerate(lines):
        line = line.strip()
        if not line.startswith("Name") or index + 1 >= len(lines):
            continue
        following = lines[index + 1].strip()
        if not following.startswith("Password"):
            continue
        _, _, name = line.partition(":")
        _, _, password = following.partition(":")
        name, password = _clean(name), _clean(password)
        if name and password:
            users.append({"Name": name, "Password": password, "Group": ""})
    return users
