import collections
import os
import queue
import random
import socket
import threading
import time

from . import cloud, config, ui

DEAD, ALIVE, UNSURE = "dead", "alive", "unsure"

MAX_RPS = 3000
WINDOW_START = 32
WINDOW_MIN = 4
WINDOW_MAX = 256
WINDOW_GROW = 8
WINDOW_SHRINK = 0.6

def server_addresses() -> list[str]:
    ips = sorted({item[4][0] for item in socket.getaddrinfo(
        config.MAIN_SERVER[0], config.MAIN_SERVER[1], socket.AF_INET, socket.SOCK_DGRAM
    )})
    return ips or [socket.gethostbyname(config.MAIN_SERVER[0])]

def _identify() -> str:
    return " ".join("%02x" % byte for byte in os.urandom(8))

def _verdict(resp: "cloud.Response") -> str | None:
    if resp.code == 404:
        return DEAD
    if resp.code in (200, 403):
        return ALIVE
    if resp.code == 100:
        return None
    return None

class _Pipe:

    def __init__(self, index: int, addresses: list[str], checker: "Checker") -> None:
        self.checker = checker
        self.address = addresses[index % len(addresses)]
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for opt, size in ((socket.SO_RCVBUF, 1 << 20), (socket.SO_SNDBUF, 1 << 18)):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, opt, size)
            except OSError:
                pass
        self.sock.connect((self.address, config.MAIN_SERVER[1]))
        self.window = WINDOW_START
        self.inflight: dict[int, list] = {}
        self.ok = 0
        self.drops = 0

    def _send(self, serial: str) -> None:
        cseq = self.checker.next_cseq()
        body = ("<body><Identify>%s</Identify><IpEncrpt>true</IpEncrpt>"
                "<LocalAddr>127.0.0.1:40000</LocalAddr><version>5.0.0</version></body>"
                % _identify())
        packet = cloud.build_request("DHPOST", "/device/%s/p2p-channel" % serial,
                                     body, True, cseq)
        try:
            self.sock.send(packet)
        except OSError:
            self._finish(serial, UNSURE)
            return
        self.inflight[cseq] = [serial, time.monotonic() + self.checker.timeout]
        self.checker.sent += 1

    def _finish(self, serial: str, result: str, code: int = 0) -> None:
        self.checker._record(serial, result, code)

    def _pump(self, jobs: "queue.Queue[str | None]") -> float:
        while len(self.inflight) < self.window:
            try:
                serial = jobs.get_nowait()
            except queue.Empty:
                break
            if serial is None:
                jobs.put(None)
                break
            self._send(serial)
        return self._read()

    def _read(self) -> float:
        if not self.inflight:
            return 0.05
        deadline = min(item[1] for item in self.inflight.values())
        wait = deadline - time.monotonic()
        if wait < 0.001:
            wait = 0.001
        self.sock.settimeout(min(wait, 0.25))
        try:
            raw = self.sock.recv(config.UDP_BUF)
        except (socket.timeout, OSError):
            self._expire()
            return 0.0
        resp = cloud.Response(raw)
        cseq = int(resp.headers.get("cseq", "0") or 0)
        item = self.inflight.pop(cseq, None)
        if item is None:
            self.drops += 1
        else:
            self.ok += 1
            verdict = _verdict(resp)
            self.checker.debug.append((cseq, item[0], resp.code, verdict))
            if verdict is None:
                item[1] = time.monotonic() + self.checker.timeout
                self.inflight[cseq] = item
            else:
                self._finish(item[0], verdict, resp.code)
                self._govern(True)
        self._expire()
        return 0.0

    def _expire(self) -> None:
        now = time.monotonic()
        for cseq, item in list(self.inflight.items()):
            if item[1] > now:
                continue
            del self.inflight[cseq]
            serial = item[0]
            if len(self.inflight) < self.window and self.checker.can_retry(serial):
                self._send(serial)
            else:
                self.checker.requeue(serial)
            self._govern(False)

    def _govern(self, success: bool) -> None:
        if not self.checker.governor:
            return
        if success:
            self.drops = max(0, self.drops - 1)
            if self.drops <= 1:
                self.window = min(WINDOW_MAX, self.window + WINDOW_GROW // 4)
        else:
            self.drops += 4
            if self.drops > self.window // 8:
                self.window = max(WINDOW_MIN, int(self.window * WINDOW_SHRINK))

    def run(self, jobs: "queue.Queue[str | None]") -> None:
        try:
            while not self.checker.stopped():
                if not self.inflight:
                    try:
                        serial = jobs.get(timeout=0.2)
                    except queue.Empty:
                        continue
                    if serial is None:
                        return
                    self._send(serial)
                    continue
                wait = self._pump(jobs)
                if wait > 0:
                    time.sleep(wait)
        finally:
            self.sock.close()

class Checker:
    def __init__(self, workers: int = 16, timeout: float = 2.0, retries: int = 3,
                 governor: bool = True, max_rps: int = MAX_RPS) -> None:
        self.workers = max(1, workers)
        self.timeout = timeout
        self.retries = max(1, retries)
        self.governor = governor
        self.alive: queue.Queue[str | None] = queue.Queue(maxsize=self.workers * 200)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._addresses: list[str] = []
        self._jobs: queue.Queue[str | None] = queue.Queue(maxsize=self.workers * 200)
        self.checked = 0
        self.live = 0
        self.sent = 0
        self.unsure = 0
        self.codes = collections.Counter()
        self.max_rps = max(0, max_rps)
        self._tokens = float(self.max_rps or 1)
        self._rate_lock = threading.Lock()
        self._rate_last = time.monotonic()
        self._attempts: dict[str, int] = {}
        self._seq = random.randint(1, 0x800000)
        self.debug = collections.deque(maxlen=60000)
        self._lock = threading.Lock()

    def _record(self, serial: str, result: str, code: int = 0) -> None:
        with self._lock:
            self.codes[code] += 1
            self.checked += 1
            self._attempts.pop(serial, None)
            if result == ALIVE:
                self.live += 1
            elif result == UNSURE:
                self.unsure += 1
        if result == ALIVE:
            while not self._stop.is_set():
                try:
                    self.alive.put(serial, timeout=0.3)
                    return
                except queue.Full:
                    continue

    def next_cseq(self) -> int:
        with self._lock:
            self._seq = self._seq + 1 if self._seq < 0xFFFFFF else 1
            return self._seq

    def take(self) -> float:
        if not self.max_rps:
            return 0.0
        with self._rate_lock:
            now = time.monotonic()
            self._tokens = min(float(self.max_rps),
                               self._tokens + (now - self._rate_last) * self.max_rps)
            self._rate_last = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return 0.0
            return (1.0 - self._tokens) / self.max_rps

    def can_retry(self, serial: str) -> bool:
        with self._lock:
            attempt = self._attempts.get(serial, 0) + 1
            if attempt >= self.retries:
                return False
            self._attempts[serial] = attempt
            return True

    def requeue(self, serial: str) -> None:
        if not self.can_retry(serial):
            self._record(serial, UNSURE)
            return
        try:
            self._jobs.put_nowait(serial)
        except queue.Full:
            self._record(serial, UNSURE)

    def stopped(self) -> bool:
        return self._stop.is_set()

    def start(self) -> None:
        self._addresses = server_addresses()
        for index in range(self.workers):
            pipe = _Pipe(index, self._addresses, self)
            thread = threading.Thread(target=pipe.run, args=(self._jobs,), daemon=True)
            thread.start()
            self._threads.append(thread)

    def push(self, serial: str) -> None:
        while not self._stop.is_set():
            try:
                self._jobs.put(serial, timeout=0.3)
                return
            except queue.Full:
                continue

    def close(self) -> None:
        self._stop.set()

    def stats(self) -> tuple[int, int]:
        with self._lock:
            return self.checked, self.live

def check_list(serials, workers: int = 16, timeout: float = 2.0, stop=None):
    checker = Checker(workers, timeout)
    checker.start()
    pushed = {"n": 0}

    def producer():
        for serial in serials:
            if stop is not None and stop.is_set():
                break
            checker.push(serial)
            pushed["n"] += 1

    thread = threading.Thread(target=producer, daemon=True)
    thread.start()
    last = 0
    try:
        while True:
            checked, live = checker.stats()
            if checked != last:
                last = checked
                ui.status("чек: проверено %d, прошло %d" % (checked, live))
            done = not thread.is_alive() and checker.alive.empty() and checked >= pushed["n"]
            if done or (stop is not None and stop.is_set()):
                break
            try:
                yield checker.alive.get(timeout=0.2)
            except queue.Empty:
                continue
    finally:
        checker.close()
