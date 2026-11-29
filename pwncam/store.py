import csv
import os
import re
import threading

from . import config

_BAD = re.compile(r'[\\/:*?"<>|\s]+')

def _safe(text: str) -> str:
    return _BAD.sub("_", text or "")[:48]

class Store:
    def __init__(self, path: str, resume: bool = False) -> None:
        self.path = config.ensure_dirs(path)
        self.snaps = os.path.join(self.path, "snapshots")
        self._lock = threading.Lock()
        self._done: set[str] = set()
        self._done_file = os.path.join(self.path, "done.txt")
        if resume and os.path.exists(self._done_file):
            with open(self._done_file, encoding="utf-8") as fh:
                self._done = {line.strip() for line in fh if line.strip()}
        else:
            open(self._done_file, "w", encoding="utf-8").close()

        self._csv_file = open(
            os.path.join(self.path, "results.csv"), "a", newline="", encoding="utf-8"
        )
        self._csv = csv.writer(self._csv_file, delimiter=";")
        if self._csv_file.tell() == 0:
            self._csv.writerow(
                ["серийник", "ip", "логин", "пароль", "модель", "каналы", "метод"]
            )
            self._csv_file.flush()

    def done(self, key: str) -> bool:
        with self._lock:
            return key in self._done

    def mark(self, key: str) -> None:
        with self._lock:
            if key in self._done:
                return
            self._done.add(key)
            with open(self._done_file, "a", encoding="utf-8") as fh:
                fh.write(key + "\n")

    def save(self, serial: str, ip: str, login: str, password: str, model: str,
             channels: int, method: str) -> None:
        with self._lock:
            self._csv.writerow([serial, ip, login, password, model, channels, method])
            self._csv_file.flush()

    def snap_path(self, serial: str, login: str, password: str, model: str,
                  channel: int) -> str:
        name = "%s_%s_%s_%s_%d.jpg" % (
            _safe(serial), _safe(login), _safe(password), _safe(model), channel
        )
        return os.path.join(self.snaps, name)

    def save_snap(self, *args) -> str:
        serial, login, password, model, channel, data = args
        path = self.snap_path(serial, login, password, model, channel)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def close(self) -> None:
        try:
            self._csv_file.close()
        except Exception:
            pass
