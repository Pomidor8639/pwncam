import os
import sys
import time

LIGHT_CYAN = "\033[96m"
DIM = "\033[2m"
RESET = "\033[0m"

def _enable_vt() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        k = ctypes.windll.kernel32
        k.SetConsoleMode(k.GetStdHandle(-11), 7)
    except Exception:
        pass

_enable_vt()

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

def _p(text: str = "") -> None:
    sys.stdout.write(LIGHT_CYAN + text + RESET + "\n")
    sys.stdout.flush()

def say(text: str = "") -> None:
    _p(text)

def step(text: str) -> None:
    _p("  " + text)

def ok(text: str) -> None:
    _p("[+] " + text)

def warn(text: str) -> None:
    _p("[!] " + text)

def err(text: str) -> None:
    _p("[-] " + text)

_status = {"text": ""}

def status(text: str) -> None:
    _status["text"] = text

def status_text() -> str:
    return _status["text"]

def progress(text: str) -> None:
    sys.stdout.write("\r" + LIGHT_CYAN + text + RESET + "  ")
    sys.stdout.flush()

def ask(prompt: str, default: str = "") -> str:
    tail = " [%s]" % default if default else ""
    sys.stdout.write(LIGHT_CYAN + prompt + tail + ": " + RESET)
    sys.stdout.flush()
    value = input()
    return value.strip() or default

def ask_int(prompt: str, default: int) -> int:
    raw = ask(prompt, str(default))
    try:
        return int(raw)
    except ValueError:
        return default

def ask_bool(prompt: str, default: bool = False) -> bool:
    raw = ask(prompt + " (д/н)", "д" if default else "н").lower()
    return raw.startswith("д") or raw.startswith("y")

def press_enter(prompt: str) -> bool:
    raw = ask(prompt + " (Enter — да, н — нет)")
    return not raw.lower().startswith("н")

def ask_path(prompt: str, must_exist: bool = True) -> str:
    for _ in range(5):
        raw = ask(prompt)
        if not raw:
            return ""
        if os.path.exists(raw) or not must_exist:
            return raw
        err("нет такого файла: " + raw)
    return ""

def wait_threads(threads, stop=None, note=None) -> None:
    while True:
        alive = sum(1 for t in threads if t.is_alive())
        if not alive:
            progress("")
            return
        if stop is not None and stop.is_set():
            progress("")
            return
        text = _status["text"]
        if note is not None:
            note(alive, text)
        elif text:
            progress(text)
        time.sleep(0.4)

class Menu:
    def __init__(self, title: str, items: list[tuple[str, str]]) -> None:
        self.title = title
        self.items = items

    def show(self) -> str:
        _p()
        _p(self.title)
        for key, label in self.items:
            _p("  %s) %s" % (key, label))
        _p()
        return ask("выбор", self.items[0][0])
