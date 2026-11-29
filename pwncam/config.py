import os
import time

APP_NAME = "pwncam"
VERSION = "0.2"

MAIN_SERVER = ("www.easy4ipcloud.com", 8800)
CLOUD_USER = "cba1b29e32cb17aa46b8ff9e73c7f40b"
CLOUD_KEY = "996103384cdf19179e19243e959bbf8b"

UDP_BUF = 1 << 16
SEGMENT = 1280
CONNECT_TIMEOUT = 6.0
PTCP_SYN_TIMEOUT = 6.0
BIND_TIMEOUT = 10.0
READ_IDLE = 60.0

TYPE1_CREDS = [
    ("admin", "admin"),
    ("admin", "admin123"),
    ("admin", "123456"),
    ("admin", "password"),
    ("admin", "tlJwpbo6"),
    ("admin", "admin777"),
    ("admin", "dahua"),
    ("admin", "asdf1234"),
    ("admin", "abc12345"),
    ("admin", "12345admin"),
    ("admin", "Admin123"),
    ("admin", "adminadmin"),
    ("admin", "7ujMko0admin"),
    ("admin", "12345678"),
    ("admin", "A767626@@"),
    ("admin", "HT2502HJ1402"),
    ("admin", "888888"),
    ("888888", "888888"),
    ("666666", "666666"),
    ("666666", "888888"),
    ("111111", "111111"),
    ("default", "tluafed"),
    ("disabled", "p455v0rT"),
    ("user", "user"),
]

LOCK_COOLDOWN = 2.5
BRUTE_COOLDOWN = 0.35
TRASH_PCT = 8.0

def out_dir(base: str = "results") -> str:
    return "%s_%s" % (base, time.strftime("%d-%m-%Y_%H-%M-%S"))

def ensure_dirs(path: str) -> str:
    os.makedirs(os.path.join(path, "snapshots"), exist_ok=True)
    return path
