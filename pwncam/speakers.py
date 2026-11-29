import re
from pathlib import Path

from . import prefix, ui

_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SOUND_RE = re.compile(r"-(?:Sound-?Mic|Sound|Mic|Audio)$", re.IGNORECASE)

_DB_LINES = (
    "kw100w|no|yes",
    "ipc-c15|no|yes",
    "ipc-c35|no|yes",
    "ipc-c10|no|yes",
    "ipc-c35p|no|yes",
    "ipc-k35p|no|yes",
    "ipc-k35sp|no|yes",
    "ipc-k15p|no|yes",
    "ipc-k15sp|no|yes",
    "ipc-k25p|no|yes",
    "ipc-k25sp|no|yes",
    "ipc-k35ap|no|yes",
    "ipc-k45p|no|yes",
    "ipc-k45sp|no|yes",
    "ipc-k55p|no|yes",
    "ipc-k55sp|no|yes",
    "ipc-k65p|no|yes",
    "ipc-k65sp|no|yes",
    "vto2000a|no|yes",
    "vto2000a-2|no|yes",
    "vto2000a-s|no|yes",
    "vto2000a-2-s|no|yes",
    "vto2003f|no|yes",
    "vto2023s|no|yes",
    "vto2202f-p|no|yes",
    "vto2202f-p-s2|no|yes",
    "vto2202f-p-s3|no|yes",
    "vto2101e-p-s2|no|yes",
    "vto2111d-p-s1|no|yes",
    "vto2111d-p-s2|no|yes",
    "vto2211g-wp|no|yes",
    "vto2211g-w|no|yes",
    "vto3211d-p-s1|no|yes",
    "vto3211d-p-s2|no|yes",
    "vto3211d-p-s4|no|yes",
    "vto3311q-wp|no|yes",
    "vto4202f-p|no|yes",
    "vto4202f-mk|no|yes",
    "vto4202f-mb1|no|yes",
    "vto4202f-mb2|no|yes",
    "vto4202f-mb5|no|yes",
    "vto4202f-mr|no|yes",
    "vto4202f-ms|no|yes",
    "vto4202f-mf|no|yes",
    "vto4202f-ml|no|yes",
    "vto4202f-ma|no|yes",
    "vto6000a|no|yes",
    "vto6110b|no|yes",
    "vto6110bw|no|yes",
    "vto6210b|no|yes",
    "vto6000c|no|yes",
    "vto6000cm|no|yes",
    "vto6100c|no|yes",
    "vto6441f|no|yes",
    "vto6421f|no|yes",
    "vto9531d|no|yes",
    "vto9541d|no|yes",
    "vto1210c-x|no|yes",
    "vto1210c-x-s|no|yes",
    "vto1210b-x|no|yes",
    "dhi-vto2000a|no|yes",
    "dhi-vto2000a-b|no|yes",
    "dhi-vto2003f|no|yes",
    "dhi-vto2023s|no|yes",
    "dhi-vto2101e-p-s2|no|yes",
    "dhi-vto2111d-p-s2|no|yes",
    "dhi-vto2202f-p-s3|no|yes",
    "dhi-vto2211g-wp|no|yes",
    "dhi-vto3211d-p-s1|no|yes",
    "dhi-vto3311q-wp|no|yes",
    "dhi-vto4202f-p|no|yes",
    "dhi-vto6531h|no|yes",
    "ipc-k15|no|yes",
    "ipc-k35|no|yes",
    "ipc-k35a|no|yes",
    "ipc-k200|no|yes",
    "ipc-k200w|no|yes",
    "ipc-k35p|no|yes",
    "ipc-kw100|no|yes",
    "ipc-kw100a|no|yes",
    "ipc-kw100w|no|yes",
    "ipc-kw100w-v2-0280b|no|yes",
    "ipc-a35p|no|yes",
    "ipc-a25p|no|yes",
    "ipc-a15p|no|yes",
    "ipc-a45p|no|yes",
    "ipc-a55p|no|yes",
    "ipc-a65p|no|yes",
    "ipc-k200a|no|yes",
    "dh-ipc-k35p|no|yes",
    "ipc-hdbw4221f-as|no|yes",
    "ipc-kw12w-ce|no|yes",
    "ipc-k42ap|no|yes",
    "dh-ipc-c3ap-0280b|no|yes",
    "dh-ipc-c5ap-0280b|no|yes",
    "dh-ipc-c2kp-p-0280b|no|yes",
    "dh-ipc-c2kp-p-0360b|no|yes",
    "dh-ipc-c4kp-p-0280b|no|yes",
    "dh-ipc-c4kp-p-0360b|no|yes",
    "ipc-k85|no|yes",
    "ipc-k70|no|yes",
    "ipc-k52|no|yes",
    "ipc-k45|no|yes",
    "ipc-k35|no|yes",
    "ipc-k45a|no|yes",
    "ipc-k55a|no|yes",
    "ipc-k85a|no|yes",
    "ipc-a26|no|yes",
    "ipc-a36|no|yes",
    "ipc-a46|no|yes",
    "ipc-a56|no|yes",
    "ipc-a66|no|yes",
    "ipc-k22p|no|yes",
    "ipc-k42p|no|yes",
    "ipc-k22ap|no|yes",
    "ipc-c22cp|no|yes",
    "dh-ipc-a15p|no|yes",
    "dh-ipc-a26p|no|yes",
    "dh-ipc-a46p|no|yes",
    "dh-ipc-aw12wp|no|yes",
    "dh-ipc-c46p|no|yes",
    "dh-ipc-k200ap|no|yes",
    "dh-ipc-k15p|no|yes",
    "dh-ipc-k15ap|no|yes",
    "dh-ipc-k22ap|no|yes",
    "dh-ipc-k22p|no|yes",
    "dh-ipc-k26p|no|yes",
    "dh-ipc-k35ap|no|yes",
    "dh-ipc-k42ap|no|yes",
    "dh-ipc-k42p|no|yes",
    "dh-ipc-k46p|no|yes",
    "dh-ipc-kw100wp-v2|no|yes",
    "dh-ipc-kw12wp|no|yes",
    "ez-ip ez-ipc-c1b20p-poe|no|yes",
    "ez-ip ez-ipc-c1b20p-w|no|yes",
    "ez-ip ez-ipc-c1b40p-poe|no|yes",
    "ez-ip ez-ipc-c1b40p-w|no|yes",
    "dh-ipc-k100ap|no|yes",
    "dh-ipc-k100wp|no|yes",
    "dh-ipc-k15p-lte|no|yes",
    "dh-ipc-k15p-lte-hw821|no|yes",
    "dh-ipc-k15s|no|yes",
    "dh-ipc-k200wp|no|yes",
    "dh-ipc-k35p-lte|no|yes",
    "dh-ipc-k35p-lte-hw821|no|yes",
    "dh-ipc-k35s|no|yes",
    "dh-ipc-k86p|no|yes",
    "dh-ipc-kw100ap-v2|no|yes",
    "dh-ipc-kw10p|no|yes",
    "dh-ipc-kw10wp|no|yes",
    "dh-ipc-kw12p|no|yes",
)

def load_db() -> dict[str, dict[str, bool]]:
    db: dict[str, dict[str, bool]] = {}
    for raw in _DB_LINES:
        parts = raw.split("|")
        if len(parts) < 3:
            continue
        model = parts[0].strip().lower()
        if model:
            db[model] = {
                "ptz": parts[1].strip().lower() == "yes",
                "speaker": parts[2].strip().lower() == "yes",
            }
    return db

def features(model: str, db: dict[str, dict[str, bool]]) -> dict[str, bool]:
    key = model.lower().strip()
    if not key:
        return {"ptz": False, "speaker": False}
    if key in db:
        return db[key]

    best = None
    for pattern, feats in db.items():
        if "*" in pattern:
            stem = pattern.replace("*", "")
            if stem and key.startswith(stem):
                if best is None or len(stem) > best[0]:
                    best = (len(stem), feats)
    if best:
        return best[1]

    for pattern, feats in db.items():
        if "*" not in pattern and len(pattern) >= 3:
            if pattern in key or key in pattern:
                return feats
    return {"ptz": False, "speaker": False}

def _parse_line(line: str, own_format: bool | None) -> dict | None:
    parts = [p.strip() for p in line.replace(";", ",").split(",")]
    if len(parts) < 5:
        return None
    if own_format is None:
        own_format = not parts[1].isdigit()
    if own_format:
        serial, ip = parts[0], parts[1]
        login, password = parts[2], parts[3]
        model = parts[4]
        port = parts[6].partition(":")[2] if len(parts) > 6 else ""
    else:
        serial, ip, port = "", parts[0], parts[1]
        login, password = parts[2], parts[3]
        model = parts[5] if len(parts) > 5 else ""
    sound = bool(_SOUND_RE.search(model))
    return {
        "serial": serial,
        "ip": ip if _IP_RE.match(ip) else "",
        "port": port if port.isdigit() else "37777",
        "login": login,
        "password": password,
        "model": _SOUND_RE.sub("", model) or "unknown",
        "sound": sound,
        "source": "",
    }

def _read_file(path: str) -> list[dict]:
    try:
        text = prefix.read_text(path)
    except OSError as exc:
        ui.warn("%s не прочитан: %s" % (path, exc))
        return []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return []
    head = lines[0].lower()
    if "серийник" in head or "логин" in head:
        own_format: bool | None = True
        lines = lines[1:]
    elif head.startswith(("ip,", "ip;")) or "password" in head:
        own_format = False
        lines = lines[1:]
    else:
        own_format = None

    out = []
    for line in lines:
        cam = _parse_line(line, own_format)
        if cam is None:
            continue
        if own_format is None:
            own_format = bool(cam["serial"])
        cam["source"] = Path(path).name
        out.append(cam)
    return out

def load_cameras(path: str) -> list[dict]:
    target = Path(path)
    files = sorted(target.rglob("*.csv")) if target.is_dir() else [target]

    cameras: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for file in files:
        for cam in _read_file(str(file)):
            key = (cam["ip"], cam["login"], cam["serial"])
            if key in seen:
                continue
            seen.add(key)
            cameras.append(cam)
    return cameras

def run(cameras: list[dict], db: dict[str, dict[str, bool]]) -> list[dict]:
    total = len(cameras)
    results: list[dict] = []
    for index, cam in enumerate(cameras, 1):
        feats = features(cam["model"], db)
        ui.progress("[%d/%d] %s" % (index, total, cam["ip"] or cam["serial"] or "?"))
        results.append(dict(cam, ptz=feats["ptz"],
                            speaker=feats["speaker"] or cam["sound"]))
    ui.progress("")
    return results

def report(results: list[dict]) -> list[dict]:
    speakers = [r for r in results if r["speaker"]]
    ptz = [r for r in results if r["ptz"]]

    ui.say()
    ui.ok("камеры с динамиками (%d)" % len(speakers))
    for index, cam in enumerate(speakers, 1):
        marks = []
        if cam["ptz"]:
            marks.append("PTZ")
        if cam["sound"]:
            marks.append("метка asleep")
        title = "%s:%s" % (cam["ip"], cam["port"]) if cam["ip"] else (cam["serial"] or "без ip")
        ui.say()
        ui.say("  [%d] %s" % (index, title))
        ui.step("логин: %s | пароль: %s" % (cam["login"], cam["password"]))
        ui.step("модель: %s%s" % (cam["model"], " | " + ", ".join(marks) if marks else ""))
        if cam["serial"] and cam["ip"]:
            ui.step("серийник: %s" % cam["serial"])

    ui.say()
    ui.say("— итог —")
    ui.step("с динамиками: %d" % len(speakers))
    ui.step("с PTZ: %d" % len(ptz))
    ui.step("всего проверено: %d" % len(results))
    return speakers
