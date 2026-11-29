MAX_SUFFIX = 1 << 20

def read_text(path: str) -> str:
    raw = open(path, "rb").read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace")
    return raw.decode("utf-8", "replace")

def load_prefixes(path: str) -> list[str]:
    out, seen = [], set()
    for raw in read_text(path).split("\n"):
        line = raw.strip().strip("\r\x00 ")
        if len(line) < 10 or line.startswith("#"):
            continue
        prefix = line[:10].upper()
        if prefix in seen:
            continue
        seen.add(prefix)
        out.append(prefix)
    return out

def expand(prefix: str, limit: int | None = None):
    stop = MAX_SUFFIX if limit is None else min(limit, MAX_SUFFIX)
    for index in range(stop):
        yield prefix + "%05X" % index

def task_from_file(path: str):
    exact, prefixes = [], []
    for raw in read_text(path).split("\n"):
        line = raw.strip().strip("\r\x00 ")
        if not line or line.startswith("#"):
            continue
        if len(line) >= 18:
            exact.append(line.upper())
        elif len(line) >= 10:
            prefixes.append(line[:10].upper())
    return exact, prefixes
