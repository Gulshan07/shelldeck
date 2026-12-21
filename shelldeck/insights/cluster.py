"""Group repeated log events into templates with counts.

ponytail: masks variable tokens (numbers, ids, hex) with a regex and groups by the
first line. Drain3 learns templates instead; switch to it if real logs group badly."""
import re

_RANK = {"ERROR": 3, "WARN": 2, "INFO": 1, "DEBUG": 0}
_VAR = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"   # uuid
                  r"|0x[0-9a-f]+|\b[0-9a-f]*[0-9][0-9a-f]*[a-f][0-9a-f]*\b"         # hex
                  r"|\d+", re.I)


_TAG = re.compile(r"\[[A-Z][\w-]*: [^\]]*\]")             # [TRACE-ID: ...]: per-request ids


def template(message: str) -> str:
    return _VAR.sub("<*>", _TAG.sub("[<*>]", message.split("\n", 1)[0]))[:300]


def group(events: list, min_level: str = "WARN") -> list:
    """[{template, level, count, first, last, sources, sample}], most frequent first."""
    floor, out = _RANK[min_level], {}
    for e in events:
        if _RANK.get(e["level"], 1) < floor:
            continue
        t = template(e["message"])
        g = out.setdefault(t, {"template": t, "level": e["level"], "count": 0, "first": e["ts"],
                               "last": e["ts"], "sources": [], "sample": e["message"]})
        g["count"] += 1
        if e["ts"] is not None:
            g["first"] = e["ts"] if g["first"] is None else min(g["first"], e["ts"])
            g["last"] = e["ts"] if g["last"] is None else max(g["last"], e["ts"])
        if e["source"] not in g["sources"]:
            g["sources"].append(e["source"])
    return sorted(out.values(), key=lambda g: (-g["count"], -_RANK[g["level"]]))
