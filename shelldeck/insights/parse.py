"""Turn journald JSON and plain log files (Tomcat, Spring/Logback) into one event shape:
    {"ts": epoch seconds or None, "level": ERROR|WARN|INFO|DEBUG, "source": str, "message": str}
Every message is redacted here, so no caller ever holds the raw text."""
import json
import re
from datetime import datetime

from .redact import redact

MAX_MESSAGE = 4000                       # a stack trace keeps its head, not 400 frames

_PRIORITY = {0: "ERROR", 1: "ERROR", 2: "ERROR", 3: "ERROR", 4: "WARN", 5: "INFO", 6: "INFO", 7: "DEBUG"}
_WORD = {"SEVERE": "ERROR", "CRITICAL": "ERROR", "FATAL": "ERROR", "ERROR": "ERROR",
         "WARNING": "WARN", "WARN": "WARN", "INFO": "INFO", "CONFIG": "INFO",
         "DEBUG": "DEBUG", "TRACE": "DEBUG", "FINE": "DEBUG", "FINER": "DEBUG", "FINEST": "DEBUG"}
_LEVEL = re.compile(r"\b(" + "|".join(_WORD) + r")\b")
# Tomcat's OneLineFormatter: 20-Dec-2026 03:12:45.123 SEVERE [thread] class.method message
_TOMCAT = re.compile(r"^(\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}\.\d{3}) ([A-Z]+) (.*)$")
# Spring Boot / Logback: [2026-12-21 13:05:17.547] [TRACE-ID: x] [thread] WARN  logger - message
_SPRING = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\] (.*?)\b(ERROR|WARN|INFO|DEBUG|TRACE) +(.*)$")
# Lines that belong to the event above them: stack frames, causes, Python tracebacks.
_CONT = re.compile(r"^(\s|at |Caused by:|\.\.\. \d+ more|Traceback |[\w.]+(Error|Exception)\b)")


def _level(msg: str, default: str) -> str:
    m = _LEVEL.search(msg[:80])
    return _WORD[m.group(1)] if m else default


def _clean(msg: str) -> str:
    # Cut before masking (whole request bodies get logged), with slack so a secret
    # crossing the cut is still matched whole, then cut to size.
    return redact(msg[:2 * MAX_MESSAGE])[:MAX_MESSAGE]


def _add(events, ts, level, source, msg):
    """Append an event, or fold a continuation line into the previous one."""
    if events and _CONT.match(msg) and (ts is None or events[-1]["ts"] is None
                                         or ts - events[-1]["ts"] < 2):
        prev = events[-1]
        if len(prev["message"]) < MAX_MESSAGE:
            prev["message"] = (prev["message"] + "\n" + _clean(msg))[:MAX_MESSAGE]
        return
    events.append({"ts": ts, "level": level, "source": source, "message": _clean(msg)})


def journal(text: str, source: str) -> list:
    """journalctl --output=json, one object per line."""
    events = []
    for line in text.splitlines():
        try:
            rec = json.loads(line)
            ts = int(rec["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError):
            continue
        msg = rec.get("MESSAGE", "")
        if isinstance(msg, list):                     # non-UTF-8 messages arrive as byte lists
            msg = bytes(b & 0xFF for b in msg).decode("utf-8", "replace")
        prio = _PRIORITY.get(int(rec.get("PRIORITY", 6)), "INFO")
        # gunicorn/Django write everything at priority 6; the level word in the text is truer
        _add(events, ts, _level(str(msg), prio), source, str(msg))
    return events


def lines(text: str, source: str, tz: str = "+0000") -> list:
    """A plain log file. tz is the server's UTC offset (`tz` from the wrapper's list)."""
    events = []
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _TOMCAT.match(line)
        s = None if m else _SPRING.match(line)
        if m:
            ts = datetime.strptime(f"{m.group(1)} {tz}", "%d-%b-%Y %H:%M:%S.%f %z").timestamp()
            _add(events, ts, _WORD.get(m.group(2), "INFO"), source, f"{m.group(2)} {m.group(3)}")
        elif s:
            ts = datetime.strptime(f"{s.group(1)} {tz}", "%Y-%m-%d %H:%M:%S.%f %z").timestamp()
            _add(events, ts, _WORD[s.group(3)], source, f"{s.group(2)}{s.group(3)} {s.group(4)}")
        else:
            _add(events, None, _level(line, "INFO"), source, line)
    return events


def within(events: list, since: float, until: float) -> list:
    """Events inside [since, until). Undated lines (a file with no timestamps) are kept."""
    return [e for e in events if e["ts"] is None or since <= e["ts"] < until]
