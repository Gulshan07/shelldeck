"""Mask secrets and obvious personal data in log text. parse.py runs every message
through redact(), so nothing downstream (storage, screen, model) sees the raw text.

ponytail: regexes catch credentials and structured identifiers only. Names, addresses
and diagnoses in free text pass through; that needs an allowlist of what to keep, not
a blocklist, and is the upgrade if logs carry them."""
import re

M = "***"
_KEYWORDS = r"password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth"

# (pattern, replacement, hints): a rule runs only if one of its hints occurs in the
# lowercased text, which skips most rules on most lines (4x faster on real logs).
_RULES = [
    # whole private-key blocks
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[private key]", ("private key",)),
    # Authorization: Bearer x / Basic x
    (re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.I), r"\1 " + M, ("bearer", "basic")),
    # JWTs anywhere
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"), M, ("eyj",)),
    # "password": "x"  (JSON)
    (re.compile(rf'("(?:{_KEYWORDS})"\s*:\s*")[^"]*(")', re.I), r"\1" + M + r"\2", ('":',)),
    # password=x, token: x
    (re.compile(rf"\b((?:{_KEYWORDS})\s*[=:]\s*)[^\s,;&\"']+", re.I), r"\1" + M,
     ("pass", "pwd", "secret", "token", "key", "auth")),
    # scheme://user:pass@host
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1" + M + "@", ("://",)),
    # AWS access key ids
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), M, ("akia", "asia")),
    # e-mail: keep the domain, it helps debugging
    (re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"), M + r"@\1", ("@",)),
    # Indian PAN, Aadhaar (12 digits, optionally 4-4-4), mobile numbers: no cheap hint,
    # so one combined pass
    (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
                r"|\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b"
                r"|(?<![\d.])(?:\+?91[ -]?)?[6-9][0-9]{9}\b"), M, None),
]


def redact(text: str) -> str:
    low = text.lower()
    for rx, repl, hints in _RULES:
        if hints is None or any(h in low for h in hints):
            text = rx.sub(repl, text)
    return text
