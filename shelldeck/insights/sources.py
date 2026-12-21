"""Fetch logs over SSH as the read-only `shelldeck-logs` user.

Uses only its own key (~/.shelldeck/logs_key), never the vault, the SSH agent or
~/.ssh/config. The server runs deploy/shelldeck-logs.sh as a forced command, so
these requests are the only things this key can do; they are checked here as
well, so a bad argument fails fast with a clear message."""
import re

import asyncssh

from .. import store

USER = "shelldeck-logs"
WRAPPER = "/usr/local/lib/shelldeck-logs/shelldeck-logs.sh"
MAX_SPAN = 2 * 86400
MAX_LINES = 20000
_NAME = re.compile(r"^[A-Za-z0-9@._-]{1,64}$")


class SourceError(Exception):
    pass


def _key_path():
    return store.HOME / "logs_key"


def public_key() -> str:
    """The log key's public half, generating the key on first use."""
    path = _key_path()
    if not path.exists():
        key = asyncssh.generate_private_key("ssh-ed25519", comment="shelldeck-logs")
        store.write_private(path, key.export_private_key())
    return asyncssh.read_private_key(str(path)).export_public_key().decode().strip()


def authorized_keys_line() -> str:
    """What goes in ~shelldeck-logs/.ssh/authorized_keys on each server."""
    return f'restrict,command="{WRAPPER}" {public_key()}'


async def connect(host: str, port: int = 22, tunnel=None):
    """Host keys must already be pinned (connect once in Shelldeck first): no prompt here."""
    public_key()
    store.KNOWN_HOSTS.touch(mode=0o600, exist_ok=True)
    try:
        return await asyncssh.connect(
            host, port=port, username=USER, tunnel=tunnel,
            client_keys=[str(_key_path())], agent_path=None, config=[],
            preferred_auth="publickey", known_hosts=str(store.KNOWN_HOSTS),
            compression_algs=["zlib@openssh.com", "zlib"])   # log text: 3x faster over a VPN
    except asyncssh.HostKeyNotVerifiable:
        raise SourceError(f"{host}:{port} has no pinned host key. Open a normal Shelldeck "
                          "session to it once and accept the key, then try again.")
    except asyncssh.PermissionDenied:
        raise SourceError(f"{host}:{port} refused the log key. Is {USER} set up there? "
                          "See deploy/README.md.")


async def _run(client, *words) -> str:
    r = await client.run(" ".join(str(w) for w in words), check=False)
    if r.exit_status != 0:
        raise SourceError((r.stderr or "").strip() or f"exit status {r.exit_status}")
    return r.stdout


async def list_sources(client) -> dict:
    """{"tz": "+0530", "units": [...], "files": [...]}"""
    out = {"tz": "+0000", "units": [], "files": []}
    for line in (await _run(client, "list")).splitlines():
        kind, _, value = line.partition(" ")
        if kind == "tz":
            out["tz"] = value
        elif kind in ("unit", "file"):
            out[kind + "s"].append(value)
    return out


async def journal(client, unit: str, since: int, until: int) -> str:
    if not _NAME.match(unit):
        raise SourceError(f"bad unit name: {unit!r}")
    since, until = int(since), int(until)
    if not 0 < until - since <= MAX_SPAN:
        raise SourceError("the window must be positive and at most 2 days")
    newest_first = await _run(client, "journal", unit, since, until)
    return "\n".join(reversed(newest_first.splitlines()))


async def file(client, name: str, lines: int = 5000, age: int = 0) -> str:
    if not _NAME.match(name):
        raise SourceError(f"bad file name: {name!r}")
    if not (1 <= int(lines) <= MAX_LINES and int(age) in (0, 1, 2)):
        raise SourceError(f"lines must be 1-{MAX_LINES} and age 0-2")
    return await _run(client, "file", name, int(lines), int(age))
