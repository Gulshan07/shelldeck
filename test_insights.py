"""Ask v1, milestone M1: the server-side wrapper, fetching over real SSH, parsing,
redaction and grouping. Run: .venv/bin/python test_insights.py"""
import json, os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.abspath(__file__))
os.environ["SHELLDECK_HOME"] = tempfile.mkdtemp()

# --- a scratch install of the wrapper, with fake journalctl -----------------
INSTALL = tempfile.mkdtemp()
LOGDIR = os.path.join(INSTALL, "logs")
FAKEBIN = os.path.join(INSTALL, "bin")
os.makedirs(LOGDIR); os.makedirs(FAKEBIN)
WRAPPER = os.path.join(INSTALL, "shelldeck-logs.sh")
shutil.copy(os.path.join(ROOT, "deploy", "shelldeck-logs.sh"), WRAPPER)
with open(os.path.join(INSTALL, "shelldeck-logs.conf"), "w") as f:
    f.write(f"UNITS=(tomcat gunicorn)\n"
            f"FILES=([catalina]='{LOGDIR}/catalina.out' [daily]='{LOGDIR}/catalina.*.log')\n")
with open(os.path.join(FAKEBIN, "journalctl"), "w") as f:   # prints the argv it got
    f.write("#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n")
os.chmod(os.path.join(FAKEBIN, "journalctl"), 0o755)
with open(f"{LOGDIR}/catalina.out", "w") as f:
    f.write("".join(f"line {i}\n" for i in range(50)))
for age, day in enumerate(("20", "19", "18", "17")):              # newest first
    p = f"{LOGDIR}/catalina.2026-12-{day}.log"
    with open(p, "w") as f:
        f.write(f"day {day}\n")
    os.utime(p, (time.time() - age * 86400,) * 2)
PWNED = os.path.join(INSTALL, "pwned")


def wrap(request):
    """Run the wrapper the way sshd runs a forced command."""
    env = {"PATH": FAKEBIN + ":/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": request}
    r = subprocess.run(["bash", WRAPPER], env=env, capture_output=True, text=True, timeout=10)
    return r.returncode, r.stdout, r.stderr


def test_wrapper_allows_the_three_requests():
    now = int(time.time())
    code, out, err = wrap("list")
    assert code == 0 and out.split("\n")[1:3] == ["unit tomcat", "unit gunicorn"], (code, out, err)
    assert out.startswith("tz +") or out.startswith("tz -"), out
    assert "file catalina" in out and "file daily" in out

    code, out, err = wrap(f"journal tomcat {now - 3600} {now}")
    assert code == 0, err
    argv = json.loads(out)
    assert argv[:3] == ["--unit=tomcat", f"--since=@{now - 3600}", f"--until=@{now}"], argv
    assert "--output=json" in argv and "--reverse" in argv

    # more than the cap: head stops journalctl with SIGPIPE, which is not a failure
    with open(os.path.join(FAKEBIN, "journalctl"), "w") as f:
        f.write("#!/bin/sh\nseq 1 100000\n")
    code, out, err = wrap(f"journal tomcat {now - 3600} {now}")
    assert code == 0 and out.count("\n") == 20000 and out.startswith("1\n"), (code, len(out), err)
    with open(os.path.join(FAKEBIN, "journalctl"), "w") as f:   # a real failure still fails
        f.write("#!/bin/sh\necho 'No journal files were opened' >&2\nexit 1\n")
    code, out, err = wrap(f"journal tomcat {now - 3600} {now}")
    assert code == 1 and "No journal files" in err, (code, err)

    code, out, _ = wrap("file catalina 3")
    assert code == 0 and out == "line 47\nline 48\nline 49\n", out
    with open(f"{LOGDIR}/catalina.out", "a") as f:             # a logged request body
        f.write("x" * 20000 + "\nafter\n")
    code, out, _ = wrap("file catalina 2")
    assert code == 0 and out == "x" * 8000 + "\nafter\n", (code, len(out))
    with open(f"{LOGDIR}/catalina.out", "w") as f:
        f.write("".join(f"line {i}\n" for i in range(50)))
    assert wrap("file daily 5")[1] == "day 20\n"
    assert wrap("file daily 5 2")[1] == "day 18\n", "AGE 2 is the third-newest file"


def test_wrapper_refuses_everything_else():
    now = int(time.time())
    attacks = [
        "", "id", "journal", "list extra",
        f"journal tomcat;touch {PWNED} {now - 60} {now}",
        f"journal $(touch {PWNED}) {now - 60} {now}",
        f"journal `touch {PWNED}` {now - 60} {now}",
        f"journal tomcat {now - 60} {now} && touch {PWNED}",
        f"journal tomcat {now - 60} {now}\ntouch {PWNED}",
        f"journal sshd {now - 60} {now}",                       # not on the list
        f"journal tomcat {now - 3 * 86400} {now}",              # longer than 2 days
        f"journal tomcat {now - 9 * 86400} {now - 8 * 86400 - 3600}",  # too far back
        f"journal tomcat {now} {now - 60}",                     # backwards
        f"journal tomcat {now - 60} {now} --file=/etc/shadow",
        "journal tomcat -1 5",
        "file ../../etc/passwd 10", "file /etc/passwd 10", "file shadow 10",
        "file catalina 0", "file catalina 20001", "file catalina 10 3",
        "file catalina 10 0 extra", "file catalina *", "file 'catalina' 10",
        "file catalina 1e3", "file daily 5 3", "file daily 5 -1",
    ]
    for req in attacks:
        code, out, err = wrap(req)
        assert code == 2 and out == "" and "denied" in err, f"accepted {req!r}: {code} {out!r} {err!r}"
    assert not os.path.exists(PWNED), "a request ran a command!"



def test_redact_masks_secrets_and_obvious_pii():
    from shelldeck.insights.redact import redact
    cases = {
        "login failed password=hunter2 for user bob": "hunter2",
        'cfg {"password": "s3cret!", "db": "shop"}': "s3cret!",
        "jdbc:mysql://app:Pa55word@10.0.0.5:3306/shop": "Pa55word",
        "Authorization: Bearer abc.def-123_XYZ": "abc.def-123_XYZ",
        "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_nature-1 ok": "eyJhbGciOiJIUzI1NiJ9",
        "aws AKIAIOSFODNN7EXAMPLE used": "AKIAIOSFODNN7EXAMPLE",
        "api_key: 9f8e7d6c5b4a": "9f8e7d6c5b4a",
        "mail sent to priya.sharma@example.com": "priya.sharma",
        "member mobile 9876543210 updated": "9876543210",
        "aadhaar 2345 6789 0123 linked": "2345 6789 0123",
        "PAN ABCDE1234F verified": "ABCDE1234F",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY-----": "b3BlbnNzaA",
    }
    for text, secret in cases.items():
        out = redact(text)
        assert secret not in out, f"{secret!r} survived: {out!r}"
    # ordinary log text keeps its meaning
    keep = "HikariPool-1 - Connection is not available, request timed out after 30000ms. pid 4123 port 8080"
    assert redact(keep) == keep, redact(keep)
    assert "shop" in redact('cfg {"password": "s3cret!", "db": "shop"}')


def test_parse_journal_tomcat_and_stack_traces():
    from shelldeck.insights import parse
    j = "\n".join(json.dumps(x) for x in [
        {"__REALTIME_TIMESTAMP": "1766200365000000", "PRIORITY": "6", "_SYSTEMD_UNIT": "gunicorn.service",
         "MESSAGE": "ERROR 2025-12-20 03:12:45,123 django.request Internal Server Error: /api/orders/42/"},
        {"__REALTIME_TIMESTAMP": "1766200365100000", "PRIORITY": "6", "_SYSTEMD_UNIT": "gunicorn.service",
         "MESSAGE": "Traceback (most recent call last):"},
        {"__REALTIME_TIMESTAMP": "1766200365100000", "PRIORITY": "6", "_SYSTEMD_UNIT": "gunicorn.service",
         "MESSAGE": "  File \"/srv/app/views.py\", line 10, in get"},
        {"__REALTIME_TIMESTAMP": "1766200366000000", "PRIORITY": "3", "_SYSTEMD_UNIT": "tomcat.service",
         "MESSAGE": [104, 105, 32, 0xff]},                       # journald sends binary as a byte list
        {"__REALTIME_TIMESTAMP": "1766200367000000", "PRIORITY": "6", "_SYSTEMD_UNIT": "gunicorn.service",
         "MESSAGE": "db password=hunter2 rejected"},
    ])
    ev = parse.journal(j + "\nnot json\n", "app1/gunicorn")
    assert len(ev) == 3, [e["message"] for e in ev]
    assert ev[0]["level"] == "ERROR" and ev[0]["ts"] == 1766200365.0 and ev[0]["source"] == "app1/gunicorn"
    assert "Traceback" in ev[0]["message"] and "views.py" in ev[0]["message"], "traceback joins its error"
    assert ev[1]["level"] == "ERROR" and ev[1]["message"].startswith("hi "), ev[1]
    assert "hunter2" not in ev[2]["message"], "parse must redact"

    tomcat = ("20-Dec-2025 03:12:45.123 SEVERE [http-nio-8080-exec-7] o.a.c.c.StandardWrapperValve.invoke boom\n"
              "\tjava.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available\n"
              "\t\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)\n"
              "Caused by: java.net.SocketTimeoutException: Read timed out\n"
              "20-Dec-2025 03:13:00.000 WARNING [main] o.a.t.u.n.NioEndpoint.bind retry\n"
              "20-Dec-2025 03:14:00.000 INFO [main] o.a.c.s.Catalina.start Server startup in [4123] ms\n")
    ev = parse.lines(tomcat, "app1/catalina", tz="+0530")
    assert [e["level"] for e in ev] == ["ERROR", "WARN", "INFO"], ev
    assert "Caused by" in ev[0]["message"] and "HikariPool.java" in ev[0]["message"]
    # 03:12:45.123 IST is 21:42:45.123 UTC the day before
    assert ev[0]["ts"] == 1766180565.123, ev[0]["ts"]
    assert [e["ts"] for e in parse.within(ev, 1766180570, 1766180600)] == [1766180580.0]




def test_parse_spring_logback_lines():
    """A Spring Boot app under Tomcat: Logback lines mixed with Tomcat's own in catalina.out."""
    from shelldeck.insights import parse
    text = ("[2025-12-20 13:05:17.547] [TRACE-ID: ] [scheduling-1] WARN  c.e.jobs.CleanupJob - sweep pending=50\n"
            "[2025-12-20 13:15:05.685] [TRACE-ID: 4bf92f3577b34da6] [http-nio-8080-exec-5] INFO  c.e.web.LoginController - Reset email for: priya@example.in\n"
            "[2025-12-20 13:15:06.001] [TRACE-ID: 4bf92f3577b34da6] [http-nio-8080-exec-5] ERROR c.e.shop.OrderService - upload failed\n"
            "org.springframework.security.authorization.AuthorizationDeniedException: Access Denied\n"
            "\tat org.springframework.web.filter.RequestContextFilter.doFilterInternal(RequestContextFilter.java:100)\n"
            "20-Dec-2025 13:37:08.862 SEVERE [Catalina-utility-1] o.a.c.l.WebappClassLoaderBase.checkThreadLocalMapForLeaks leak\n"
            "[2025-12-20 13:40:00.000] [TRACE-ID: ] [main] TRACE o.h.SQL - select 1\n")
    ev = parse.lines(text, "uat/catalina", tz="+0530")
    assert [e["level"] for e in ev] == ["WARN", "INFO", "ERROR", "ERROR", "DEBUG"], [e["level"] for e in ev]
    assert ev[0]["ts"] == 1766216117.547, ev[0]["ts"]            # 13:05:17.547 IST
    assert "AuthorizationDeniedException" in ev[2]["message"] and "RequestContextFilter" in ev[2]["message"]
    assert "TRACE-ID: 4bf92f3577b34da6" in ev[2]["message"], "the request id is kept for tracing"
    assert "priya@" not in ev[1]["message"]


def test_cluster_groups_repeats_and_ranks_them():
    from shelldeck.insights.cluster import group, template
    ev = []
    for i in range(30):
        ev.append({"ts": 1000.0 + i, "level": "ERROR", "source": "app1/tomcat",
                   "message": f"HikariPool-1 - Connection is not available, request timed out after {30000 + i}ms.\n\tat x.y(Z.java:{i})"})
    for i in range(5):
        ev.append({"ts": 2000.0 + i, "level": "ERROR", "source": "app1/gunicorn",
                   "message": f"Internal Server Error: /api/orders/{100 + i}/ id=3f2a9c1e-77b0-4c2e-9d1a-{i:012d}"})
    ev.append({"ts": 3000.0, "level": "WARN", "source": "app1/tomcat", "message": "Failed to bind, retrying (attempt 2)"})
    ev.append({"ts": 3001.0, "level": "INFO", "source": "app1/tomcat", "message": "Server startup in [4123] ms"})

    assert template("timed out after 30000ms at 0x7f3a") == template("timed out after 31234ms at 0x1b2c")
    # a per-request id in a [KEY: value] tag must not split one error into many groups
    rej = "[TRACE-ID: {}] [http-nio-8080-exec-{}] ERROR c.e.auth.TokenFilter - token rejected"
    assert len({template(rej.format(t, n)) for t, n in
                (("", 1), ("4bf92f3577b34da6", 7), ("00f067aa0ba902b7", 23))}) == 1
    g = group(ev)
    assert [x["count"] for x in g] == [30, 5, 1], g                 # INFO left out by default
    top = g[0]
    assert top["first"] == 1000.0 and top["last"] == 1029.0 and top["level"] == "ERROR"
    assert top["sources"] == ["app1/tomcat"] and "\n" not in top["template"], "grouped by headline"
    assert "30000" in top["sample"], "a real example is kept"
    assert len(group(ev, min_level="INFO")) == 4



def test_sources_over_real_ssh():
    """The real path: asyncssh client -> sshd forced command -> wrapper -> parse."""
    import asyncio, socket
    import asyncssh
    from shelldeck import store
    from shelldeck.insights import sources, parse

    store.init_home()
    now = int(time.time())
    with open(os.path.join(FAKEBIN, "journalctl"), "w") as f:   # now emits journald JSON
        f.write("#!/usr/bin/env python3\nimport json\n"
                f"print(json.dumps({{'__REALTIME_TIMESTAMP': '{now - 10}000000', 'PRIORITY': '3', "
                "'MESSAGE': 'OutOfMemoryError: Java heap space, password=hunter2'}))\n")
    log_pub = asyncssh.import_public_key(sources.public_key())
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    seen = []

    async def forced_command(proc):          # what sshd does with command="..." in authorized_keys
        seen.append(proc.command)
        r = await asyncio.create_subprocess_exec(
            "bash", WRAPPER, env={"PATH": FAKEBIN + ":/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": proc.command or ""},
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await r.communicate()
        proc.stdout.write(out.decode()); proc.stderr.write(err.decode())
        proc.exit(r.returncode)

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username): return True
        def public_key_auth_supported(self): return True
        def validate_public_key(self, username, key):
            return username == sources.USER and key == log_pub
        def password_auth_supported(self): return False

    async def main():
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        srv = await asyncssh.create_server(Server, "127.0.0.1", port, server_host_keys=[host_key],
                                           process_factory=forced_command)
        try:
            # no pinned host key: refused, no prompt, nothing sent
            try:
                await sources.connect("127.0.0.1", port)
                raise AssertionError("connected to an unpinned host")
            except sources.SourceError as e:
                assert "no pinned host key" in str(e), e
            assert seen == []

            with open(store.KNOWN_HOSTS, "a") as f:
                f.write(f"[127.0.0.1]:{port} " + host_key.export_public_key().decode())
            async with await sources.connect("127.0.0.1", port) as c:
                src = await sources.list_sources(c)
                assert src["units"] == ["tomcat", "gunicorn"] and "catalina" in src["files"], src
                ev = parse.journal(await sources.journal(c, "tomcat", now - 3600, now), "app1/tomcat")
                assert len(ev) == 1 and ev[0]["level"] == "ERROR" and "hunter2" not in ev[0]["message"], ev
                assert "line 49" in await sources.file(c, "catalina", 5)
                try:
                    await sources.file(c, "shadow", 5)
                    raise AssertionError("server allowed a file off the list")
                except sources.SourceError as e:
                    assert "not allowed" in str(e), e
                try:
                    await sources.journal(c, "tomcat;id", now - 60, now)
                    raise AssertionError("client sent a bad unit name")
                except sources.SourceError as e:
                    assert "bad unit" in str(e), e
            assert seen == ["list", f"journal tomcat {now - 3600} {now}", "file catalina 5 0", "file shadow 5 0"], seen

            # a different key is refused
            sources._key_path().unlink()
            try:
                await sources.connect("127.0.0.1", port)
                raise AssertionError("a key the server does not know got in")
            except sources.SourceError as e:
                assert "refused the log key" in str(e), e
        finally:
            srv.close()

    asyncio.run(main())
    assert oct(os.stat(sources._key_path()).st_mode & 0o777) == "0o600", "log key must be private"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("\ninsights passed")
