# Read-only log access for Shelldeck Ask

Ask reads server logs as a separate user, `shelldeck-logs`, with its own SSH key. On the
server that key can run exactly one program, `shelldeck-logs.sh`, which in turn runs only
`journalctl` or `tail` on the units and files listed in `shelldeck-logs.conf`. The user has
no sudo, no interactive login, no port forwarding and no write access to anything.

Setting it up needs sudo once per server.

## 1. On your laptop: get the key line

```sh
.venv/bin/python -c "from shelldeck.insights.sources import authorized_keys_line as l; print(l())"
```

This creates `logs_key` (mode 0600) in Shelldeck's data folder on first run: `~/.shelldeck`,
or `~/.eazyconnector` if a pre-0.1.0 install left one. It prints one line, starting
`restrict,command="/usr/local/lib/shelldeck-logs/shelldeck-logs.sh" ssh-ed25519 ...`.
Copy it for step 4.

## 2. Install the wrapper

Copy `shelldeck-logs.sh` and `shelldeck-logs.conf` to the server, then:

```sh
sudo install -d -o root -g root -m 755 /usr/local/lib/shelldeck-logs
sudo install -o root -g root -m 755 shelldeck-logs.sh   /usr/local/lib/shelldeck-logs/
sudo install -o root -g root -m 644 shelldeck-logs.conf /usr/local/lib/shelldeck-logs/
```

Edit `/usr/local/lib/shelldeck-logs/shelldeck-logs.conf` to list this server's systemd
units and log files. Both stay root-owned, so the log user cannot change what it may read.

## 3. Create the user

```sh
sudo useradd --system --create-home --shell /bin/bash shelldeck-logs
sudo usermod -aG systemd-journal,adm shelldeck-logs
```

The shell must be a real shell: sshd starts the forced command through it. The key's
`command=` option means nothing else can run.

Tomcat's log directory is usually readable only by the `tomcat` user. Grant read access to
it, including files rotated in later:

```sh
sudo setfacl -m u:shelldeck-logs:x /opt/tomcat
sudo setfacl -R -m u:shelldeck-logs:rX /opt/tomcat/logs
sudo setfacl -d -m u:shelldeck-logs:rX /opt/tomcat/logs
```

## 4. Install the key

```sh
sudo install -d -o root -g root -m 755 ~shelldeck-logs/.ssh
echo 'PASTE THE LINE FROM STEP 1' | sudo tee ~shelldeck-logs/.ssh/authorized_keys >/dev/null
sudo chmod 644 ~shelldeck-logs/.ssh/authorized_keys
```

Root owns the key file, so the log user cannot add keys of its own. If sshd limits logins
with `AllowUsers` or `AllowGroups`, add `shelldeck-logs` there.

## 5. Check

On the server:

```sh
sudo -u shelldeck-logs env SSH_ORIGINAL_COMMAND=list /usr/local/lib/shelldeck-logs/shelldeck-logs.sh
```

From the laptop (the server's host key must already be pinned: open a normal Shelldeck
session to it once):

```sh
ssh -i ~/.shelldeck/logs_key shelldeck-logs@SERVER list        # prints tz, units and files
ssh -i ~/.shelldeck/logs_key shelldeck-logs@SERVER id          # must say "denied"
```

## What the wrapper accepts

| Request | Runs |
|---|---|
| `list` | prints the server's UTC offset, the allowed units and files |
| `journal UNIT SINCE UNTIL` | `journalctl --unit=UNIT --output=json --reverse`, epoch seconds, at most 2 days per request and no further back than 8 days, the newest 20,000 entries |
| `file NAME LINES [AGE]` | `tail -n LINES` of an allowed file, each line cut at 8,000 bytes; for a rotated-file pattern, AGE 0–2 picks the newest, second or third newest |

Anything else, or any character other than letters, digits, space and `@._-`, is refused
before a program runs.

## Removing it

```sh
sudo userdel -r shelldeck-logs
sudo rm -r /usr/local/lib/shelldeck-logs
sudo setfacl -R -x u:shelldeck-logs /opt/tomcat/logs
sudo setfacl -x u:shelldeck-logs /opt/tomcat
```
