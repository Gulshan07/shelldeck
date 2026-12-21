#!/bin/bash
# Forced command for the read-only `shelldeck-logs` SSH user (see deploy/README.md).
# The client's request arrives in SSH_ORIGINAL_COMMAND and is never run as a shell
# command: it is split into words, every word is checked, and only journalctl or tail
# is exec'd with those words as separate arguments. It reads; it never writes.
#
#   list                          the server's UTC offset, then the allowed units and files
#   journal UNIT SINCE UNTIL      journald JSON for one unit, newest first; epoch seconds,
#                                 span <= 2 days
#   file NAME LINES [AGE]         last LINES lines of an allowed file, each cut at 8000
#                                 bytes; AGE 0-2 picks an
#                                 older rotated file (0 = newest)
set -euo pipefail
set -f                                    # nothing the client sends is ever globbed

here=$(dirname "$(readlink -f "$0")")
UNITS=()
declare -A FILES=()
# shellcheck source=/dev/null
. "$here/shelldeck-logs.conf"             # root-owned, next to this script

MAX_SPAN=$((2 * 86400))                   # one request covers at most 2 days...
MAX_AGE=$((8 * 86400))                    # ...reaching back at most 8 (7-day baseline)
MAX_LINES=20000
MAX_LINE_BYTES=8000

deny() { echo "shelldeck-logs: denied: $*" >&2; exit 2; }

req=${SSH_ORIGINAL_COMMAND:-}
# Words, digits and a few separators only: no quote, $, ;, |, &, `, /, * or newline.
[[ $req =~ ^[A-Za-z0-9\ @._-]{1,200}$ ]] || deny "unexpected characters"
read -r -a a <<< "$req"

num() { [[ $1 =~ ^[0-9]{1,12}$ ]]; }
name() { [[ $1 =~ ^[A-Za-z0-9@._-]{1,64}$ ]]; }

case "${a[0]}" in
  list)
    (( ${#a[@]} == 1 )) || deny "list takes no arguments"
    echo "tz $(date +%z)"                 # Tomcat writes local time; the client needs the offset
    for u in "${UNITS[@]}"; do echo "unit $u"; done
    for f in "${!FILES[@]}"; do echo "file $f"; done
    ;;

  journal)
    (( ${#a[@]} == 4 )) || deny "usage: journal UNIT SINCE UNTIL"
    unit=${a[1]}
    name "$unit" || deny "bad unit name"
    ok=0; for u in "${UNITS[@]}"; do [[ $u == "$unit" ]] && ok=1; done
    (( ok )) || deny "unit not allowed: $unit"
    num "${a[2]}" && num "${a[3]}" || deny "SINCE and UNTIL are epoch seconds"
    since=$((10#${a[2]})); until=$((10#${a[3]})); now=$(date +%s)
    (( since < until )) || deny "SINCE must be before UNTIL"
    (( until - since <= MAX_SPAN )) || deny "window longer than 2 days"
    (( since >= now - MAX_AGE )) || deny "window starts more than 8 days ago"
    # Newest first, capped by head: --lines would scan the whole journal backwards
    # (100x slower on a 600 MB journal). The client puts them back in order.
    set +e                                # judge the two exit codes below, not here
    journalctl --unit="$unit" --since="@$since" --until="@$until" --output=json \
      --output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER \
      --reverse --no-pager --quiet | head -n "$MAX_LINES"
    st=("${PIPESTATUS[@]}")
    set -e
    # 141 is journalctl stopped by SIGPIPE when head has its MAX_LINES: not an error
    (( st[0] == 0 || st[0] == 141 )) || exit "${st[0]}"
    exit "${st[1]}"
    ;;

  file)
    (( ${#a[@]} == 3 || ${#a[@]} == 4 )) || deny "usage: file NAME LINES [AGE]"
    key=${a[1]}
    name "$key" || deny "bad file name"
    ok=0; for f in "${!FILES[@]}"; do [[ $f == "$key" ]] && ok=1; done
    (( ok )) || deny "file not allowed: $key"
    num "${a[2]}" || deny "LINES is a number"
    lines=$((10#${a[2]}))
    (( lines >= 1 && lines <= MAX_LINES )) || deny "LINES is 1-$MAX_LINES"
    age=${a[3]:-0}
    [[ $age =~ ^[0-2]$ ]] || deny "AGE is 0, 1 or 2"
    # The pattern comes from the root-owned config, not the client: glob it, newest first.
    mapfile -t matches < <(set +f; stat -c '%Y %n' -- ${FILES[$key]} 2>/dev/null | sort -rn | cut -d' ' -f2-)
    (( age < ${#matches[@]} )) || deny "no such file"
    # Apps log whole request bodies (175 KB lines seen); the client keeps 8 KB of a line.
    set +e
    tail -n "$lines" -- "${matches[$age]}" | cut -b "1-$MAX_LINE_BYTES"
    st=("${PIPESTATUS[@]}")
    set -e
    (( st[0] == 0 )) || exit "${st[0]}"
    exit "${st[1]}"
    ;;

  *)
    deny "unknown request"
    ;;
esac
