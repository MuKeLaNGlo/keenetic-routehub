#!/bin/sh
set -eu

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
helper="$repo_root/module/redirect/routehub-redirect-tcp"

sh -n "$helper"

tmp=$(mktemp -d)
cleanup() {
    if [ -n "${watch_pids:-}" ]; then
        kill "$watch_pids" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

mkdir -p "$tmp/bin" "$tmp/run" "$tmp/proc" "$tmp/state"

cat > "$tmp/bin/iptables" <<'PY'
#!/usr/bin/env python3
import fcntl
import json
import os
from pathlib import Path
import sys

db = Path(os.environ["MOCK_IPT_DB"])
lock_path = db.with_suffix(".lock")

with lock_path.open("w") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    if db.exists():
        tables = json.loads(db.read_text())
    else:
        tables = {
            "filter": {"INPUT": [], "FORWARD": [], "OUTPUT": []},
            "nat": {"PREROUTING": [], "OUTPUT": []},
            "mangle": {"PREROUTING": [], "OUTPUT": []},
        }

    args = sys.argv[1:]
    if args and args[0] == "-w":
        args = args[1:]
    assert args[0] == "-t", args
    table_name = args[1]
    table = tables.setdefault(table_name, {})
    op = args[2]
    chain = args[3]
    rule = args[4:]

    def norm(tokens):
        # Strip implicit -m udp if present so -C/-D matches both forms
        out = []
        i = 0
        while i < len(tokens):
            if i + 1 < len(tokens) and tokens[i] == "-m" and tokens[i + 1] == "udp":
                i += 2
                continue
            out.append(tokens[i])
            i += 1
        return out

    if op == "-S":
        if chain not in table:
            sys.exit(1)
        if chain in ("INPUT", "FORWARD", "OUTPUT", "PREROUTING"):
            print(f"-P {chain} ACCEPT")
        else:
            print(f"-N {chain}")
        for entry in table[chain]:
            print("-A", chain, *entry)
        sys.exit(0)
    elif op == "-N":
        if chain in table:
            sys.exit(1)
        table[chain] = []
    elif op == "-F":
        if chain not in table:
            sys.exit(1)
        table[chain] = []
    elif op == "-X":
        if chain not in table or table[chain]:
            sys.exit(1)
        del table[chain]
    elif op == "-C":
        if chain not in table:
            sys.exit(1)
        target = norm(rule)
        matches = any(norm(r) == target for r in table[chain])
        sys.exit(0 if matches else 1)
    elif op == "-A":
        if chain not in table:
            sys.exit(1)
        if os.environ.get("MOCK_NO_REJECT") == "1" and "REJECT" in rule:
            sys.exit(1)
        # Simulate iptables adding -m udp when -p udp --dport is used
        stored = list(rule)
        if "-p" in stored and "udp" in stored and "-m" not in stored:
            idx = stored.index("udp")
            stored[idx + 1:idx + 1] = ["-m", "udp"]
        table[chain].append(stored)
    elif op == "-I":
        if chain not in table:
            sys.exit(1)
        pos = 1
        if rule and rule[0].isdigit():
            pos = int(rule[0])
            rule = rule[1:]
        stored = list(rule)
        if "-p" in stored and "udp" in stored and "-m" not in stored:
            idx = stored.index("udp")
            stored[idx + 1:idx + 1] = ["-m", "udp"]
        table[chain].insert(max(0, pos - 1), stored)
    elif op == "-D":
        if chain not in table:
            sys.exit(1)
        target = norm(rule)
        for i, existing in enumerate(table[chain]):
            if norm(existing) == target:
                table[chain].pop(i)
                break
        else:
            sys.exit(1)
    else:
        raise RuntimeError(f"unsupported op: {args}")

    db.write_text(json.dumps(tables, indent=2))
PY
chmod 0755 "$tmp/bin/iptables"

cat > "$tmp/bin/iptables-save" <<'SH'
#!/bin/sh
exit 0
SH
chmod 0755 "$tmp/bin/iptables-save"

cat > "$tmp/bin/ip" <<'SH'
#!/bin/sh
if [ "$1" = "-4" ] && [ "$2" = "-o" ] && [ "$3" = "addr" ]; then
    printf '2: br0    inet 192.168.10.1/24 brd 192.168.10.255 scope global br0\n'
    exit 0
fi
if [ "$1" = "-4" ] && [ "$2" = "route" ]; then
    printf 'local 192.168.10.1 dev br0 proto kernel scope host src 192.168.10.1\n'
    exit 0
fi
exit 0
SH
chmod 0755 "$tmp/bin/ip"

owner_pid=4242
xray_pid=4243
mkdir -p "$tmp/proc/$owner_pid" "$tmp/proc/$xray_pid/fd" "$tmp/proc/$xray_pid/net"
printf '%s (routehub) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 11111 0 0\n' "$owner_pid" > "$tmp/proc/$owner_pid/stat"
printf '%s (xray) S %s 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 22222 0 0\n' "$xray_pid" "$owner_pid" > "$tmp/proc/$xray_pid/stat"
ln -s 'socket:[99999]' "$tmp/proc/$xray_pid/fd/3"
printf '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n' > "$tmp/proc/$xray_pid/net/tcp"
printf '   0: 010AA8C0:4A0A 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 99999 1 00000000 100 0 0 10 0\n' >> "$tmp/proc/$xray_pid/net/tcp"

export MOCK_IPT_DB="$tmp/state/iptables.json"
export ROUTEHUB_REDIRECT_TCP_RUN="$tmp/run"
export ROUTEHUB_REDIRECT_TCP_PROC="$tmp/proc"
export ROUTEHUB_REDIRECT_TCP_PATH="$tmp/bin:/usr/bin:/bin"
export ROUTEHUB_REDIRECT_TCP_WATCH_INTERVAL="0.2"

# 1. prepare populates RH_TCP_NOQUIC with bypasses + REJECT + FORWARD pos 1
bypass_ips="198.51.100.10 203.0.113.5/32" "$helper" prepare br0 192.168.10.0/24 192.168.10.1 18954 "$owner_pid"

python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
flt = tables["filter"]
assert "RH_TCP_NOQUIC" in flt
noquic = flt["RH_TCP_NOQUIC"]
expected_returns = [
    ["-d", "10.0.0.0/8", "-j", "RETURN"],
    ["-d", "127.0.0.0/8", "-j", "RETURN"],
    ["-d", "169.254.0.0/16", "-j", "RETURN"],
    ["-d", "172.16.0.0/12", "-j", "RETURN"],
    ["-d", "192.168.0.0/16", "-j", "RETURN"],
    ["-d", "224.0.0.0/4", "-j", "RETURN"],
    ["-d", "255.255.255.255/32", "-j", "RETURN"],
    ["-d", "198.51.100.10", "-j", "RETURN"],
    ["-d", "203.0.113.5/32", "-j", "RETURN"],
]
assert noquic[:-1] == expected_returns, noquic
assert noquic[-1] == ["-p", "udp", "-m", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"], noquic[-1]
fwd = flt["FORWARD"]
assert len(fwd) == 1 and fwd[0][-2:] == ["-j", "RH_TCP_NOQUIC"], fwd
PY

# 2. activate + repeated refresh never duplicates FORWARD jump
"$helper" activate "$xray_pid"
"$helper" refresh
"$helper" refresh

python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
fwd = tables["filter"]["FORWARD"]
jumps = [r for r in fwd if r[-2:] == ["-j", "RH_TCP_NOQUIC"]]
assert len(jumps) == 1 and fwd[0] == jumps[0], fwd
assert "RH_TCP_REDIRECT" in tables["nat"]
PY

# 3. Simulate NDM inserting a rule ahead + duplicate jump + flushing RH_TCP_NOQUIC, verify refresh repairs atomically
python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
p = sys.argv[1]
tables = json.loads(open(p).read())
tables["filter"]["FORWARD"].insert(0, ["-i", "eth0", "-j", "ACCEPT"])
tables["filter"]["FORWARD"].append(["-i", "br0", "-s", "192.168.10.0/24", "-p", "udp", "-m", "udp", "--dport", "443", "-j", "RH_TCP_NOQUIC"])
del tables["filter"]["RH_TCP_NOQUIC"]
open(p, "w").write(json.dumps(tables))
PY
"$helper" refresh

python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
fwd = tables["filter"]["FORWARD"]
jumps = [r for r in fwd if r[-2:] == ["-j", "RH_TCP_NOQUIC"]]
assert len(jumps) == 1 and fwd[0] == jumps[0], fwd
assert "RH_TCP_NOQUIC" in tables["filter"]
PY

# 4. Simulate NDM flush while watch loop is running -> watch restores RH_TCP_NOQUIC automatically
python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
p = sys.argv[1]
tables = json.loads(open(p).read())
tables["filter"]["FORWARD"] = []
del tables["filter"]["RH_TCP_NOQUIC"]
open(p, "w").write(json.dumps(tables))
PY

restored=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if python3 - "$MOCK_IPT_DB" <<'PY' 2>/dev/null
import json, sys
tables = json.loads(open(sys.argv[1]).read())
fwd = tables["filter"]["FORWARD"]
assert "RH_TCP_NOQUIC" in tables["filter"]
assert len(fwd) == 1 and fwd[0][-2:] == ["-j", "RH_TCP_NOQUIC"]
PY
    then
        restored=1
        break
    fi
    sleep 0.2
done
[ "$restored" = 1 ]

# 5. deactivate detaches both RH_TCP_REDIRECT and RH_TCP_NOQUIC, and watch does not resurrect while inactive
"$helper" deactivate
sleep 0.5
python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
assert "RH_TCP_NOQUIC" not in tables["filter"]
assert not any(r[-2:] == ["-j", "RH_TCP_NOQUIC"] for r in tables["filter"]["FORWARD"])
assert "RH_TCP_REDIRECT" not in tables["nat"]
PY

# 6. re-activate restores both, and stop cleans everything including state file
"$helper" activate "$xray_pid"
"$helper" stop
sleep 0.3
[ ! -e "$tmp/run/routehub-redirect-tcp.active" ]
python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
assert "RH_TCP_NOQUIC" not in tables["filter"]
assert "RH_TCP_REDIRECT_IN" not in tables["filter"]
assert "RH_TCP_REDIRECT" not in tables["nat"]
assert not any(r[-2:] == ["-j", "RH_TCP_NOQUIC"] for r in tables["filter"]["FORWARD"])
PY

# 7. Verify DROP fallback when kernel lacks xt_REJECT
MOCK_NO_REJECT=1 "$helper" prepare br0 192.168.10.0/24 192.168.10.1 18954 "$owner_pid"
python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
noquic = tables["filter"]["RH_TCP_NOQUIC"]
assert noquic[-1] == ["-p", "udp", "-m", "udp", "--dport", "443", "-j", "DROP"], noquic[-1]
PY
MOCK_NO_REJECT=1 "$helper" stop
sleep 0.3
[ ! -e "$tmp/run/routehub-redirect-tcp.active" ]

printf '%s\n' 'PASS: routehub-redirect-tcp RH_TCP_NOQUIC mock iptables lifecycle verified'
