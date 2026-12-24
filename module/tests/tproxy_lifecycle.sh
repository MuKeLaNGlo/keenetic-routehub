#!/bin/sh
set -eu

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
helper="$repo_root/module/redirect/routehub-transparent"

sh -n "$helper"

tmp=$(mktemp -d)
cleanup() {
    "$helper" stop >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

mkdir -p "$tmp/bin" "$tmp/run" "$tmp/proc/net" "$tmp/mods" "$tmp/state"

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

    if os.environ.get("MOCK_NO_SOCKET_MATCH") == "1" and "socket" in rule:
        sys.exit(1)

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
        sys.exit(0 if rule in table[chain] else 1)
    elif op == "-A":
        if chain not in table:
            sys.exit(1)
        table[chain].append(list(rule))
    elif op == "-I":
        if chain not in table:
            sys.exit(1)
        pos = 1
        if rule and rule[0].isdigit():
            pos = int(rule[0])
            rule = rule[1:]
        table[chain].insert(max(0, pos - 1), list(rule))
    elif op == "-D":
        if chain not in table:
            sys.exit(1)
        if rule not in table[chain]:
            sys.exit(1)
        table[chain].remove(rule)
    else:
        raise RuntimeError(f"unsupported op: {args}")

    db.write_text(json.dumps(tables, indent=2))
PY
chmod 0755 "$tmp/bin/iptables"

cat > "$tmp/bin/iptables-save" <<'PY'
#!/usr/bin/env python3
import os
import sys
if os.environ.get("MOCK_STEALTHSURF") == "1":
    print(":STEALTHSURF_TEST - [0:0]")
sys.exit(0)
PY
chmod 0755 "$tmp/bin/iptables-save"

cat > "$tmp/bin/ip" <<'PY'
#!/usr/bin/env python3
import fcntl
import json
import os
from pathlib import Path
import sys

if os.environ.get("MOCK_IP_BUSYBOX") == "1":
    if "-V" in sys.argv[1:]:
        print("BusyBox v1.36.1 multi-call binary.", file=sys.stderr)
        sys.exit(1)
    if "rule" in sys.argv[1:]:
        print("ip: applet not found or unsupported", file=sys.stderr)
        sys.exit(1)

if sys.argv[1:] == ["-V"]:
    print("ip utility, iproute2-6.11.0")
    sys.exit(0)

db = Path(os.environ["MOCK_IP_DB"])
lock_path = db.with_suffix(".lock")

ADDRS = {
    "br0": "2: br0    inet 192.168.10.1/24 brd 192.168.10.255 scope global br0",
    "br1": "3: br1    inet 192.168.20.1/24 brd 192.168.20.255 scope global br1",
    "lab-lan": "4: lab-lan    inet 198.18.0.1/30 brd 198.18.0.3 scope global lab-lan",
}

with lock_path.open("w") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    state = json.loads(db.read_text()) if db.exists() else {"rules": [], "routes": {}}
    args = sys.argv[1:]
    if args and args[0] == "-4":
        args = args[1:]
    if args and args[0] == "-o":
        args = args[1:]

    if args[:3] == ["addr", "show", "dev"]:
        dev = args[3]
        if dev not in ADDRS:
            sys.exit(1)
        print(ADDRS[dev])
        sys.exit(0)

    if args[:2] == ["rule", "show"]:
        for r in state["rules"]:
            print(f'{r["pref"]}:\tfrom all fwmark {r["fwmark"]} lookup {r["table"]}')
        sys.exit(0)

    if args[:2] == ["rule", "add"]:
        pref = args[args.index("pref") + 1]
        fwmark = args[args.index("fwmark") + 1]
        table = args[args.index("lookup") + 1]
        state["rules"].append({"pref": pref, "fwmark": fwmark, "table": table})
    elif args[:2] == ["rule", "del"]:
        pref = args[args.index("pref") + 1]
        fwmark = args[args.index("fwmark") + 1]
        table = args[args.index("lookup") + 1]
        entry = {"pref": pref, "fwmark": fwmark, "table": table}
        if entry not in state["rules"]:
            sys.exit(1)
        state["rules"].remove(entry)
    elif args[:3] == ["route", "show", "table"]:
        table = args[3]
        if table == "local":
            print("local 192.168.10.1 dev br0 proto kernel scope host src 192.168.10.1")
        else:
            for r in state["routes"].get(table, []):
                print(r)
        sys.exit(0)
    elif args[:2] == ["route", "replace"] or args[:2] == ["route", "add"]:
        table = args[args.index("table") + 1]
        entry = "local default dev lo scope host"
        tbl = state["routes"].setdefault(table, [])
        if args[1] == "add" and entry in tbl:
            sys.exit(2)
        if entry not in tbl:
            tbl.append(entry)
    elif args[:2] == ["route", "del"]:
        table = args[args.index("table") + 1]
        entry = "local default dev lo scope host"
        tbl = state["routes"].get(table, [])
        if entry not in tbl:
            sys.exit(2)
        tbl.remove(entry)
    else:
        raise RuntimeError(f"unsupported ip args: {sys.argv[1:]}")

    db.write_text(json.dumps(state, indent=2))
PY
chmod 0755 "$tmp/bin/ip"

cat > "$tmp/bin/conntrack" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >> "$MOCK_CT_LOG"
exit 0
SH
chmod 0755 "$tmp/bin/conntrack"

export MOCK_IPT_DB="$tmp/state/iptables.json"
export MOCK_IP_DB="$tmp/state/ip.json"
export MOCK_CT_LOG="$tmp/state/conntrack.log"
export ROUTEHUB_TRANSPARENT_RUN="$tmp/run"
export ROUTEHUB_TRANSPARENT_PROC="$tmp/proc"
export ROUTEHUB_TPROXY_PROC="$tmp/proc"
export ROUTEHUB_TPROXY_MODULES="$tmp/mods"
export ROUTEHUB_TRANSPARENT_PATH="$tmp/bin:/usr/bin:/bin"
export ROUTEHUB_TRANSPARENT_WATCH_INTERVAL="0.2"

# 1. Probe tests (xt_TPROXY, xt_socket, ipRule including BusyBox rejection)
printf 'DNAT\nTPROXY\n' > "$tmp/proc/net/ip_tables_targets"
printf 'conntrack\nsocket\n' > "$tmp/proc/net/ip_tables_matches"

probe_ok=$("$helper" probe)
python3 - "$probe_ok" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["supported"] is True and d["xtTproxy"] is True and d["xtSocket"] is True and d["ipRule"] is True, d
PY

probe_bb=$(MOCK_IP_BUSYBOX=1 "$helper" probe)
python3 - "$probe_bb" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["supported"] is False and d["xtTproxy"] is True and d["xtSocket"] is True and d["ipRule"] is False, d
PY

printf 'DNAT\n' > "$tmp/proc/net/ip_tables_targets"
probe_no_tp=$("$helper" probe)
python3 - "$probe_no_tp" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["supported"] is False and d["xtTproxy"] is False and d["xtSocket"] is True and d["ipRule"] is True, d
PY
printf 'DNAT\nTPROXY\n' > "$tmp/proc/net/ip_tables_targets"

# 2. Fake /proc with spaces in owner comm + xray child owning TCP & UDP sockets
owner_pid=4242
xray_pid=4243
mkdir -p "$tmp/proc/$owner_pid" "$tmp/proc/$xray_pid/fd" "$tmp/proc/$xray_pid/net"
# Comm has spaces AND parens inside! Field 20 after ") " is starttime = 11111
printf '%s (route hub (v2)) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 11111 0 0\n' "$owner_pid" > "$tmp/proc/$owner_pid/stat"
printf '%s (xray core) S %s 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 22222 0 0\n' "$xray_pid" "$owner_pid" > "$tmp/proc/$xray_pid/stat"
ln -s 'socket:[90001]' "$tmp/proc/$xray_pid/fd/3"
ln -s 'socket:[90002]' "$tmp/proc/$xray_pid/fd/4"
printf '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n' > "$tmp/proc/$xray_pid/net/tcp"
printf '   0: 0100007F:4A0A 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 90001 1 00000000 100 0 0 10 0\n' >> "$tmp/proc/$xray_pid/net/tcp"
# Start WITHOUT UDP socket to test that activate rejects TCP-only Xray
printf '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n' > "$tmp/proc/$xray_pid/net/udp"

# 3. Scope rejection for invalid extra segments (non-br*, br0, public/RFC2544 CIDR, glob metachar)
if ROUTEHUB_EXTRA_SEGMENTS="eth1:192.168.20.0/24:192.168.20.1" "$helper" prepare br0 192.168.10.0/24 18954 "$owner_pid" 2>/dev/null; then
    echo "FAIL: non-br extra segment should be rejected" >&2; exit 1
fi
if ROUTEHUB_EXTRA_SEGMENTS="br0:192.168.10.0/24:192.168.10.1" "$helper" prepare br0 192.168.10.0/24 18954 "$owner_pid" 2>/dev/null; then
    echo "FAIL: br0 extra segment should be rejected" >&2; exit 1
fi
if ROUTEHUB_EXTRA_SEGMENTS="br1:198.18.0.0/30" "$helper" prepare br0 192.168.10.0/24 18954 "$owner_pid" 2>/dev/null; then
    echo "FAIL: non-private CIDR in extra segment should be rejected" >&2; exit 1
fi
if ROUTEHUB_EXTRA_SEGMENTS="*:192.168.20.0/24" "$helper" prepare br0 192.168.10.0/24 18954 "$owner_pid" 2>/dev/null; then
    echo "FAIL: glob pattern in extra segment should be rejected" >&2; exit 1
fi

# 4. Competing proxy blocks prepare
touch "$tmp/run/routehub-redirect-tcp.active"
if "$helper" prepare br0 192.168.10.0/24 18954 "$owner_pid" 2>/dev/null; then
    echo "FAIL: competing redirect-tcp should block prepare" >&2; exit 1
fi
rm -f "$tmp/run/routehub-redirect-tcp.active"
if MOCK_STEALTHSURF=1 "$helper" prepare br0 192.168.10.0/24 18954 "$owner_pid" 2>/dev/null; then
    echo "FAIL: competing STEALTHSURF should block prepare" >&2; exit 1
fi

# 5. Phase 1: prepare with primary br0 + extra br1
ROUTEHUB_EXTRA_SEGMENTS="br1:192.168.20.0/24:192.168.20.1" "$helper" prepare br0 192.168.10.0/24 18954 "$owner_pid"
[ "$("$helper" status)" = "inactive" ]

python3 - "$MOCK_IPT_DB" "$MOCK_IP_DB" "$tmp/run/routehub-transparent.active" "$tmp/run/routehub-transparent.segments" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
ip_state = json.loads(open(sys.argv[2]).read())
active = open(sys.argv[3]).read().strip().split()
segs = open(sys.argv[4]).read().strip().splitlines()

assert active[4] == "11111", active
assert active[6] == "pending", active
assert segs == ["br1 192.168.20.0/24"], segs

assert {"pref": "98", "fwmark": "0x52000/0xff000", "table": "7354"} in ip_state["rules"], ip_state
assert "local default dev lo scope host" in ip_state["routes"].get("7354", []), ip_state

flt = tables["filter"]
assert flt["INPUT"] == [["-j", "RH_TPROXY_IN"]], flt["INPUT"]
assert flt["RH_TPROXY_IN"] == [
    ["-i", "br0", "-s", "192.168.10.0/24", "-m", "mark", "--mark", "0x52000/0xff000", "-j", "ACCEPT"],
    ["-i", "br1", "-s", "192.168.20.0/24", "-m", "mark", "--mark", "0x52000/0xff000", "-j", "ACCEPT"],
], flt["RH_TPROXY_IN"]
assert not any("DROP" in r for r in flt["RH_TPROXY_IN"])
assert "RH_TPROXY" not in tables["mangle"]
assert "RH_TPROXY_DIVERT" not in tables["mangle"]
PY

# 6. activate MUST fail when Xray lacks UDP 07 socket
if "$helper" activate "$xray_pid" 2>/dev/null; then
    echo "FAIL: activate must require BOTH TCP 0A and UDP 07 sockets" >&2; exit 1
fi

# Now add UDP 07 socket owned by xray_pid and activate
printf '   0: 0100007F:4A0A 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 90002 2 00000000 0\n' >> "$tmp/proc/$xray_pid/net/udp"
"$helper" activate "$xray_pid"
[ "$("$helper" status)" = "active" ]

python3 - "$MOCK_IPT_DB" "$MOCK_CT_LOG" <<'PY'
import json, sys
tables = json.loads(open(sys.argv[1]).read())
m = tables["mangle"]

assert m["RH_TPROXY_DIVERT"] == [
    ["-j", "MARK", "--set-xmark", "0x52000/0xff000"],
    ["-j", "ACCEPT"],
], m["RH_TPROXY_DIVERT"]
assert not any("--set-mark" in r for r in m["RH_TPROXY_DIVERT"])

tp = m["RH_TPROXY"]
assert ["-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"] in tp, tp
assert ["-m", "conntrack", "--ctstatus", "DNAT", "-j", "RETURN"] in tp, tp
tproxy_tcp_idx = tp.index(["-p", "tcp", "-j", "TPROXY", "--tproxy-mark", "0x52000/0xff000", "--on-ip", "127.0.0.1", "--on-port", "18954"])
assert tp.index(["-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"]) < tproxy_tcp_idx, tp
assert tp.index(["-m", "conntrack", "--ctstatus", "DNAT", "-j", "RETURN"]) < tproxy_tcp_idx, tp
assert ["-m", "mark", "--mark", "0x51000/0xff000", "-j", "RETURN"] in tp, tp
assert ["-m", "mark", "--mark", "0x53000/0xff000", "-j", "RETURN"] in tp, tp
assert ["-p", "udp", "--dport", "53", "-j", "RETURN"] in tp, tp
assert ["-p", "tcp", "--dport", "53", "-j", "RETURN"] in tp, tp
assert ["-p", "tcp", "-j", "TPROXY", "--tproxy-mark", "0x52000/0xff000", "--on-ip", "127.0.0.1", "--on-port", "18954"] in tp, tp
assert ["-p", "udp", "-j", "TPROXY", "--tproxy-mark", "0x52000/0xff000", "--on-ip", "127.0.0.1", "--on-port", "18954"] in tp, tp

pre = m["PREROUTING"]
div_idx = [i for i, r in enumerate(pre) if r[-2:] == ["-j", "RH_TPROXY_DIVERT"]]
tp_idx = [i for i, r in enumerate(pre) if r[-2:] == ["-j", "RH_TPROXY"]]
assert len(div_idx) == 2 and len(tp_idx) == 2, pre
assert max(div_idx) < min(tp_idx), pre

ct_lines = open(sys.argv[2]).read().strip().splitlines()
assert "-D -f ipv4 -p udp --orig-src 192.168.10.0/24 --orig-port-dst 443" in ct_lines, ct_lines
assert "-D -f ipv4 -p udp --orig-src 192.168.20.0/24 --orig-port-dst 443" in ct_lines, ct_lines
PY

# 7. Simulate NDM wiping all 4 layers -> watch restores them automatically
python3 - "$MOCK_IPT_DB" "$MOCK_IP_DB" <<'PY'
import json, sys
t = json.loads(open(sys.argv[1]).read())
t["filter"]["INPUT"] = [["-i", "eth0", "-j", "ACCEPT"]]
t["filter"].pop("RH_TPROXY_IN", None)
t["mangle"]["PREROUTING"] = []
t["mangle"].pop("RH_TPROXY_DIVERT", None)
t["mangle"].pop("RH_TPROXY", None)
open(sys.argv[1], "w").write(json.dumps(t))
ip_s = {"rules": [], "routes": {}}
open(sys.argv[2], "w").write(json.dumps(ip_s))
PY

restored=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if [ "$("$helper" status)" = "active" ]; then
        restored=1
        break
    fi
    sleep 0.2
done
[ "$restored" = 1 ]

python3 - "$MOCK_IPT_DB" "$MOCK_IP_DB" <<'PY'
import json, sys
t = json.loads(open(sys.argv[1]).read())
ip_s = json.loads(open(sys.argv[2]).read())
assert t["filter"]["INPUT"][0] == ["-j", "RH_TPROXY_IN"], t["filter"]["INPUT"]
assert {"pref": "98", "fwmark": "0x52000/0xff000", "table": "7354"} in ip_s["rules"]
assert "local default dev lo scope host" in ip_s["routes"].get("7354", [])
assert "RH_TPROXY_DIVERT" in t["mangle"] and "RH_TPROXY" in t["mangle"]
PY

# 8. deactivate removes mangle chains and watch does not resurrect while inactive
"$helper" deactivate
sleep 0.5
[ "$("$helper" status)" = "inactive" ]
python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
t = json.loads(open(sys.argv[1]).read())
assert "RH_TPROXY" not in t["mangle"]
assert "RH_TPROXY_DIVERT" not in t["mangle"]
assert t["mangle"]["PREROUTING"] == []
assert "RH_TPROXY_IN" in t["filter"]
PY

# 9. re-activate then stop cleans all 4 layers + state files
"$helper" activate "$xray_pid"
[ "$("$helper" status)" = "active" ]
"$helper" stop
sleep 0.3
[ "$("$helper" status)" = "inactive" ]
[ ! -e "$tmp/run/routehub-transparent.active" ]
[ ! -e "$tmp/run/routehub-transparent.segments" ]
python3 - "$MOCK_IPT_DB" "$MOCK_IP_DB" <<'PY'
import json, sys
t = json.loads(open(sys.argv[1]).read())
ip_s = json.loads(open(sys.argv[2]).read())
assert "RH_TPROXY" not in t["mangle"]
assert "RH_TPROXY_DIVERT" not in t["mangle"]
assert "RH_TPROXY_IN" not in t["filter"]
assert not any(r[-2:] == ["-j", "RH_TPROXY_IN"] for r in t["filter"]["INPUT"])
assert ip_s["rules"] == [], ip_s
assert ip_s["routes"].get("7354", []) == [], ip_s
PY

# 10. Legacy 1-phase start with non-br interface + RFC2544 lab CIDR + no xt_socket match fallback
MOCK_NO_SOCKET_MATCH=1 "$helper" start lab-lan 198.18.0.2/32 18954 "$owner_pid"
[ "$(MOCK_NO_SOCKET_MATCH=1 "$helper" status)" = "active" ]
python3 - "$MOCK_IPT_DB" <<'PY'
import json, sys
t = json.loads(open(sys.argv[1]).read())
assert "RH_TPROXY" in t["mangle"]
assert "RH_TPROXY_DIVERT" not in t["mangle"]
assert t["mangle"]["PREROUTING"] == [["-i", "lab-lan", "-s", "198.18.0.2/32", "-j", "RH_TPROXY"]]
PY
MOCK_NO_SOCKET_MATCH=1 "$helper" stop
sleep 0.3
[ ! -e "$tmp/run/routehub-transparent.active" ]

printf '%s\n' 'PASS: routehub-transparent 2-phase TPROXY mock lifecycle verified'
