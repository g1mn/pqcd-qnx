#!/usr/bin/env bash
# QX10 done_check, read-only. Judges the last cycle in <repo>/vm/cycle.log (from its last START line).
#   vm/cycle-check.sh [--repo DIR]
# Checks: rounds and a STOP reason logged; last round evidence has 6 unit-test PASS lines, kat output with a
# RESULT line, speed output, ACVP PASS/FAIL/N/A counts; every agy .status of the cycle is 'exit 0'; agy changed
# only port/, conformance/acvp/, pqcd/qnx/; no upstream src/kem/ or src/sig/ file in the repo; for --target vm,
# the VM is deallocated (vmctl.sh check); --target host:<alias> (U1 fallback) has no VM.
# Exit 0 all checks pass, 1 otherwise.
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ "${1:-}" = --repo ] && REPO="$(cd "${2:?}" && pwd)"
LOG="$REPO/vm/cycle.log"
[ -s "$LOG" ] || { echo "FAIL no $LOG"; exit 1; }
bad=0
cyc=$(awk '/ START target=/{buf=""} {buf=buf $0 "\n"} END{printf "%s", buf}' "$LOG")
echo "$cyc" | grep -m1 ' START '
nr=$(echo "$cyc" | grep -c ' ROUND r=[0-9]* id=[^ ]* result=')
stopl=$(echo "$cyc" | grep ' STOP reason=' | tail -1)
echo "rounds with a result: $nr"
echo "stop: ${stopl:-none}"
[ "$nr" -ge 1 ] || { echo "FAIL no finished round"; bad=1; }
[ -n "$stopl" ] || { echo "FAIL no STOP line"; bad=1; }

last=$(echo "$cyc" | grep ' ROUND r=[0-9]* id=[^ ]* result=' | tail -1)
ev=$(echo "$last" | sed -n 's/.* evidence=\([^ ]*\).*/\1/p')
if [ -n "$ev" ] && [ -f "$REPO/$ev/SUMMARY.json" ]; then
    python3 -I -c '
import json, os, re, sys
d = sys.argv[1]
s = json.load(open(os.path.join(d, "SUMMARY.json")))
def txt(n):
    try:
        return open(os.path.join(d, n), errors="replace").read()
    except OSError:
        return ""
tests = re.findall(r"^TEST (\S+) (\S+) PASS", txt("tests.txt"), re.M)
kat = re.search(r"^RESULT kat (\d+)/(\d+)", txt("kat.txt"), re.M)
cases = {k: len(re.findall(r"^CASE \S+ \S+ " + re.escape(k) + r"( |$)", txt("acvp.txt"), re.M)) for k in ("PASS", "FAIL", "N/A")}
self_pass = len(re.findall(r"^CASE \S+ \S+ PASS( |$)", txt("acvp-selftest.txt"), re.M))
sk, ss = txt("speed_kem.txt"), txt("speed_sig.txt")
print("last round", s["round"], "mode", s["mode"], "accel", s["accel"], "pass", s["pass"])
print("tests PASS", len(tests), sorted(set(a for _, a in tests)))
print("kat", kat.group(0) if kat else "none")
print("speed lines", len(sk.splitlines()), len(ss.splitlines()))
print("acvp", cases, "selftest PASS", self_pass)
ok = len(tests) == 6 and kat is not None and len(sk.splitlines()) > 3 and len(ss.splitlines()) > 3 and sum(cases.values()) > 0
print("evidence", "OK" if ok else "FAIL")
sys.exit(0 if ok else 1)' "$REPO/$ev" || bad=1
else
    echo "FAIL last round evidence missing (${ev:-no evidence= in log})"; bad=1
fi

agys=$(echo "$cyc" | grep ' AGY r=.* status=')
# A job refused with a quota error (429) did no work; cycle.sh logs it with ' quota (' and moves to the next model.
quota=$(echo "$agys" | grep -c ' quota (')
echo "agy jobs: $(echo "$agys" | grep -c status=) (quota refusals, no work done: $quota)"
if echo "$agys" | grep ' status=' | grep -v ' quota (' | grep -v ' status=exit 0 ' | grep -q .; then
    echo "FAIL an agy job did not exit 0:"; echo "$agys" | grep -v ' quota (' | grep -v ' status=exit 0 '; bad=1
fi
for st in $(echo "$agys" | sed -n 's/.* job=\([^ ]*\) .*/\1/p' | sort -u); do
    f="$REPO/$st.status"
    [ -f "$f" ] && echo "  $st.status: $(cat "$f")"
done
outside=$(echo "$agys" | sed -n 's/.* changed=\(.*\)$/\1/p' | tr ' ' '\n' | sed '/^$/d' \
    | grep -Ev '^(port/|conformance/acvp/|pqcd/qnx/)' || true)
if [ -n "$outside" ]; then echo "FAIL agy changed outside scope: $outside"; bad=1; else echo "agy changes outside scope: 0"; fi
if echo "$cyc" | grep -q 'STOP reason=agy-scope'; then echo "FAIL cycle stopped on agy-scope"; bad=1; fi

up=$(git -C "$REPO" ls-files -co --exclude-standard | grep -cE 'src/kem/|src/sig/')
echo "repo files under src/kem/ or src/sig/: $up"
[ "$up" -eq 0 ] || bad=1

if echo "$cyc" | grep -m1 ' START ' | grep -q 'target=vm'; then
    bash "$REPO/vm/vmctl.sh" check || bad=1
elif echo "$cyc" | grep -m1 ' START ' | grep -q 'target=host:'; then
    echo "target is a free host (U1 fallback, mode qnx): no VM to deallocate"
else
    echo "target is not the VM (rehearsal): VM check skipped"
    note=" (ssh: rehearsal or test double, not QNX evidence: QX10 needs a --target vm or host: cycle)"
fi
[ "$bad" -eq 0 ] && echo "CYCLE CHECK PASS${note:-}" || echo "CYCLE CHECK FAIL${note:-}"
exit "$bad"
