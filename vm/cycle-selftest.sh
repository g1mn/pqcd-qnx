#!/usr/bin/env bash
# Offline test of vm/cycle.sh with test doubles (vm/selftest/): fake ssh and rsync that act on a local folder,
# pass-through server wrappers, canned rounds (vm/selftest/fake-loop.sh) and a stub agy. No network, no VM,
# no agy quota, no build. Run it after changing cycle.sh, loop-summary.py or cycle-check.sh.
#   bash vm/cycle-selftest.sh
# Copies the files cycle.sh needs into <repo>/.cycle/selftest/repo (gitignored), injects one compile error into
# that copy of acvp_oqs.c and checks these cycles:
#   needsfix   default (agy auto-fix off): the failed round stops       -> STOP needs-fix, fix brief written
#   paidguard  QNX_CYCLE_AGY=1 with a real agy path, no ALLOW_PAID_API  -> STOP paid-api-guard, nothing run
# and, with the stub agy turned on (QNX_CYCLE_AGY=1):
#   fix     two models refuse with the quota error, the third fixes it  -> STOP pass, cycle-check.sh PASS
#   quota   every model refuses                                          -> STOP agy-quota
#   noop    agy changes acvp_oqs.c without fixing it                     -> STOP same-error-twice
#   scope   agy changes pqcd/core/                                       -> STOP agy-scope, cycle-check.sh FAIL
# and two with --target host:fakehost (U1 fallback, qnx mode):
#   host-noprep  no SDP / target-smoke result in the fake home            -> STOP infra before the kit
#   host-fix     prepared, quota-free fix then pass                       -> STOP pass, evidence/raw/, check PASS
# Exit 0 when all of them match.
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
ST="$REPO/vm/selftest"
T="$REPO/.cycle/selftest"
X="$T/repo"
[ -d "$T" ] && rm -r -- "$T"
mkdir -p "$T/bin" "$T/home" "$X/remote/linux-base/work" "$X/prep/agy"
cp "$ST/fake-ssh" "$T/bin/ssh"; cp "$ST/fake-rsync" "$T/bin/rsync"
for n in flock systemd-run setsid nice; do cp "$ST/fake-wrap" "$T/bin/$n"; done
chmod +x "$T/bin/"*
REAL_RSYNC=$(command -v rsync)

for d in vm port conformance/acvp pqcd; do
    mkdir -p "$X/$d"
    "$REAL_RSYNC" -a --exclude 'build*/' --exclude '__pycache__/' --exclude 'cycle.log' --exclude 'cycle.out' "$REPO/$d/" "$X/$d/"
done
cp "$REPO/.gitignore" "$X/"
cp "$REPO/remote/linux-base/kat_check.py" "$X/remote/linux-base/"
cp "$REPO/prep/agy/qx10-fix.tmpl.md" "$X/prep/agy/"
"$REAL_RSYNC" -a "$REPO/remote/linux-base/work/src" "$REPO/remote/linux-base/work/acvp" "$X/remote/linux-base/work/"
git -C "$X" init -q
inject() {
    python3 -I -c '
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("OQS_KEM_decap(", "OQS_KEM_decaps(")
assert s.count("OQS_KEM_decaps(kem, ss_out, dummy_ct, dk_bytes)") == 1
open(p, "w").write(s.replace("OQS_KEM_decaps(kem, ss_out, dummy_ct, dk_bytes)", "OQS_KEM_decap(kem, ss_out, dummy_ct, dk_bytes)"))' \
        "$X/conformance/acvp/acvp_oqs.c"
}

bad=0
TGT=ssh:fakehost
run() {  # run <name> <expected stop reason> <env...>   (target: $TGT)
    local name="$1" want="$2"; shift 2
    inject
    env PATH="$T/bin:$PATH" FAKE_HOME="$T/home" FAKE_REAL_RSYNC="$REAL_RSYNC" FAKE_LOOP="$ST/fake-loop.sh" \
        FAKE_PASS="$REPO/remote/linux-base/results/x86_64" QNX_CYCLE_AGY_CMD="$ST/stub-agy.sh" QNX_CYCLE_POLL=1 "$@" \
        bash "$X/vm/cycle.sh" --target "$TGT" --repo "$X" > "$T/$name.out" 2>&1
    local got
    got=$(grep -o 'STOP reason=[a-z-]*' "$T/$name.out" | tail -1)
    if [ "$got" = "STOP reason=$want" ]; then echo "PASS $name: $got"; else echo "FAIL $name: want $want, got ${got:-nothing} (see ${T#"$REPO"/}/$name.out)"; bad=1; fi
}
run needsfix needs-fix STUB_MODE=fix
if ls "$X"/prep/agy/qx10-fix-*-r1.md > /dev/null 2>&1 && ! grep -q 'AGY r=' "$T/needsfix.out"; then
    echo "PASS needsfix: fix brief written, agy not started"
else echo "FAIL needsfix: no brief or agy started (see ${T#"$REPO"/}/needsfix.out)"; bad=1; fi
rm -f "$X"/prep/agy/qx10-fix-*.md
run paidguard paid-api-guard QNX_CYCLE_AGY=1 QNX_CYCLE_AGY_CMD=/nonexistent/agy-job.sh STUB_MODE=fix
grep -q 'ROUND r=' "$T/paidguard.out" && { echo "FAIL paidguard: a round started"; bad=1; }
run fix pass QNX_CYCLE_AGY=1 STUB_MODE=fix STUB_QUOTA="gemini-4-argon-high claude-opus-5-5-high"
if bash "$X/vm/cycle-check.sh" --repo "$X" > "$T/fix.check" 2>&1; then echo "PASS fix: cycle-check.sh PASS"
else echo "FAIL fix: cycle-check.sh (see ${T#"$REPO"/}/fix.check)"; bad=1; fi
run quota agy-quota QNX_CYCLE_AGY=1 STUB_MODE=fix STUB_QUOTA="gemini-4-argon-high claude-opus-5-5-high gemini-3.8-flash-high"
run noop same-error-twice QNX_CYCLE_AGY=1 STUB_MODE=touch STUB_EDIT=conformance/acvp/acvp_oqs.c
run scope agy-scope QNX_CYCLE_AGY=1 STUB_MODE=touch STUB_EDIT=pqcd/core/pqc_core.c
if bash "$X/vm/cycle-check.sh" --repo "$X" > "$T/scope.check" 2>&1; then echo "FAIL scope: cycle-check.sh passed"; bad=1
else echo "PASS scope: cycle-check.sh FAIL as expected"; fi
# host:<alias> (U1 fallback, qnx mode): stops before the kit when QX09 left no SDP or passing target-smoke there,
# and after preparing them runs like the VM with its evidence in evidence/raw/.
TGT=host:fakehost
run host-noprep infra STUB_MODE=fix
mkdir -p "$T/home/qnx800" "$T/home/qnx-env"
echo "# selftest placeholder, not the SDP" > "$T/home/qnx800/qnxsdp-env.sh"
echo "[selftest] RESULT target-smoke status=0 path=minimal accel=tcg-or-unknown" > "$T/home/qnx-env/target-smoke.txt"
run host-fix pass QNX_CYCLE_AGY=1 STUB_MODE=fix
ev=$(grep -o 'evidence=[^ ]*' "$T/host-fix.out" | tail -1); ev="${ev#evidence=}"
case "$ev" in
    evidence/raw/*) [ -f "$X/$ev/SUMMARY.json" ] && echo "PASS host-fix: evidence in $ev" \
        || { echo "FAIL host-fix: no SUMMARY.json in $ev"; bad=1; } ;;
    *) echo "FAIL host-fix: evidence went to '${ev:-nowhere}', want evidence/raw/"; bad=1 ;;
esac
if bash "$X/vm/cycle-check.sh" --repo "$X" > "$T/host.check" 2>&1 && grep -q 'free host' "$T/host.check"; then
    echo "PASS host-fix: cycle-check.sh PASS without a VM check"
else echo "FAIL host-fix: cycle-check.sh (see ${T#"$REPO"/}/host.check)"; bad=1; fi
[ "$bad" -eq 0 ] && echo "SELFTEST PASS" || echo "SELFTEST FAIL"
exit "$bad"
