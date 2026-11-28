#!/usr/bin/env bash
# Stub with the agy-job.sh interface (vm/cycle-selftest.sh).
#   STUB_MODE=fix     undo the injected error in conformance/acvp/acvp_oqs.c (what a correct fix does)
#   STUB_MODE=touch   append a comment to STUB_EDIT (a change that does not fix anything)
#   STUB_QUOTA="<models>"  these models answer with agy's quota error text (exit 3, no change)
set -euo pipefail
W=$(cd "$1" && pwd); O="$W/.agy"; mkdir -p "$O"; N="$O/stub-$(basename "$2" .md)-$3-$(date +%H%M%S)"
for m in ${STUB_QUOTA:-}; do
    if [ "$m" = "$3" ]; then
        echo "error: Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 1h2m3s." > "$N.err"
        : > "$N.md"; echo "exit 3" > "$N.status"; echo "$N"; exit 0
    fi
done
case "${STUB_MODE:-fix}" in
    fix) python3 -I -c 'import sys; p = sys.argv[1]; s = open(p).read(); open(p, "w").write(s.replace("OQS_KEM_decap(", "OQS_KEM_decaps("))' \
             "$W/conformance/acvp/acvp_oqs.c" ;;
    touch) printf '\n/* stub edit */\n' >> "$W/${STUB_EDIT:?}" ;;
esac
echo "stub $STUB_MODE" > "$N.md"; : > "$N.err"; echo "exit 0" > "$N.status"
echo "$N"
