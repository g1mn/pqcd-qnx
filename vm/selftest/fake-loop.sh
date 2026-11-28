#!/bin/bash
# Canned vm/loop.sh round (vm/cycle-selftest.sh), run in the fake remote loop folder. While the injected error
# is in the pushed acvp_oqs.c the round fails at build like the 11-11 01:02 rehearsal; otherwise it passes
# with the QX03 x86_64 Linux result files. The real vm/loop-summary.py writes SUMMARY.json.
ID="$1"; OUT="out/$ID"; mkdir -p "$OUT"
if grep -q 'OQS_KEM_decap(' src/conformance/acvp/acvp_oqs.c; then
    printf 'env\tPASS\tlinux\nfetch\tPASS\tcanned\nbuild\tFAIL\texit 1\npqcd\tPASS\tcanned\n' > "$OUT/stages.tsv"
    printf '%s\n' "Compiling ACVP harness binary (acvp_oqs)..." \
        "$PWD/src/conformance/acvp/acvp_oqs.c:636:33: error: implicit declaration of function 'OQS_KEM_decap'; did you mean 'OQS_KEM_decaps'? [-Wimplicit-function-declaration]" \
        > "$OUT/build.log"
else
    for f in env.txt fetch.txt cmake-args.txt cmakecache.txt oqsconfig.h build.log bins.txt build-status.txt tests.txt \
             test_kem.log test_sig.log kat.txt speed_kem.txt speed_sig.txt acvp.txt acvp-selftest.txt acvp-summary.txt; do
        cp "$FAKE_PASS/$f" "$OUT/"
    done
    for s in env fetch build pqcd target push tests kat speed acvp; do printf '%s\tPASS\tcanned\n' "$s"; done > "$OUT/stages.tsv"
fi
python3 -I src/vm/loop-summary.py "$PWD/$OUT" rehearsal > "$OUT/summary.txt" 2>&1
date -u '+%Y-%m-%dT%H:%M:%SZ' > "$OUT/DONE"
