#!/usr/bin/env bash
# Host runner for liboqs NIST ACVP test suite.
# Usage:
#   conformance/acvp/run.sh --kit DIR --out DIR [--bin PATH] [--no-extract] [--prepare-only] [--summarize-only] [-h]
# Exit: 0 when acvp.txt has FAIL 0, acvp-selftest.txt has PASS 0 and both cover every case row; 1 otherwise; 64 usage.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
KIT_DIR="${KAT_KIT:-$HOME/work/pqc-2026/prep/kat}"
OUT_DIR=""
BIN_PATH=""
NO_EXTRACT=0
PREPARE_ONLY=0
SUMMARIZE_ONLY=0

usage() {
    cat << 'EOF'
Usage: conformance/acvp/run.sh --kit DIR --out DIR [OPTIONS]

Options:
  --kit DIR           Path to KAT kit directory (default: $KAT_KIT or $HOME/work/pqc-2026/prep/kat)
  --out DIR           Path to output directory (required)
  --bin PATH          Path to acvp_oqs executable
  --no-extract        Skip running extract.py against kit cases
  --prepare-only      Prepare test cases and mutated cases only without running tests
  --summarize-only    Do not prepare or run; judge existing OUT/acvp.txt and OUT/acvp-selftest.txt
                      (for outputs produced on the QNX target and copied back)
  -h, --help          Show this help message and exit
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --kit)
            [ $# -ge 2 ] || { echo "ERROR: --kit requires an argument" >&2; exit 64; }
            KIT_DIR="$2"
            shift 2
            ;;
        --out)
            [ $# -ge 2 ] || { echo "ERROR: --out requires an argument" >&2; exit 64; }
            OUT_DIR="$2"
            shift 2
            ;;
        --bin)
            [ $# -ge 2 ] || { echo "ERROR: --bin requires an argument" >&2; exit 64; }
            BIN_PATH="$2"
            shift 2
            ;;
        --no-extract)
            NO_EXTRACT=1
            shift
            ;;
        --prepare-only)
            PREPARE_ONLY=1
            shift
            ;;
        --summarize-only)
            SUMMARIZE_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            exit 64
            ;;
    esac
done

if [ -z "$OUT_DIR" ]; then
    echo "ERROR: --out is required" >&2
    exit 64
fi

CASES_DIR="$OUT_DIR/cases"
MUTATED_DIR="$OUT_DIR/cases-mutated"
ACVP_TXT="$OUT_DIR/acvp.txt"
SELFTEST_TXT="$OUT_DIR/acvp-selftest.txt"
NORM_RC=""
SELF_RC=""

if [ "$SUMMARIZE_ONLY" -eq 0 ]; then

if [ ! -d "$KIT_DIR" ]; then
    echo "ERROR: Kit directory not found at $KIT_DIR" >&2
    exit 64
fi

# Step 1: Re-extract cases if requested
if [ "$NO_EXTRACT" -eq 0 ]; then
    echo "Extracting ACVP cases from kit JSON sources..."
    python3 -I "$KIT_DIR/lib/extract.py"
fi

# Step 2: Copy test cases into output directory (generated data, never committed)
mkdir -p "$CASES_DIR" "$MUTATED_DIR"

echo "Copying test case TSVs from $KIT_DIR/cases/ to $CASES_DIR/..."
cp "$KIT_DIR"/cases/*.tsv "$CASES_DIR/"

# Step 3: Generate mutated test cases for self-testing
echo "Generating mutated test cases in $MUTATED_DIR/..."
python3 -I "$KIT_DIR/lib/mutate.py" "$CASES_DIR" "$MUTATED_DIR"

# Step 4: Compute pre-hash values for both case sets
PREHASH_SCRIPT="$SCRIPT_DIR/prehash_ph.py"
echo "Computing pre-hash values for $CASES_DIR..."
python3 -I "$PREHASH_SCRIPT" "$CASES_DIR"

echo "Computing pre-hash values for $MUTATED_DIR..."
python3 -I "$PREHASH_SCRIPT" "$MUTATED_DIR"

# Step 5: Check if prepare-only mode is active
if [ "$PREPARE_ONLY" -eq 1 ]; then
    echo "Cases prepared successfully in $OUT_DIR."
    exit 0
fi

if [ -z "$BIN_PATH" ]; then
    echo "ERROR: --bin is required when --prepare-only is not specified" >&2
    exit 64
fi

if [ ! -x "$BIN_PATH" ]; then
    echo "ERROR: acvp_oqs binary not found or not executable at $BIN_PATH" >&2
    exit 64
fi

# Step 6: Execute test harness against normal and mutated cases
COMMIT_HASH=$(sed -n 's/^commit: *//p' "$KIT_DIR/vectors/SOURCE.md" 2>/dev/null | head -1)
COMMIT_HASH="${COMMIT_HASH:-unknown}"

run_case_set() {
    local target_cases="$1"
    local output_file="$2"

    local t_start
    local t_end
    t_start=$(date +%s)

    {
        echo "# KAT liboqs ACVP ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
        echo "# vectors: NIST ACVP-Server $COMMIT_HASH / cases: $target_cases"
        echo "$ $BIN_PATH $target_cases"
    } > "$output_file"

    set +e
    "$BIN_PATH" "$target_cases" >> "$output_file" 2>&1
    local rc=$?
    set -e

    t_end=$(date +%s)
    echo "# exit=$rc, $((t_end - t_start))s" >> "$output_file"
    LAST_RC=$rc
    return 0
}

echo "Running ACVP verification ($ACVP_TXT)..."
run_case_set "$CASES_DIR" "$ACVP_TXT"
NORM_RC=$LAST_RC

echo "Running ACVP self-test with mutated cases ($SELFTEST_TXT)..."
run_case_set "$MUTATED_DIR" "$SELFTEST_TXT"
SELF_RC=$LAST_RC

fi # end of: not --summarize-only

# Step 7: Parse and summarize results
for f in "$ACVP_TXT" "$SELFTEST_TXT"; do
    if [ ! -f "$f" ]; then
        echo "ERROR: result file missing: $f" >&2
        exit 1
    fi
done

# Exit code from the '# exit=N, Ts' trailer when the run happened elsewhere (QNX target).
trailer_rc() { sed -n 's/^# exit=\([0-9][0-9]*\),.*/\1/p' "$1" | tail -1; }
[ -n "$NORM_RC" ] || NORM_RC=$(trailer_rc "$ACVP_TXT")
[ -n "$SELF_RC" ] || SELF_RC=$(trailer_rc "$SELFTEST_TXT")

# Expected cases = data rows in the kit TSVs (the *_ph.tsv file repeats the prehash rows).
count_rows() {
    local dir="$1" n=0 f c
    for f in "$dir"/*.tsv; do
        case "$f" in *_ph.tsv) continue ;; esac
        [ -f "$f" ] || continue
        c=$(grep -v -c -e '^#' -e '^$' "$f" || true)
        n=$((n + c))
    done
    echo "$n"
}

# Only per-case lines count: 'CASE <test> <tcId> PASS|FAIL|N/A ...'
count_case() { grep -E -c "^CASE [^ ]+ [^ ]+ $1( |\$)" "$2" 2>/dev/null || true; }

norm_exp=$(count_rows "$CASES_DIR")
self_exp=$(count_rows "$MUTATED_DIR")

norm_pass=$(count_case PASS "$ACVP_TXT")
norm_fail=$(count_case FAIL "$ACVP_TXT")
norm_na=$(count_case 'N/A' "$ACVP_TXT")
norm_tot=$((norm_pass + norm_fail + norm_na))

self_pass=$(count_case PASS "$SELFTEST_TXT")
self_fail=$(count_case FAIL "$SELFTEST_TXT")
self_na=$(count_case 'N/A' "$SELFTEST_TXT")
self_tot=$((self_pass + self_fail + self_na))

echo "================ ACVP Results Summary ================"
printf "Normal cases  (%s): %d total of %d rows | %d PASS | %d FAIL | %d N/A | exit=%s\n" \
    "$ACVP_TXT" "$norm_tot" "$norm_exp" "$norm_pass" "$norm_fail" "$norm_na" "${NORM_RC:-unknown}"
printf "Mutated cases (%s): %d total of %d rows | %d PASS | %d FAIL | %d N/A | exit=%s\n" \
    "$SELFTEST_TXT" "$self_tot" "$self_exp" "$self_pass" "$self_fail" "$self_na" "${SELF_RC:-unknown}"

# Pass condition: acvp.txt FAIL 0, acvp-selftest.txt PASS 0, every case row reported in both,
# normal run exit 0, self-test exit 0 or 1 (1 is expected there; anything else is a crash).
status=0
if [ "$norm_fail" -ne 0 ]; then
    echo "EVALUATION FAILURE: Normal cases produced $norm_fail failure(s) (expected 0)." >&2
    status=1
fi

if [ "$self_pass" -ne 0 ]; then
    echo "EVALUATION FAILURE: Mutated cases produced $self_pass pass(es) (expected 0)." >&2
    status=1
fi

if [ "$norm_exp" -eq 0 ] || [ "$norm_tot" -ne "$norm_exp" ]; then
    echo "EVALUATION FAILURE: acvp.txt reports $norm_tot cases, $CASES_DIR has $norm_exp rows." >&2
    status=1
fi

if [ "$self_exp" -eq 0 ] || [ "$self_tot" -ne "$self_exp" ]; then
    echo "EVALUATION FAILURE: acvp-selftest.txt reports $self_tot cases, $MUTATED_DIR has $self_exp rows." >&2
    status=1
fi

if [ -n "$NORM_RC" ] && [ "$NORM_RC" != "0" ]; then
    echo "EVALUATION FAILURE: normal run exit code $NORM_RC (expected 0)." >&2
    status=1
fi

if [ -n "$SELF_RC" ] && [ "$SELF_RC" != "0" ] && [ "$SELF_RC" != "1" ]; then
    echo "EVALUATION FAILURE: self-test run exit code $SELF_RC (crash or usage error)." >&2
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "SUCCESS: All verification checks and self-tests passed."
    exit 0
else
    echo "FAILURE: Validation criteria not satisfied." >&2
    exit 1
fi
