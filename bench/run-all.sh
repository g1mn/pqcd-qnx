#!/usr/bin/env bash
# bench/run-all.sh: the whole measurement of bench/SPEC.md, unattended: 9 runs in the SPEC order, then
# bench/collect.py over all of them. Every value comes from the spec-params block of bench/SPEC.md.
#
#   bench/run-all.sh --keys <dir> --results <dir> [run.sh placement options...]
#     host rehearsal:  --where host --bin <dir> [--bin <dir>]... [--configs direct,sockd]
#     QNX target:      --where target --target-ssh '<ssh prefix>' --target-dir <dir> --target-addr <ip>
#                      [--env-extra <file>]
#
# --results must not exist. The real measurement writes bench/results/ (checked by bench/check.py);
# rehearsals write anywhere else. --configs keeps only some configurations (a host has no devpqc);
# check.py treats such a set as incomplete.
# Exit: 0 all runs finished (results are what they are), 1 a run failed (later runs still run), 64 usage.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SPEC="$SCRIPT_DIR/SPEC.md"
KEYS=""; RESULTS=""; ONLY=""; PASS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keys) KEYS="${2:-}"; shift 2 ;;
        --results) RESULTS="${2:-}"; shift 2 ;;
        --configs) ONLY="${2:-}"; shift 2 ;;
        --where|--bin|--target-ssh|--target-dir|--target-addr|--env-extra) PASS+=("$1" "${2:-}"); shift 2 ;;
        *) echo "unknown option $1" >&2; exit 64 ;;
    esac
done
[[ -n "$KEYS" && -n "$RESULTS" ]] || { echo "usage: $0 --keys <dir> --results <dir> [run.sh placement options]" >&2; exit 64; }
[[ ! -e "$RESULTS" ]] || { echo "$RESULTS already exists" >&2; exit 64; }
grep -q '____' "$SPEC" && { echo "SPEC.md still has blanks" >&2; exit 64; }

# spec-params block -> P_<key>
while IFS='=' read -r k v; do
    [[ "$k" =~ ^[a-z0-9_]+$ ]] || continue
    printf -v "P_$k" '%s' "$v"
done < <(awk '/^```spec-params/{on=1; next} /^```/{on=0} on' "$SPEC")
for k in order auths_per_run interval_ms warmup_s threads service_prio load_busy_ms load_idle_ms \
         pending_ms repeat_ms p2_client_margin_ms hard_timeout_ms ota_interval_ms port; do
    v="P_$k"; [[ -n "${!v:-}" ]] || { echo "spec-params has no $k" >&2; exit 64; }
done

mkdir -p "$RESULTS"
RESULTS="$(cd "$RESULTS" && pwd)"
LOG="$RESULTS/run-all.log"
echo "start $(date -u +%Y-%m-%dT%H:%M:%SZ) spec_sha256 $( (shasum -a 256 "$SPEC" 2>/dev/null || sha256sum "$SPEC") | cut -d' ' -f1)" > "$LOG"

rc_all=0; n=0; dirs=()
set -f; ROUNDS=(${P_order//;/ }); set +f
for r in "${!ROUNDS[@]}"; do
    set -f; CFGS=(${ROUNDS[$r]//,/ }); set +f
    for c in "${CFGS[@]}"; do
        if [[ -n "$ONLY" && ",$ONLY," != *",$c,"* ]]; then echo "skip $c (not in --configs)" >> "$LOG"; continue; fi
        n=$((n + 1))
        d="$RESULTS/$(printf '%02d' "$n")-$c-r$((r + 1))"
        echo "run $n $c round $((r + 1)) start $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LOG"
        bash "$SCRIPT_DIR/run.sh" --config "$c" --keys "$KEYS" --auths "$P_auths_per_run" \
            --interval-ms "$P_interval_ms" --threads "$P_threads" --service-prio "$P_service_prio" \
            --load-busy-ms "$P_load_busy_ms" --load-idle-ms "$P_load_idle_ms" --warmup-s "$P_warmup_s" \
            --port "$P_port" --p2-client-margin-ms "$P_p2_client_margin_ms" --hard-timeout-ms "$P_hard_timeout_ms" \
            --ota-interval-ms "$P_ota_interval_ms" --pending-ms "$P_pending_ms" --repeat-ms "$P_repeat_ms" \
            --out "$d" "${PASS[@]}" > "$RESULTS/$(basename "$d").log" 2>&1
        rc=$?
        echo "run $n $c round $((r + 1)) exit $rc $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LOG"
        [[ "$rc" -eq 0 ]] || rc_all=1
        [[ -f "$d/tester.csv" ]] && dirs+=("$d")
    done
done

if [[ ${#dirs[@]} -gt 0 ]]; then
    python3 -I "$SCRIPT_DIR/collect.py" "${dirs[@]}" --out "$RESULTS/summary.json" \
        --p2-client-margin-ms "$P_p2_client_margin_ms" --hist-csv-dir "$RESULTS" > "$RESULTS/collect.txt" 2>&1 || rc_all=1
    cat "$RESULTS/collect.txt"
fi
echo "end $(date -u +%Y-%m-%dT%H:%M:%SZ) runs ${#dirs[@]} exit $rc_all" >> "$LOG"
exit "$rc_all"
