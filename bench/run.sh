#!/usr/bin/env bash
# bench/run.sh: one measurement run of one configuration (bench/SPEC.md sections 3 to 5).
#
#   --where host    every process runs on this host (tool self-test and rehearsal, never evidence)
#   --where target  the service (pqcd-sockd or the /dev/pqc resource manager), diagd, cpuload and the OTA
#                   agent run on the QNX target through --target-ssh; the tester runs here and connects to
#                   --target-addr. Files the target writes are copied back with 'cat' over the same ssh.
#
# Order of one run: environment record, service start (sockd or devpqc), diagd at SCHED_FIFO 60 writing
# diagd.csv, cpuload at 40, OTA agent at 10, warmup, tester load (29 02 then 29 03 per authentication),
# service statistics, stop of the load generators and diagd, the negative suite once without load on a
# fresh diagd, then bench/collect.py writes summary.json. Values come from bench/SPEC.md; bench/run-all.sh
# passes them, this script has no measurement defaults.
#
# --auths N is the number of authentication attempts: each writes one 29-02 row to tester.csv, and a
# 29-03 row follows only after a positive 29 02 (QX06 ISSUES 1). collect.py reports both counts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON="${PYTHON:-python3} -I"

CONFIG=""; BIN_DIRS=(); KEYS_DIR=""; AUTHS=""; INTERVAL_MS=""; THREADS=""; SERVICE_PRIO=10
LOAD_BUSY_MS=""; LOAD_IDLE_MS=""; LOAD_THREADS=""; WARMUP_S=0; PORT=18029; P2_CLIENT_MARGIN_MS=""
HARD_TIMEOUT_MS=""; OTA_INTERVAL_MS=0; PENDING_MS=45; REPEAT_MS=4000; OUT_DIR=""; WHERE="host"
TARGET_SSH=""; TARGET_DIR=""; TARGET_ADDR=""; ENV_EXTRA=""

usage() {
    printf '%s\n' \
        "Usage: $0 --config direct|sockd|devpqc --keys <dir> --auths <N> --interval-ms <M> --threads <N>" \
        "          --load-busy-ms <B> --load-idle-ms <I> [--load-threads <K>] [--service-prio <P, default 10>]" \
        "          [--warmup-s <S>] [--port <18029>] --p2-client-margin-ms <X> [--hard-timeout-ms <H>]" \
        "          [--ota-interval-ms <0>] [--pending-ms <45>] [--repeat-ms <4000>] --out <dir>" \
        "          [--where host --bin <dir>]..." \
        "          [--where target --target-ssh '<ssh command prefix>' --target-dir <dir> --target-addr <ip>]" \
        "          [--env-extra <file appended to env.txt>]" >&2
    exit 64
}

CMDLINE=("$0" "$@")
need() { [[ $# -ge 2 ]] || usage; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --config) need "$@"; CONFIG="$2"; shift 2 ;;
        --bin) need "$@"; BIN_DIRS+=("$2"); shift 2 ;;
        --keys) need "$@"; KEYS_DIR="$2"; shift 2 ;;
        --auths) need "$@"; AUTHS="$2"; shift 2 ;;
        --requests) echo "--requests was renamed --auths (authentication attempts, QX06 ISSUES 1)" >&2; exit 64 ;;
        --interval-ms) need "$@"; INTERVAL_MS="$2"; shift 2 ;;
        --threads) need "$@"; THREADS="$2"; shift 2 ;;
        --service-prio|--sockd-prio) need "$@"; SERVICE_PRIO="$2"; shift 2 ;;
        --load-busy-ms) need "$@"; LOAD_BUSY_MS="$2"; shift 2 ;;
        --load-idle-ms) need "$@"; LOAD_IDLE_MS="$2"; shift 2 ;;
        --load-threads) need "$@"; LOAD_THREADS="$2"; shift 2 ;;
        --warmup-s) need "$@"; WARMUP_S="$2"; shift 2 ;;
        --port) need "$@"; PORT="$2"; shift 2 ;;
        --p2-client-margin-ms) need "$@"; P2_CLIENT_MARGIN_MS="$2"; shift 2 ;;
        --hard-timeout-ms) need "$@"; HARD_TIMEOUT_MS="$2"; shift 2 ;;
        --ota-interval-ms) need "$@"; OTA_INTERVAL_MS="$2"; shift 2 ;;
        --pending-ms) need "$@"; PENDING_MS="$2"; shift 2 ;;
        --repeat-ms) need "$@"; REPEAT_MS="$2"; shift 2 ;;
        --out) need "$@"; OUT_DIR="$2"; shift 2 ;;
        --where) need "$@"; WHERE="$2"; shift 2 ;;
        --target-ssh) need "$@"; TARGET_SSH="$2"; shift 2 ;;
        --target-dir) need "$@"; TARGET_DIR="$2"; shift 2 ;;
        --target-addr) need "$@"; TARGET_ADDR="$2"; shift 2 ;;
        --env-extra) need "$@"; ENV_EXTRA="$2"; shift 2 ;;
        *) usage ;;
    esac
done

[[ -n "$CONFIG" && -n "$KEYS_DIR" && -n "$AUTHS" && -n "$INTERVAL_MS" && -n "$LOAD_BUSY_MS" && -n "$LOAD_IDLE_MS" \
   && -n "$P2_CLIENT_MARGIN_MS" && -n "$OUT_DIR" ]] || usage
case "$CONFIG" in direct|sockd|devpqc) ;; *) usage ;; esac
case "$WHERE" in host|target) ;; *) usage ;; esac
# checked before anything is written, so a bad call leaves no output folder behind
if [[ "$CONFIG" != "direct" && -z "$THREADS" ]]; then echo "--threads is required for $CONFIG" >&2; exit 64; fi
if [[ "$WHERE" == "target" && ( -z "$TARGET_SSH" || -z "$TARGET_DIR" || -z "$TARGET_ADDR" ) ]]; then
    echo "--where target needs --target-ssh, --target-dir and --target-addr" >&2; exit 64
fi
if [[ "$CONFIG" == "devpqc" && "$WHERE" != "target" ]]; then
    echo "devpqc needs a QNX target (--where target), see bench/SPEC.md" >&2; exit 2
fi
if [[ -e "$OUT_DIR" ]]; then echo "Error: output directory $OUT_DIR already exists" >&2; exit 64; fi

RUN="$(basename "$OUT_DIR")"

# ---- the executing side: this host, or the target over ssh -----------------------------------------
if [[ "$WHERE" == "target" ]]; then
    set -f; TSSH=($TARGET_SSH); set +f     # word split, no globbing
    trun() { "${TSSH[@]}" "$1"; }
    TB="$TARGET_DIR/bin"; TK="$TARGET_DIR/keys"; TO="$TARGET_DIR/runs/$RUN"; ADDR="$TARGET_ADDR"; LISTEN=0.0.0.0
    SOCK_PATH="$TARGET_DIR/pqcd.sock"
    for b in diagd ota-agent cpuload; do trun "test -x $TB/$b" || { echo "Error: $TB/$b missing on the target" >&2; exit 1; }; done
    [[ "$CONFIG" != sockd ]] || trun "test -x $TB/pqcd-sockd" || { echo "Error: $TB/pqcd-sockd missing" >&2; exit 1; }
    [[ "$CONFIG" != devpqc ]] || trun "test -x $TB/pqcd" || { echo "Error: $TB/pqcd missing" >&2; exit 1; }
    DIAGD="$TB/diagd"; OTA_AGENT="$TB/ota-agent"; CPULOAD="$TB/cpuload"; PQCD_SOCKD="$TB/pqcd-sockd"; PQCD="$TB/pqcd"
    PQC_VECTORS="$TB/pqc-vectors"
else
    trun() { bash -c "$1"; }
    find_binary() {
        local d
        for d in ${BIN_DIRS[@]+"${BIN_DIRS[@]}"} "$REPO_ROOT"/build-mac/{pqcd,diag,ota-agent,bench} \
                 "$REPO_ROOT"/build-linux/{pqcd,diag,ota-agent,bench}; do
            if [[ -x "$d/$1" ]]; then echo "$d/$1"; return 0; fi
        done
        echo ""
    }
    DIAGD="$(find_binary diagd)"; OTA_AGENT="$(find_binary ota-agent)"; CPULOAD="$(find_binary cpuload)"
    PQCD_SOCKD="$(find_binary pqcd-sockd)"; PQCD=""; PQC_VECTORS="$(find_binary pqc-vectors)"
    if [[ -z "$DIAGD" || -z "$OTA_AGENT" || -z "$CPULOAD" ]]; then
        echo "Error: diagd, ota-agent or cpuload not found (--bin)" >&2; exit 1
    fi
    [[ "$CONFIG" != sockd || -n "$PQCD_SOCKD" ]] || { echo "Error: pqcd-sockd not found (--bin)" >&2; exit 1; }
    TK="$KEYS_DIR"; ADDR=127.0.0.1; LISTEN=127.0.0.1
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
if [[ "$WHERE" == "host" ]]; then
    TO="$OUT_DIR"
    SOCK_DIR="$(mktemp -d)"            # short path: sun_path is 104 or 108 bytes
    SOCK_PATH="$SOCK_DIR/pqcd.sock"
else
    trun "rm -r $TO > /dev/null 2>&1; rm -f $SOCK_PATH; mkdir -p $TO/ota-install"
fi

# ---- env.txt (SPEC 7: uname, cores, CPU model; the QEMU line and accel come from --env-extra) --------
{
    echo "timestamp_utc: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    echo "where: $WHERE"
    echo "config: $CONFIG"
    echo "run: $RUN"
    echo "tester_host_uname: $(uname -a)"
    echo "target_uname: $(trun 'uname -a' 2>&1 | head -1)"
    echo "target_cores: $(trun 'getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo unknown' 2>&1 | head -1)"
    echo "cpu_model: $(trun "grep -m1 -i -E '^(model name|hardware|cpu model)' /proc/cpuinfo 2>/dev/null | cut -d: -f2- || sysctl -n machdep.cpu.brand_string 2>/dev/null || true" 2>&1 | sed 's/^ *//' | head -1)"
    echo "git_head: $(git -C "$REPO_ROOT" rev-parse --verify -q HEAD 2>/dev/null || echo unknown)"
    echo "spec_sha256: $( (shasum -a 256 "$REPO_ROOT/bench/SPEC.md" 2>/dev/null || sha256sum "$REPO_ROOT/bench/SPEC.md" 2>/dev/null || echo 'none') | cut -d' ' -f1)"
    echo "python: $($PYTHON -c 'import sys; print(sys.version.split()[0])' 2>/dev/null || echo unknown)"
    echo "binaries: diagd=$DIAGD ota-agent=$OTA_AGENT cpuload=$CPULOAD service=$([[ $CONFIG == sockd ]] && echo "$PQCD_SOCKD" || { [[ $CONFIG == devpqc ]] && echo "$PQCD" || echo none; })"
    echo "cmdline: ${CMDLINE[*]}"
} > "$OUT_DIR/env.txt"
if [[ "$WHERE" == "target" ]]; then
    { echo "--- pidin info"; trun 'pidin info' 2>&1 || true; } >> "$OUT_DIR/env.txt"
fi
if [[ -n "$ENV_EXTRA" && -f "$ENV_EXTRA" ]]; then { echo "--- env extra"; cat "$ENV_EXTRA"; } >> "$OUT_DIR/env.txt"; fi

# ---- background processes on the executing side -------------------------------------------------------
BG=()
tbg() {  # tbg <log name in TO> <command...>: start in the background on the executing side, print the pid
    local log="$1"; shift
    if [[ "$WHERE" == "host" ]]; then
        "$@" > "$TO/$log" 2>&1 < /dev/null &
        echo $!
    else
        # all three streams redirected so the ssh call returns at once (no nohup: unverified on the image)
        trun "cd $TO || exit 1; $* > $TO/$log 2>&1 < /dev/null & echo \$!"
    fi
}
alive() { trun "kill -0 $1" > /dev/null 2>&1; }
stop_pid() {  # stop_pid <pid>: SIGTERM, then wait up to 5 s
    local i
    trun "kill $1" > /dev/null 2>&1 || return 0
    for i in $(seq 1 50); do alive "$1" || return 0; sleep 0.1; done
    trun "kill -9 $1" > /dev/null 2>&1 || true
}
cleanup() {
    local p
    for p in ${BG[@]+"${BG[@]}"}; do alive "$p" && stop_pid "$p"; done
    BG=()
    if [[ "$WHERE" == "host" && -n "${SOCK_DIR:-}" && -d "$SOCK_DIR" ]]; then rm -r -- "$SOCK_DIR"; SOCK_DIR=""; fi
}
trap cleanup EXIT

port_open() {
    $PYTHON -c 'import socket,sys
s=socket.socket(); s.settimeout(0.5)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); sys.exit(0)
except OSError:
    sys.exit(1)' "$ADDR" "$PORT"
}

# ---- service --------------------------------------------------------------------------------------------
KEYSPEC="0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk"
SVC_PID=""
case "$CONFIG" in
    sockd)
        SVC_PID=$(tbg service.log "$PQCD_SOCKD" -s "$SOCK_PATH" -t "$THREADS" -P "$SERVICE_PRIO" -k "$KEYSPEC")
        BG+=("$SVC_PID")
        for i in $(seq 1 50); do trun "test -S $SOCK_PATH" && break; sleep 0.1; done
        trun "test -S $SOCK_PATH" || { echo "Error: pqcd-sockd did not create $SOCK_PATH" >&2; exit 1; }
        DIAGD_BACKEND="sock:$SOCK_PATH"; OTA_BACKEND="sock:$SOCK_PATH" ;;
    devpqc)
        trun "test -e /dev/pqc/ctl" && { echo "Error: /dev/pqc/ctl exists before pqcd starts (stale pqcd)" >&2; exit 1; }
        SVC_PID=$(tbg service.log "$PQCD" -t "$THREADS" -P "$SERVICE_PRIO" -k "$KEYSPEC")
        BG+=("$SVC_PID")
        for i in $(seq 1 50); do trun "test -e /dev/pqc/ctl" && break; sleep 0.1; done
        trun "test -e /dev/pqc/ctl" || { echo "Error: pqcd did not attach /dev/pqc/ctl" >&2; exit 1; }
        DIAGD_BACKEND="devpqc:/dev/pqc/ctl"; OTA_BACKEND="devpqc:/dev/pqc/ctl" ;;
    direct)
        DIAGD_BACKEND="direct:$KEYSPEC"; OTA_BACKEND="direct:" ;;
esac
echo "service: config=$CONFIG backend=$DIAGD_BACKEND threads=${THREADS:-in-process} prio=$SERVICE_PRIO pid=${SVC_PID:-none}" >> "$OUT_DIR/env.txt"

DIAGD_PID=""
start_diagd() {  # start_diagd <csv name in TO>
    if port_open; then echo "Error: port $PORT already answers before diagd starts" >&2; exit 1; fi
    DIAGD_PID=$(tbg "diagd-${1%.csv}.log" "$DIAGD" -l "$LISTEN" -P "$PORT" -b "$DIAGD_BACKEND" -s 0 \
        -C "$TK/ca.der" -E "$TK/ecu.der" -p 60 -w "$PENDING_MS" -W "$REPEAT_MS" -o "$TO/$1")
    BG+=("$DIAGD_PID")
    local i
    for i in $(seq 1 100); do
        port_open && return 0
        alive "$DIAGD_PID" || { echo "Error: diagd exited before listening on $ADDR:$PORT" >&2; exit 1; }
        sleep 0.1
    done
    echo "Error: diagd did not listen on $ADDR:$PORT within 10 s" >&2; exit 1
}

# ---- 1. measured part ------------------------------------------------------------------------------------
start_diagd diagd.csv
LOAD_TH=(); [[ -z "$LOAD_THREADS" ]] || LOAD_TH=(-n "$LOAD_THREADS")
CPULOAD_PID=$(tbg cpuload.log "$CPULOAD" -p 40 ${LOAD_TH[@]+"${LOAD_TH[@]}"} -b "$LOAD_BUSY_MS" -i "$LOAD_IDLE_MS")
BG+=("$CPULOAD_PID")
OTA_PID=$(tbg ota.log "$OTA_AGENT" -b "$OTA_BACKEND" -k "$TK/ota-signer.pk" -i "$TO/ota-install" -p 10 -r 0 \
    -I "$OTA_INTERVAL_MS" -n -o "$TO/ota.csv" "$TK/ota-bundle")
BG+=("$OTA_PID")
[[ "$WARMUP_S" == "0" ]] || sleep "$WARMUP_S"

HT=(); [[ -z "$HARD_TIMEOUT_MS" ]] || HT=(--hard-timeout-ms "$HARD_TIMEOUT_MS")
$PYTHON "$REPO_ROOT/tester/uds_tester.py" load --host "$ADDR" --port "$PORT" --certs "$KEYS_DIR" \
    ${HT[@]+"${HT[@]}"} --count "$AUTHS" --interval-ms "$INTERVAL_MS" --label "$CONFIG" \
    --out "$OUT_DIR/tester.csv" 2> "$OUT_DIR/tester-load.log"
cat "$OUT_DIR/tester-load.log" >&2

# service view of the same period (devpqc: the text of /dev/pqc/stats; sockd: STATS over the socket)
if [[ "$CONFIG" == devpqc ]]; then
    trun "cat /dev/pqc/stats" > "$OUT_DIR/service-stats.txt" 2>&1 || true
elif [[ "$CONFIG" == sockd && -n "$PQC_VECTORS" ]]; then
    trun "$PQC_VECTORS stats -b sock:$SOCK_PATH" > "$OUT_DIR/service-stats.txt" 2>&1 || true
fi

stop_pid "$CPULOAD_PID"; stop_pid "$OTA_PID"; stop_pid "$DIAGD_PID"

# ---- 2. negative suite once, without load, on a fresh diagd ---------------------------------------------
start_diagd diagd-negative.csv
NEG_RC=0
$PYTHON "$REPO_ROOT/tester/uds_tester.py" negative --host "$ADDR" --port "$PORT" --certs "$KEYS_DIR" \
    ${HT[@]+"${HT[@]}"} --label "$CONFIG" --events "$OUT_DIR/events.jsonl" > "$OUT_DIR/negative.txt" || NEG_RC=$?
cat "$OUT_DIR/negative.txt"
echo "negative suite exit code: $NEG_RC" >> "$OUT_DIR/env.txt"
stop_pid "$DIAGD_PID"
cleanup
trap - EXIT

# ---- 3. copy the target files back -------------------------------------------------------------------------
if [[ "$WHERE" == "target" ]]; then
    for f in diagd.csv diagd-negative.csv ota.csv ota.log cpuload.log service.log diagd-diagd.log diagd-diagd-negative.log; do
        trun "test -f $TO/$f" 2>/dev/null && trun "cat $TO/$f" > "$OUT_DIR/$f"
    done
    trun "rm -r $TO" > /dev/null 2>&1 || true
fi

$PYTHON "$SCRIPT_DIR/collect.py" "$OUT_DIR" --out "$OUT_DIR/summary.json" \
    --p2-client-margin-ms "$P2_CLIENT_MARGIN_MS" --hist-csv-dir "$OUT_DIR"
