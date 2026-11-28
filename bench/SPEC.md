# Benchmark Specification

Status: complete, not frozen yet. It is frozen by `bench/freeze-spec.sh`, which commits this file and
creates the tag `spec-frozen`, no later than 2026-12-07 and before any target measurement. After the
freeze nothing in this file changes; deviations are listed in the results. `bench/check.py` refuses
results whose first `tester.csv` is older than the `spec-frozen` commit, and runs whose command line does
not carry the values of the `spec-params` block below.

All values were chosen on 2026-11-11, before any QNX target existed for this project, from the protocol
and the scenario only. Linux smoke runs (QX06) checked the tools; their numbers were not used.

## 1. Objective

Compare UDS 0x29 authentication requests against the P2 deadline when the same ML-DSA-65 service code
runs in three configurations on the same QNX 8.0 target, with the same background load.

## 2. Configurations

| Configuration | Description | Service dispatch | Worker threads (N) | Thread priority |
|---|---|---|---|---|
| direct | diagd links the service core (`-b direct:...`) | function call in the diagd thread | in process | the diagd thread (60) |
| sockd | Unix domain socket daemon (`pqcd-sockd -t 4 -P 10`) | socket, FIFO request queue | 4 | fixed 10 |
| devpqc | QNX resource manager (`pqcd -t 4 -P 10`, `/dev/pqc/ctl`) | QNX message passing to a thread pool | 4 | pool base 10; a pool thread handling a request runs at the client's priority (QNX documentation; checked on the target with `pidin` and the `prio_trace` lines of `/dev/pqc/stats`, and reported either way) |

- N = 4 in sockd and devpqc.
- The OTA agent uses the same service as diagd: `sock:` or `devpqc:`; in direct it has its own in-process
  core (`direct:` without keys, verify only).
- The ECU private key is inside the service process in sockd and devpqc, and inside diagd in direct.

## 3. Fixed conditions

| Parameter | Setting | Description |
|---|---|---|
| diagd priority | SCHED_FIFO 60 | all diagd threads that handle tester requests |
| OTA agent | SCHED_FIFO 10, back to back (`-r 0 -I 0 -n`) | verifies the signed bundle again and again without installing; it is the low priority bulk work that shares the service with diagd |
| cpuload | SCHED_FIFO 40, one thread per online core | periodic busy loop |
| cpuload duty cycle | busy 8 ms, idle 2 ms | 80 % of every 10 ms on every core. A heavy periodic load above the services (10) and below diagd (60). Chosen before any target run; it is not taken from a standard |
| Algorithm | ML-DSA-65 | CA, tester and ECU certificates and signatures, OTA bundle signature |
| OTA bundle payload | liboqs-0.16.0.tar.gz | the upstream release archive, signed with `ota/sign-bundle.sh` |
| ECU key | generated on the target with `pqc-keygen` | the private key never leaves the target |

Log volume (QX06 ISSUES 2): the OTA agent writes one `ota.log` line per verification. A run of about one
minute writes well under 1 MB; the lines are kept as raw output and `collect.py` groups them.

## 4. Timing deadlines

| Parameter | Value | Source or rule |
|---|---|---|
| P2Server_max | 50 ms | request received to start of the first response (final or 0x78), docs/PROTOCOL.md 4.1 (public secondary sources, not checked against ISO 14229-1) |
| P2*Server_max | 5000 ms | after a 0x78 until the next response, docs/PROTOCOL.md 4.1 (same sources) |
| Pending threshold | 45 ms | diagd sends 0x78 when the final response is not ready 45 ms after receipt (`diagd -w 45`) |
| Pending repeat | 4000 ms | diagd repeats 0x78 every 4000 ms (`diagd -W 4000`) |
| P2Client network margin | 5 ms | added to P2Server_max when the tester classifies a missing first response; tester and target share one virtual network on one host |

## 5. Execution parameters

| Parameter | Value | Description |
|---|---|---|
| Authentication attempts per run | 500 | each attempt writes one 29-02 row to `tester.csv`; a 29-03 row follows only after a positive 29 02 |
| Request interval | 100 ms | spacing between the start times of consecutive authentication attempts (tester `--interval-ms`); a late start is counted, not skipped |
| Warmup | 10 s | after service, diagd, cpuload and the OTA agent are running, before the first request |
| Repetitions | 3 runs per configuration | 1,500 attempts (1,500 29-02 rows) per configuration, 4,500 in total |
| Execution order | round 1: direct, sockd, devpqc; round 2: devpqc, sockd, direct; round 3: direct, sockd, devpqc | counterbalanced, 9 runs, unattended (`bench/run-all.sh`) |
| Tester placement | the build host (Linux), outside the QNX guest | TCP to the guest address of the QEMU network that `mkqnximage` sets up; the QEMU command line, accelerator and host CPU go to `env.txt` |
| Hard timeout | 10000 ms | `uds_tester.py --hard-timeout-ms`, a connection guard, not a verdict |
| Port | 18029 | diagd TCP port |

Machine readable copy of the values above (read by `bench/run-all.sh` and `bench/check.py`):

```spec-params
configs=direct,sockd,devpqc
order=direct,sockd,devpqc;devpqc,sockd,direct;direct,sockd,devpqc
auths_per_run=500
interval_ms=100
warmup_s=10
threads=4
service_prio=10
load_busy_ms=8
load_idle_ms=2
p2_ms=50
p2star_ms=5000
pending_ms=45
repeat_ms=4000
p2_client_margin_ms=5
hard_timeout_ms=10000
ota_interval_ms=0
port=18029
```

Each run, in this order (`bench/run.sh`): environment record, service start (sockd or devpqc), diagd at
SCHED_FIFO 60 writing `diagd.csv`, cpuload at SCHED_FIFO 40, OTA agent at SCHED_FIFO 10, warmup, tester
`load` (29 02 then 29 03 per authentication), service statistics (`/dev/pqc/stats` or the socket STATS
reply), stop of the load generators and diagd, then the negative suite once without load on a fresh diagd
(`diagd-negative.csv`, `events.jsonl`), then `bench/collect.py` writes `summary.json`.

## 6. Measurement definitions

All primary verdicts are evaluated on the host tester per UDS request (29 02 and 29 03 rows alike):

- final within P2: final response received with `final_ms <= 50` and `pending_count == 0`.
- needed 0x78: an intermediate 0x78 ResponsePending frame was received (`pending_count > 0`).
- P2* exceeded: (`pending_count > 0` and `max_pending_gap_ms > 5000`), or (`pending_count == 0` and
  (`first_ms` missing or `first_ms > 50 + 5`)).
- over 5000 ms: `final_ms > 5000` (reported next to P2* exceeded).
- negative: an NRC was received. unexpected: a 69 03 without returnValue 0x12.
- errors: `no_response` (hard timeout) or `conn_error`.

Percentiles (p50, p99, max) use the nearest-rank method over the final response times (`final_ms`).
The target side `diagd.csv` (`(t_final_ns - t_recv_ns) / 1e6`) is a secondary view.
OTA agent lines are grouped per result and reason (count, nearest-rank median and maximum of `verify_us`
and `total_us`); they show whether the low priority bulk work kept running and are not a verdict.

## 7. Reporting rules

- Every run is reported as produced: no outlier filtering, no exclusion, no rerun of a single
  configuration. A failed or missing run is listed with its cause.
- Raw files for every run stay under `bench/results/<run>/`: `tester.csv`, `diagd.csv`,
  `diagd-negative.csv`, `negative.txt`, `events.jsonl`, `ota.csv`, `ota.log`, `cpuload.log`,
  `service-stats.txt`, `env.txt`, `summary.json`, `hist-<config>.csv`. `bench/results/summary.json` is
  `collect.py` over all 9 runs.
- `env.txt` records `uname -a` of the target and of the tester host, the QEMU version and command line,
  KVM or TCG, the CPU model, the online core count and `pidin info`.
- Runs on macOS or Linux development hosts are tool self-tests and are never presented as results.
