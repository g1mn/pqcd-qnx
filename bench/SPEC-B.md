# Benchmark Specification B: RTOS contrast (frozen before the run, 2026-12-06)

Spec A (bench/SPEC.md) stays as it is. In spec A all three configurations met the 50 ms P2 budget in 100.0 % of
3,000 requests, so the deadline did not separate them: the load at FIFO 40 runs 8 ms and idles 2 ms in every
10 ms, and work at priority 10 finishes a signature in those gaps. Spec B removes the gaps.

## What changes from spec A

| Item | Spec A | Spec B |
|---|---|---|
| cpuload | FIFO 40, one thread per core, busy 8 ms, idle 2 ms | FIFO 40, one thread per core, busy 10 ms, idle 0 ms, 15 s (`cpuload -p 40 -b 10 -i 0 -d 15`) |
| Client | host tester over TCP to diagd at FIFO 60 (UDS 0x29) | `pqc-stress` on the target, one client thread at FIFO 60, sign then verify back to back for 10 s (`-c 1 -p 60 -t 10 -x 0 -D 50`) |
| Configurations | direct, sockd (fixed 10), devpqc (inherit) | the same three and devpqc -F (`_NTO_CHF_FIXED_PRIORITY`, pool fixed at 10) |
| Repetitions | 3 rounds of 3 configurations | 3 rounds of 4 configurations |
| Count | final response within 50 ms | sign round trips longer than 50 ms (`over_deadline`) |

Services: `-t 4 -P 10`, slot 0 ML-DSA-65 (the ECU key). The run is `QNX_SVC_CONTRAST=1` in `vm/svc.sh`
(output `evidence/rtos-contrast.txt`).

Why the client moved onto the target: in spec A even direct, which signs at priority 60, spreads over 0 to 10 ms
(histogram 1,085 / 381 / 152 / 167 / 165 / 211 / 224 / 312 / 226 / 71 / 6). That reads as the network path
running under 40 and waiting for the 2 ms gaps. With no gaps it would stop for every configuration. So spec B
measures the service round trip, not the tester to diagd round trip, and its numbers are not comparable with
spec A's.

## Prediction (written before the run)

- direct: no request over 50 ms.
- devpqc (inheritance): no request over 50 ms; the pool thread runs at the client's 60.
- devpqc -F: requests over 50 ms; the pool thread stays at 10 under the load at 40.
- sockd: requests over 50 ms; workers are fixed at 10. Its socket also goes through the network stack, so a miss
  here has two causes. devpqc -F is the clean contrast: same code as devpqc, only the channel flag differs.

A configuration passes when all 3 runs have 0 requests over 50 ms. The results are reported as they come,
including any that differ from the prediction. Limits as in spec A: QEMU with KVM, not real ECU timing.

## Harness changes after the freeze (prediction and pass rule unchanged)

1. Round 20261206-010109-svc: no data. The cpuload -d timer ran at the shell's priority and was starved by its own
   workers, so the load never stopped and the target hung. The timer now runs one step above the workers.
2. Round 20261206-015401-svc: the first sign request of a fixed priority service never completed inside the
   window, so it was not counted, and in one repetition the client's main thread (priority 10) lost the start race
   to the load in every configuration. Now pqc-stress `-w 2000` raises its main thread to 61, reads the public key
   before the load, and makes its first sign at 2 s; cpuload starts at 1 s; `-t 8` (signs from 2 s to 10 s, load
   from 1 s to 16 s). A starved request now completes after the load ends and counts as one round trip over 50 ms.
