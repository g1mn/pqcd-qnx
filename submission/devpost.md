# liboqs on QNX 8.0: post-quantum keys behind /dev/pqc

Category: Open-Source Contribution & Ports. Upstream: https://github.com/open-quantum-safe/liboqs (tag 0.16.0). Code: https://github.com/g1mn/pqcd-qnx. Pull request: #351 (https://github.com/qnx-ports/build-files/pull/351). Video: https://youtu.be/uAPtmZNesZU.

## The short version

- QNX runs in more than 275 million vehicles (this hackathon's page). Diagnostic logins and software updates on those cars depend on signatures, and RSA and elliptic-curve signatures are not quantum safe.
- NIST IR 8547 (October 2026, p. 15) deprecates RSA, ECDSA and EdDSA signatures after 2030 and disallows them after 2035. Its code signing section adds that a device whose signature check cannot be updated after manufacture should be built to require quantum-resistant signatures on its code if it may still be in use once quantum computers can break today's signatures.
- I ported liboqs 0.16.0, built with ML-KEM and ML-DSA only, to QNX 8.0. The ECU's ML-DSA-65 private key lives in one process, `pqcd`, a QNX resource manager at `/dev/pqc`. Apps ask it to sign or verify through QNX message passing and never hold the key.
- The demo is a UDS service 0x29 login. The tester sends its certificate, the ECU verifies it and signs the tester's challenge, and the answer is due within 50 ms (P2Server_max). If it is late, the ECU must send 0x78, "response pending". Meanwhile an update agent verifies a signed bundle on the same CPU at a lower priority.
- Measured on QNX 8.0 target, 1,500 logins per setup, with a priority 40 load on every core. Linking liboqs into the app answered 100.0% of requests within 50 ms, but every app then holds the key. A socket daemon answered 100.0% and needed 0 0x78 waits. `/dev/pqc` answered 100.0% with 0 waits. On the same target 180 of 180 NIST ACVP-Server vectors match, and a tampered update is rejected.

![Tester dashboard: every login request against the 50 ms line](img/1-dashboard.png)

## What runs on the target

![Architecture: tester, diagd, /dev/pqc, OTA agent, load](img/2-architecture.png)

- `diagd` runs at SCHED_FIFO 60 and answers the tester over TCP. For 0x29 it asks `/dev/pqc` to verify the tester's certificate and to sign the challenge with the ECU key.
- `pqcd` registers `/dev/pqc/ctl` and `/dev/pqc/stats` with `resmgr_attach` and serves requests from a pool of 4 threads (`thread_pool_create`). The QNX docs say a server thread that receives a message runs at the sender's priority, so the login should be served at 60 and the update agent's work at 10.
- On the target a client at 60 was served at 60 in all 29,129 traced requests. A thread serving a client at 10 kept its assigned priority of 10 but was sometimes seen at 60. The trace reads the priority while the thread holds the lock on `/dev/pqc/ctl`, and when a thread serving the client at 60 waits for that lock, QNX raises the holder to 60 (mutex priority inheritance). A probe build in round `20261119-181729-svc` read the priority three times per request. It caught the rise in 63 of 28,503 requests from the client at 10, each time while the lock was held and a higher priority thread was waiting for it. After the lock was released, and after the crypto call, those requests ran at 10 every time. `bench/SPEC.md` asks for the priority to be reported either way, so stage 2 reports it and does not judge it. On a fixed priority channel the client at 60 was served at 10 and the client at 10 at 10.
- `ota-agent` runs at SCHED_FIFO 10 and verifies a signed bundle, the liboqs 0.16.0 release archive, again and again through the same service. A copy with one byte changed is REJECTED.
- A load generator runs at SCHED_FIFO 40 on every core, busy 8 ms out of every 10 ms.

## Why a resource manager

I compared three setups with the same service code, the same 4 worker threads and the same load. Only the path from the app to the service changes.

| Setup | Where the key lives | Requests | Within 50 ms | 0x78 waits | p50 | p99 | Max |
|---|---|---|---|---|---|---|---|
| liboqs linked into `diagd` | every app that signs | 3,000 | 100.0% | 0 | 2.2 ms | 9.3 ms | 10.2 ms |
| socket daemon, workers at fixed priority 10 | service process | 3,000 | 100.0% | 0 | 6.0 ms | 10.3 ms | 12.6 ms |
| `/dev/pqc`, pool threads at the caller's priority | service process | 3,000 | 100.0% | 0 | 1.4 ms | 8.4 ms | 14.6 ms |

The measurement spec (`bench/SPEC.md`) fixes the load, the 50 ms and 5000 ms limits and the request count.
It was committed and tagged `spec-frozen` (4d498879e1) before the first target run, and `bench/check.py` refuses any result file older than that tag.

The key scan backs up the first column. After one login on each app, a scan of process memory does not find the ECU key in `diagd` when it uses the service (ABSENT), and finds it in `diagd` when it links liboqs (FOUND).

### With no idle time

In the first spec (`bench/SPEC.md`) the load leaves 2 ms of every 10 ms idle, and all three setups met the 50 ms limit. A second spec (`bench/SPEC-B.md`, prediction committed and tagged `spec-b-frozen` before the run) removes the idle time: SCHED_FIFO 40 on both cores of the target and a client at 60 on the target that signs back to back. `pqcd -F` is the same `/dev/pqc` code on a fixed priority channel, so priority inheritance is the only difference.

| Setup | Thread that signs | Requests over 50 ms, each of 3 runs | Requests per run | Longest |
|---|---|---|---|---|
| liboqs linked into the client | client, 60 | 0 | 10,290 to 10,397 | 4.7 ms |
| `/dev/pqc`, pool threads at the caller's priority | pool thread, 60 | 0 | 10,066 to 10,150 | 3.5 ms |
| `/dev/pqc` on a fixed priority channel (`-F`) | pool thread, 10 | 1 | 1 | 14.1 s |
| socket daemon, workers at fixed priority 10 | worker, 10 | 1 | 1 | 14.1 s |

With priority inheritance `/dev/pqc` answered at least 10,066 sign requests per run and none took over 50 ms. On the fixed priority channel its first request waited 14.1 seconds, until the load stopped, in every run. The result matches the prediction. These are round trips inside the target, not the tester's logins in the first table, and the timing is QEMU's, not an ECU's.

![Same /dev/pqc code: priority inheritance against a fixed priority 10 channel](img/5-rtos-contrast.png)

![Results table](img/3-results.png)

## Checked against answers from someone else

AI agents wrote much of this code, so checking it takes longer than writing it. Every result below is compared with answers that someone else produced.

- liboqs's own tests pass 6 of 6 on the QNX target, and the known answer test hashes match 12 of 12.
- NIST ACVP-Server public vectors for ML-KEM-768 and ML-DSA-65 on the QNX target: 180 of 180 match. A copy with one bit flipped in every expected value matches 0 of 180. ML-DSA signature verification through `/dev/pqc`: 15 of 15, and 0 for the flipped copy. These are public test vectors, not a CAVP certification.
- 51 of 51 ML-DSA-44, ML-DSA-65 and ML-DSA-87 certificates from 17 implementations in the IETF hackathon pqc-certificates repository verify through `/dev/pqc`, and all 102 tampered copies fail. OpenSSL 3.5.9 on the host reaches the same verdict on 51 of 51.
- 10 of 10 login cases get the expected answer: the valid login is accepted, and every bad one, from a tampered signature to an expired certificate, gets its negative response code.
- 8 clients sending 800 requests at once: 800 correct, 0 tampered signatures accepted.

![Service statistics read from /dev/pqc/stats](img/4-target-stats.png)

## QNX connection evidence

| What | Code | Output | Evidence file |
|---|---|---|---|
| QNX 8.0 target | `vm/target-smoke.sh` (`uname -a`, a qcc built hello) | `QNX qnx-pqc 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`, `built with qcc, __QNX__=800` | `evidence/raw/2026-11-16-env/target-uname.txt`, `hello.txt` |
| liboqs built with qcc | `port/toolchain/qnx-x86_64.cmake`, `port/build-liboqs.sh --host qnx-x86_64` | CMake: `The C compiler identification is QCC 12.2.0` | `evidence/raw/20261116-223856-r1/build.log`, `env.txt` |
| liboqs tests, KAT, ACVP on the target | upstream `tests/test_kem.c`, `tests/test_sig.c`, `conformance/acvp/acvp_oqs.c`, run by `vm/loop.sh` | `TEST`, `KAT`, `CASE` lines | `evidence/raw/20261116-223856-r1/` (`tests.txt`, `kat.txt`, `acvp.txt`, `acvp-selftest.txt`) |
| `/dev/pqc` resource manager | `pqcd/qnx/pqcd_resmgr.c` (`resmgr_attach`, `pqc_io_devctl`, `thread_pool_create`) | `cat /dev/pqc/stats` | `evidence/devpqc-stats.txt` |
| Caller priority in the server thread | `pqcd_resmgr.c` (`trace_prio`, `sched_curpriority`), `pidin` | `prio_trace client_prio 60 ... thread_prio_max 60` | `evidence/pidin-priority.txt` |
| Why a client at 10 showed 60 | `pqcd_resmgr.c` built with `-DPQCD_PRIO_PROBE` (`probe_point`, lock waiter count) | `prio_probe point A_locked ...` | `evidence/raw/20261119-181729-svc/pidin-priority.txt` |
| Key only in the service | `pqcd/tools/pqc_keyscan.c` (`/proc/<pid>/ctl`, `/proc/<pid>/as`) | `KEYSCAN ... ABSENT` | `evidence/keyscan.txt` |
| Login against the deadline | `diag/`, `tester/uds_tester.py`, `bench/run-all.sh`, `bench/collect.py` | one CSV row per request | `bench/results/summary.json` |

Every number on this page is recounted from those raw files by `conformance/stage1.py`, `conformance/stage2.py` and `bench/check.py`.

## Why liboqs when OpenSSL 3.5 has ML-DSA

OpenSSL 3.5 does implement ML-DSA. On the target I wanted a small C library with just ML-KEM and ML-DSA, no OpenSSL dependency and its own known answer tests that run on QNX, and I wanted OpenSSL 3.5.9 on the host as a second implementation to check the same certificates against.

## Limits

- The target is QEMU x86_64 (KVM), not an ECU. Timing on real hardware will differ.
- The messages follow UDS 0x29 over plain TCP. This is not DoIP, and the message layouts and the 50 ms and 5000 ms values come from public UDS references, not from the ISO 14229 text.
- This is not secure boot. `pqcd` starts from the shell and nothing checks binaries at boot.
- The ECU key sits in process memory, not in an HSM or TPM.
- ACVP-Server vectors are public test data. Passing them is not a certification.

## What failed and what changed

- My first plan verified a signed command every 10 ms against a deadline I picked myself. I replaced it with the 0x29 login, which needs the ECU's private key and comes with a deadline UDS already defines.
- The plan compared against a single-thread socket daemon. Any thread pool would beat that, so the comparison would have said nothing about QNX. The socket daemon I built has the same 4 threads as `pqcd`.
- The first key scanner sent `DCMD_PROC_MAPINFO` to `/proc/<pid>/as`. Before the first qcc build I checked every QNX call in `pqcd/` against the QNX SDP 8.0 documentation (`docs/qnx-api-doccheck-2026-11-12.json`), which routes that request to `/proc/<pid>/ctl`. The same pass added the channel flags a resource manager needs and kept the thread pool attributes alive for the life of the pool.
- QNX SDP 8.0 does not install on macOS or ARM, so all builds run on a Linux x86_64 host.
- Copying rehearsal results with `cp -R` reset the file times, which would have weakened the check that the spec was frozen before the first measurement. The copy keeps times now.

## How I used AI

AI use: AI coding agents (Gemini through the Antigravity CLI, and Claude Code) drafted much of the code, the scripts and this text; I reviewed the changes and ran every check myself. Two suggestions I threw out after reading the QNX 8.0 docs:

- "The resource manager layer does not lock the attribute, so stop releasing it around the crypto call." The default `iofunc_lock_ocb_default` does call `iofunc_attr_lock`, so the release and relock stay; without them the pool's requests would queue behind that one lock.
- "`dispatch_create_channel` does not exist in 8.0." It does, and `pqcd -F` uses it for the fixed priority comparison channel.

The logo art is an AI-generated image (FLUX.1 schnell), and the video narration is an AI-generated voice (Supertonic).

Review also caught bugs in the drafts. The first ACVP driver skipped malformed rows and treated an unparsable signature as a correct rejection, so a broken vector file could still pass; now both count as failures and the run fails if the case count is short. The diagnostic app copied the certificate's public key into a fixed buffer without a length check. The first `io_read` handler used an offset field that QNX keeps in the OCB, not in the message.

## Build it yourself

`README.md` has the steps: QNX SDP 8.0 on a Linux x86_64 host, qcc, a QEMU x86_64 image from `mkqnximage`, then `vm/loop.sh` and `vm/svc.sh` on the target. liboqs is fetched from the upstream tag and checked by SHA-256, not copied into the repository. MIT license.
