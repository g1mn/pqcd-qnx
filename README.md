<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="submission/brand/lockup-dark.png">
    <img src="submission/brand/lockup-light.png" alt="pqcd" width="420">
  </picture>
</p>

# liboqs on QNX 8.0 with a /dev/pqc resource manager

**Post-quantum signing for QNX, kept inside one process.** QNX Global Hackathon 2026, Open-Source Contribution & Ports.
Video: https://youtu.be/26lN_vxnaBI. Submission text: `submission/devpost.md`.

On the QNX 8.0 target (QEMU x86_64, KVM) all three setups answered 3,000 of 3,000 requests within the 50 ms deadline
with 0 waits (0x78). Linking liboqs into the app puts the ECU key in every app; `/dev/pqc` keeps it in one process
(key scan: ABSENT in the app, FOUND in the service). liboqs matches 180 of 180 NIST ACVP-Server vectors on the same target.

![Tester dashboard on the QNX 8.0 target: every request against the 50 ms line](submission/img/1-dashboard.png)

<!-- status:begin -->
Stage 1 passed on the QNX 8.0 target (QEMU x86_64, KVM, round `20261116-223856-r1`, verdict in `evidence/stage1.json`): liboqs built with qcc passes its KEM and signature tests (6/6), matches the known answer hashes (12/12) and matches 180 of 180 ACVP-Server vectors for ML-KEM-768 and ML-DSA-65 (a copy with flipped answers matches 0/180). The `/dev/pqc` service round `20261119-173057-svc` ran on the same target after `bench/SPEC.md` was frozen (tag `spec-frozen`): all three setups answered 3000 of 3000 requests (1500 logins each) within 50 ms under the SPEC load, with no 0x78 waits (`bench/results/summary.json`, `bench/check.py` pass). `conformance/stage2.py` passes 28 of 28 checks (`evidence/stage2.json`). It reports the priority pattern without judging it, as `bench/SPEC.md` section 2 says: requests from a client at 60 were always served at 60, and a thread serving a priority 10 request (assigned 10) was seen above 10, at most 60, only while it held the `/dev/pqc/ctl` lock that a higher priority thread was waiting for (probe round `20261119-181729-svc`, 63 of 28503 requests), which is QNX mutex priority inheritance. Every value comes from files in `evidence/` and `bench/results/`.
<!-- status:end -->

## What this is

- A port of liboqs 0.16.0 to QNX 8.0: minimal build (ML-KEM-512/768/1024, ML-DSA-44/65/87, generic C, OpenSSL off), a qcc CMake toolchain, and qnx-ports style build files.
- `pqcd`: a QNX resource manager at `/dev/pqc` that keeps the signing key inside one process and serves ML-DSA sign and verify by message passing.
- A diagnostic authentication demo modeled on UDS service 0x29 over plain TCP. Not DoIP, not a real ECU.
- An OTA agent that verifies a signed update bundle through `/dev/pqc` at low priority while authentication runs.
- The same service code in three setups (liboqs linked into the app, a socket daemon, `/dev/pqc`) measured against the 50 ms P2Server_max deadline under one fixed load (`bench/SPEC.md`).

Why now: NIST IR 8547 (October 2026, p. 15) deprecates RSA, ECDSA and EdDSA signatures after 2030 and disallows
them after 2035, and asks that a device whose signature check cannot be updated after manufacture require
quantum-resistant signatures on its code (excerpt and links in `docs/nist-ir8547-excerpt.txt`).

Why liboqs when OpenSSL 3.5 has ML-DSA: on the target I wanted a small C library with only ML-KEM and ML-DSA, no
OpenSSL dependency and known answer tests that run on QNX, and OpenSSL 3.5.9 on the host as a second implementation
to judge the same certificates.

The submission text, with the results and what failed along the way, is `submission/devpost.md`.

## QNX connection evidence

Each row names the code that touches QNX, the output it produces on the target, and the file that keeps that output.
`<date>-env` comes from `vm/target-smoke.sh`, `<round>` from one `vm/loop.sh` round. The stage 1 verdict is
`evidence/stage1.json`, written by `conformance/stage1.py`, which recounts everything from those raw files.

| Item | Code (file, function) | Output on the target | Evidence file | Value |
|---|---|---|---|---|
| QNX version | `vm/target-smoke.sh` (`uname -a` over SSH) | `uname -a` | `evidence/raw/<date>-env/target-uname.txt` | `QNX qnx-pqc 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64` |
| Target | `vm/target-smoke.sh` (`mkqnximage --type=qemu --arch=x86_64`, KVM or TCG from the QEMU command line) | QEMU x86_64 guest | `evidence/raw/<date>-env/qemu-cmdline.txt`, `host.txt` | QEMU x86_64, KVM (`--enable-kvm`) |
| Toolchain | `port/toolchain/qnx-x86_64.cmake` (`gcc_ntox86_64`), `port/build-liboqs.sh --host qnx-x86_64` | `qcc -V` on the build host | `evidence/raw/<round>/env.txt`, `cmakecache.txt` | QCC 12.2.0 (`gcc_ntox86_64`), `build-status.txt`: warnings 0 |
| qcc binary runs on QNX | `vm/hello.c` built with `qcc -Vgcc_ntox86_64` | `__QNX__` line | `evidence/raw/<date>-env/hello.txt` | `built with qcc, __QNX__=800` |
| liboqs self tests on target | upstream `tests/test_kem.c`, `tests/test_sig.c` (qcc build), run by `vm/loop.sh` stage 6 | `TEST <binary> <alg> PASS` per algorithm | `evidence/raw/<round>/tests.txt`, `test_kem.log`, `test_sig.log` | 6/6 PASS |
| KAT output hash vs upstream | `kat_kem`, `kat_sig` on the target, hashed by `remote/linux-base/kat_check.py`, rechecked by `conformance/stage1.py` against `tests/KATs/*/kats.json` | `KAT <binary> <alg> single/all sha256=` | `evidence/raw/<round>/kat.txt` | 12/12 match |
| ACVP-Server public vectors | `conformance/acvp/acvp_oqs.c` (`run_kem_keygen` ... `run_dsa_siggen_det`), ML-KEM-768 and ML-DSA-65, library path | `CASE <test> <tcId> PASS`, mutated copy `FAIL` | `evidence/raw/<round>/acvp.txt`, `acvp-selftest.txt` | 180/180 match, mutated copy 0/180 |
| /dev/pqc sign and verify | `pqcd/qnx/pqcd_resmgr.c` (`resmgr_attach` of `/dev/pqc/ctl` and `/dev/pqc/stats`, `pqc_io_devctl`, `thread_pool_create`) | `STRESS ... PASS`, `cat /dev/pqc/stats` | `evidence/stress.txt`, `evidence/devpqc-stats.txt` | 800/800 requests from 8 clients, tampered accepted 0 |
| ACVP-Server sigVer through /dev/pqc | `pqcd/tools/pqc_vectors.c` (`cmd_acvp_sigver`, `pqc_backend_verify_ctx`), run by `vm/svc.sh` | `CASE dsa.sigver.pure <tcId> PASS`, mutated copy `FAIL` | `evidence/acvp-devpqc-sigver.txt`, `acvp-devpqc-sigver-selftest.txt` | 15/15 match, mutated copy 0/15 |
| IETF ML-DSA certificates through /dev/pqc | `pqcd/tools/pqc_vectors.c` (`cmd_ietf`) | one TSV row per certificate, tampered copies | `evidence/ietf-target.tsv` | 51/51 verify, 102/102 tampered rejected, OpenSSL agrees on 51 |
| Client priority carried to the server thread | `pqcd_resmgr.c` (`trace_prio`, `sched_curpriority`), `pidin` samples | `prio_trace client_prio 60 ... thread_prio_max 60` | `evidence/pidin-priority.txt` | client 60: 29,129 traced requests, all at 60; client 10: 29,199 traced requests over the service's whole run (stress and vector checks included), at 10 to 60, assigned 10 throughout. Probe round `20261119-181729-svc` (`-DPQCD_PRIO_PROBE`): above 10 in 63 of 28,503 requests, only while the `/dev/pqc/ctl` lock was held and a higher priority thread waited for it, never after it was released (mutex priority inheritance). Reported, not judged (`bench/SPEC.md` 2); fixed channel (`-F`): client 60 at 10, client 10 at 10 |
| ECU key only in the service process | `pqcd/tools/pqc_keyscan.c` (map list from `/proc/<pid>/ctl`, memory from `/proc/<pid>/as`), scanned after one 0x29 authentication on each diagd | `KEYSCAN ... ABSENT` for diagd | `evidence/keyscan.txt` | diagd with the service ABSENT, service FOUND, diagd linking liboqs FOUND |
| Latency vs P2 deadline | `bench/run-all.sh`, `bench/run.sh` (`--where target`), `bench/collect.py`, spec `bench/SPEC.md` (tag `spec-frozen`) | per-request CSV | `bench/results/`, `bench/results/summary.json` | within 50 ms: direct 100.0%, socket daemon 100.0%, /dev/pqc 100.0% (3000 requests each, 0x78 0) |

## Layout

| Path | Contents |
|---|---|
| `port/` | `fetch-liboqs.sh`, CMake toolchain, build script, qnx-ports style port files, patches |
| `conformance/acvp/`, `conformance/ietf/` | ACVP-Server vector driver, IETF certificate checks |
| `pqcd/` | service core, QNX resource manager, socket daemon and direct-link baselines |
| `diag/`, `tester/`, `ota/` | target diagnostic app, host tester, OTA agent and bundle tools |
| `bench/`, `dashboard/` | measurement spec and runner, tester dashboard |
| `evidence/raw/` | raw target output that backs every number in this README |
| `vm/` | build host scripts (Azure VM or any Linux x86_64 host with SDP 8.0), target scripts, self tests |
| `remote/linux-base/kat_check.py` | KAT hash check that `vm/loop.sh` runs against the upstream `kats.json` |
| `docs/` | protocol spec, QNX 8.0 API doc check, codelab |
| `submission/` | submission text and images |

## Upstream source

liboqs is not vendored. `port/fetch-liboqs.sh` gets the 0.16.0 tag archive from
https://github.com/open-quantum-safe/liboqs and stops unless its SHA-256 is
`162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae`.
liboqs is released under the MIT license.

## Build and run

Versions below are filled only from the evidence files named in the table above. The same steps as a codelab,
with the outputs of the first QNX round, are in `docs/codelab-liboqs-qnx8.md` (draft).

Before the first `qcc` build, every QNX call in `pqcd/qnx/` and `pqcd/tools/pqc_keyscan.c` was checked
against the public QNX SDP 8.0 online documentation (36 points with quotes and links in
`docs/qnx-api-doccheck-2026-11-12.json`; 7 of them fixed the code and 7 more added to it, for example the `/proc/<pid>/ctl` file
for `DCMD_PROC_MAPINFO` and the channel flags a resource manager needs). This is a reading of the docs, not
a build; the target run is still the proof. qcc 12.2.0 has since compiled `pqcd/qnx/*.c` and `pqc_keyscan.c` with `-Wall -Wextra` in round `20261116-223856-r1`;
its only warnings say it ignores `-pthread` (`pqcd-qnx.log`). They first ran on the target in the service round `20261119-173057-svc`.

| | Value |
|---|---|
| QNX SDP | 8.0, baseline `com.qnx.qnx800` (`evidence/raw/2026-11-16-env/sdp-install.txt`), the install log names only this baseline, not a point release (free non-commercial license) |
| Build host | Linux x86_64, Ubuntu 22.04.5 LTS, 4 vCPU, `/dev/kvm` present (`evidence/raw/2026-11-16-env/host.txt`) |
| Target | QEMU x86_64 image from `mkqnximage` (minimal image; the QNX quickstart QEMU image is the second path), KVM |
| qcc | QCC 12.2.0, `gcc_ntox86_64` (default target) |

1. Get liboqs and check its hash (no QNX needed):

   ```sh
   port/fetch-liboqs.sh            # ext/liboqs-0.16.0/, stops on a SHA-256 mismatch
   ```

2. On the Linux x86_64 host with SDP 8.0 installed:

   ```sh
   source ~/qnx800/qnxsdp-env.sh && qcc -V
   port/build-liboqs.sh --host qnx-x86_64 --jobs 4   # build-qnx-x86_64/tests/{test,kat,speed}_{kem,sig}, acvp/acvp_oqs
   ```

3. Boot the target and prove it is QNX (`uname -a`, a qcc hello, SSH):

   ```sh
   bash vm/target-smoke.sh --auto # mkqnximage --type=qemu --arch=x86_64 --build, --run=-h, --getip;
                                  # if the minimal image fails, the quickstart QEMU image from the SDP
   ```

4. Run one round on the target: upstream tests, KAT, speed, ACVP cases and the mutated copy.
   `vm/loop.sh` pushes the binaries over SSH to `/data/pqc` (`/tmp/pqc` when `/data` is not writable) and keeps
   the raw output. `vm/cycle.sh --target vm` or `--target host:<alias>` drives it from the workstation.

   ```sh
   QNX_LOOP_MODE=qnx bash vm/loop.sh <round-id>      # normally started by vm/cycle.sh
   python3 -I remote/linux-base/kat_check.py --runner 'ssh root@<target>' /data/pqc/bin ext/liboqs-0.16.0/tests/KATs
   ```

5. Judge stage 1 from the raw files:

   ```sh
   python3 -I conformance/stage1.py --selftest      # 18 synthetic rounds: 15 kinds of broken evidence must fail
   python3 -I conformance/stage1.py --auto --write  # evidence/stage1.json from the newest evidence/raw/ qnx round
   ```

6. Service round on the target (/dev/pqc answers, priority, key scan, 0x29, OTA, then the measurement of
   `bench/SPEC.md`), and its judge:

   ```sh
   bash bench/freeze-spec.sh                        # once, before any measurement: commit + tag spec-frozen
   bash vm/svc-run.sh --target vm                   # vm/svc.sh on the build host, results in evidence/raw/<id>-svc/
   python3 -I conformance/stage2.py --write         # evidence/stage2.json, the evidence files above, bench/results/
   python3 -I bench/check.py                        # spec-frozen before the first CSV, counts, summary.json
   ```

The same loop also runs on a plain Linux x86_64 host (`QNX_LOOP_MODE=rehearsal`) to test the scripts.
Those runs go to `evidence/rehearsal/`, are not committed and are never used as QNX numbers.
`conformance/stage1.py --rehearsal <dir>` judges such a run as a dry run of the judge and also checks that the
same run is rejected as a QNX target.

## Limits

- QEMU x86_64 target, not a real ECU. Timing on real hardware will differ.
- UDS 0x29 style messages over plain TCP, not DoIP. Message layouts and the 50 ms and 5000 ms values come from
  public UDS references, not from the ISO 14229 text (`docs/PROTOCOL.md`).
- Not secure boot: `pqcd` starts from the shell.
- The ECU key sits in process memory, not in an HSM or TPM.
- NIST ACVP-Server public vectors, not a CAVP certification.

## AI use

AI use: AI coding agents (Gemini through the Antigravity CLI, and Claude Code) drafted much of the code, the
scripts and the text; I reviewed the changes and ran every check myself. Suggestions that the QNX 8.0 docs
contradicted were dropped (`docs/qnx-api-doccheck-2026-11-12.json`, items D03 and D06). Commits carry no AI
co-author lines. The logo art is an AI-generated image (FLUX.1 schnell); the wordmark uses Pretendard (SIL OFL 1.1).

## License

MIT, see `LICENSE`.
