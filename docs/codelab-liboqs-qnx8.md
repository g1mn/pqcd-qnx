# Codelab: liboqs on QNX 8.0

Cross-compile a post-quantum library with qcc, prove it on a QNX 8.0 target in QEMU, and keep its signing key
in one resource manager.

Status: draft written during the submission period. Steps 1 to 7 follow the first QNX round of this project
(2026-11-16, round `20261116-223856-r1`), and every output below is copied from a file under `evidence/raw/`.
Step 8 builds the resource manager with qcc in that round and runs it on the target in the service round
(2026-11-19, `20261119-173057-svc`).

## What you get

- liboqs 0.16.0 with ML-KEM-512/768/1024 and ML-DSA-44/65/87, built by qcc through a short CMake toolchain file
- a QNX 8.0 x86_64 image running in QEMU with KVM, reachable over SSH
- the upstream liboqs tests, the known answer hashes and the NIST ACVP-Server vectors passing on that target,
  plus a mutated copy of the vectors that has to fail
- `/dev/pqc`, a resource manager that holds the signing key so that applications never load it

## Before you start

| You need | What this project used (`evidence/raw/2026-11-16-env/host.txt`) |
|---|---|
| A Linux x86_64 build host with `/dev/kvm` | Ubuntu 22.04.5 LTS VM, 4 vCPU (Xeon Platinum 8370C), 15 GiB |
| QEMU, CMake, Ninja | QEMU 6.2.0, CMake 3.22.1, Ninja 1.10.1 |
| QNX SDP 8.0 | a myQNX account and the free non-commercial license |
| `arp` and `ping` on the host | Ubuntu package `net-tools` (step 5 says why) |

## Step 1. Install SDP 8.0 without a desktop

The QNX Software Center installer runs from the command line, so the SDP can go onto a headless VM.
`vm/sdp-install.sh` does it in stages and stops at the first failure: log in, download the installer, compare
its MD5 with the value on the myQNX download page, run it, sync the license, mirror, install the baseline
`com.qnx.qnx800`, then the optional QEMU quickstart package.

`evidence/raw/2026-11-16-env/sdp-install.txt` (UTC):

```
[2026-11-16T13:13:51Z] installer md5 bca161a97ab3e14189cf8e7c8227fb7d expected bca161a97ab3e14189cf8e7c8227fb7d size 104701288 ...
[2026-11-16T13:13:53Z] STEP installer exit=0
[2026-11-16T13:14:00Z] STEP license exit=0
[2026-11-16T13:15:10Z] STEP mirror exit=0
[2026-11-16T13:17:32Z] STEP install baseline=com.qnx.qnx800 exit=0
[2026-11-16T13:19:29Z] STEP extra-packages com.qnx.qnx800.quickstart.qemu exit=0 ...
```

Keep the checksum step. My first attempt received 28,680 bytes instead of 104,701,288: the portal had sent
back its login page. The MD5 compare stopped the script there (`STOP checksum mismatch (login failed or wrong link)`), before
anything ran.

```sh
source ~/qnx800/qnxsdp-env.sh
qcc -V
```

`evidence/raw/2026-11-16-env/qcc-version.txt` lists the targets, among them `12.2.0,gcc_ntox86_64 (default)`.

## Step 2. Get liboqs at a pinned hash

```sh
port/fetch-liboqs.sh      # unpacks ext/liboqs-0.16.0/ and stops if the SHA-256 differs
```

`evidence/raw/20261116-223856-r1/fetch.txt`:

```
MATCH sha256=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae ...
```

This repository holds no liboqs source; the script fetches the upstream 0.16.0 tag archive.

## Step 3. Point CMake at qcc

`port/toolchain/qnx-x86_64.cmake` sets the target and includes `qnx-common.cmake`:

```cmake
set(CMAKE_SYSTEM_PROCESSOR "x86_64")
set(CMAKE_C_COMPILER_TARGET "gcc_ntox86_64")
set(CMAKE_CXX_COMPILER_TARGET "gcc_ntox86_64")
```

`port/toolchain/qnx-common.cmake` (shortened):

```cmake
set(CMAKE_SYSTEM_NAME "QNX")
set(CMAKE_C_COMPILER "$ENV{QNX_HOST}/usr/bin/qcc")
set(CMAKE_SYSROOT "$ENV{QNX_TARGET}")
set(CMAKE_FIND_ROOT_PATH "$ENV{QNX_TARGET}")
```

CMake ships a QNX platform file and a QCC compiler module, and the module turns `CMAKE_C_COMPILER_TARGET` into
`-Vgcc_ntox86_64`. The configure step should print this (`evidence/raw/20261116-223856-r1/build.log`, lines 2
and 4):

```
-- The C compiler identification is QCC 12.2.0
-- Found assembler: /home/qnx/qnx800/host/linux/x86_64/usr/bin/qcc
```

liboqs adds its warning and optimization flags only when the compiler ID matches
`Clang|GNU` (`.CMake/compiler_opts.cmake`, line 45). qcc reports `QCC`, so none of those flags reach it. Put the
flags you want in your own toolchain file.

## Step 4. Build a small, portable liboqs

```sh
port/build-liboqs.sh --host qnx-x86_64 --jobs 4
```

The options it passes (`evidence/raw/20261116-223856-r1/cmake-args.txt`, shortened):

```
-DBUILD_SHARED_LIBS=OFF
-DOQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87
-DOQS_USE_OPENSSL=OFF
-DOQS_DIST_BUILD=OFF
-DOQS_OPT_TARGET=generic
-DOQS_ENABLE_KEM_ml_kem_768_x86_64=OFF     (same for every x86_64 and aarch64 switch)
-DCMAKE_TOOLCHAIN_FILE=.../port/toolchain/qnx-x86_64.cmake
```

That keeps the NIST ML-KEM and ML-DSA parameter sets in plain C, without OpenSSL. I switched the assembly paths
off and have not tried them on QNX.

On the 4 vCPU host the build took 10 seconds with 0 warnings (`loop.txt`: `STAGE build PASS 10s`,
`build-status.txt`: `warnings 0`), and the test programs are QNX executables:

```
tests/test_kem: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /usr/lib/ldqnx-64.so.2, ...
```

A trap: `speed_sig` prints `Target platform: x86_64-Linux-6.8.0-1073-azure` even when it runs on QNX. liboqs
builds that string from `CMAKE_HOST_SYSTEM` (`CMakeLists.txt`, line 54), which is the build machine. Read
`uname -a` on the target instead.

## Step 5. Boot QNX 8.0 in QEMU

```sh
mkdir -p ~/qnx-img/x86_64 && cd ~/qnx-img/x86_64
ssh-keygen -t ed25519 -N '' -f ~/.ssh/qnx_target_ed25519
mkqnximage --type=qemu --arch=x86_64 --hostname=qnx-pqc --ssh-ident=$HOME/.ssh/qnx_target_ed25519.pub --build
mkqnximage --run=-h &     # headless
mkqnximage --getip
```

The image build took 1 to 4 seconds (`evidence/raw/2026-11-16-env/target-smoke.txt`). With the defaults
(`--cpu=2`, `--ram=1G`, from `mkqnximage-options.txt`) QEMU runs as (`qemu-cmdline.txt`):

```
qemu-system-x86_64 -smp 2 --enable-kvm --cpu host -m 1G -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 -netdev bridge,br=virbr0,id=net0 ...
```

The serial console ends with (`qemu-console-minimal.txt`):

```
---> Starting sshd
---> Starting misc
...
Startup complete
QNX qnx-pqc 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
```

A trap that cost me one round: `mkqnximage --getip` looks up the image's MAC address with `arp -an`. Ubuntu
22.04 has no `arp` until `net-tools` is installed. Without it, getip prints `Cannot find arp command.` and still
exits 0. The target had booted and taken a DHCP lease, and I had no address for it. After
`sudo apt-get install net-tools`, getip returned the address 14 seconds after boot on its first call
(`target-smoke.txt`, 13:34:44Z).

Now prove that the target is QNX and that qcc output runs on it (`vm/hello.c` prints `uname` and `__QNX__`):

```sh
qcc -Vgcc_ntox86_64 -o hello vm/hello.c
ssh -i ~/.ssh/qnx_target_ed25519 root@<target-ip> 'uname -a'
ssh -i ~/.ssh/qnx_target_ed25519 root@<target-ip> \
    'mkdir -p /data/smoke && cat > /data/smoke/hello && chmod +x /data/smoke/hello && /data/smoke/hello' < hello
```

`target-uname.txt` and `hello.txt`:

```
QNX qnx-pqc 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
hello from QNX 8.0.0 2026/10/30-09:10:05EDT x86pc
built with qcc, __QNX__=800
```

`/data` is the read-write data partition of an mkqnximage image. Files go over with `ssh ... 'cat > file'` and a
size check (`wc -c`) because I have not tried scp or sftp on this image.

## Step 6. Upstream tests and known answer hashes

`vm/loop.sh` pushes 31 files to `/data/pqc` (`push.txt`) and runs each test program once per algorithm:

```sh
ssh -i ~/.ssh/qnx_target_ed25519 root@<target-ip> 'cd /data/pqc && ./bin/test_sig ML-DSA-65'
```

`evidence/raw/20261116-223856-r1/tests.txt`:

```
TEST test_kem ML-KEM-512 PASS rc=0 0s
TEST test_kem ML-KEM-768 PASS rc=0 0s
TEST test_kem ML-KEM-1024 PASS rc=0 1s
TEST test_sig ML-DSA-44 PASS rc=0 5s
TEST test_sig ML-DSA-65 PASS rc=0 7s
TEST test_sig ML-DSA-87 PASS rc=0 9s
```

liboqs keeps the SHA-256 of the expected `kat_kem` and `kat_sig` output in `tests/KATs/*/kats.json`.
`remote/linux-base/kat_check.py` does what upstream `test_kat.py` does, without pytest, and runs the programs on
the target through ssh:

```sh
python3 -I remote/linux-base/kat_check.py --runner 'ssh -i ~/.ssh/qnx_target_ed25519 root@<target-ip>' \
    /data/pqc/bin ext/liboqs-0.16.0/tests/KATs
```

`kat.txt`, one of its 12 lines and the total:

```
KAT kat_sig ML-DSA-65 single PASS rc=0 sha256=7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072 expected=7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072
RESULT kat 12/12
```

The script hashes stdout only. ssh writes notices such as "Permanently added ... to the list of known hosts" to
stderr, and that line did show up in an early run.

## Step 7. NIST ACVP-Server vectors, and a copy that must fail

`conformance/acvp/acvp_oqs.c` reads ML-KEM-768 and ML-DSA-65 cases taken from the public NIST ACVP-Server JSON,
runs each through liboqs on the target and prints one `CASE` line per test. `acvp-summary.txt`:

```
Normal cases  (...): 180 total of 180 rows | 180 PASS | 0 FAIL | 0 N/A | exit=0
Mutated cases (...): 180 total of 180 rows | 0 PASS | 180 FAIL | 0 N/A | exit=1
```

The mutated copy flips one bit in each expected value. A driver that printed PASS without comparing would pass
both files; this one fails all 180 mutated cases. These are public test vectors, and the code has no CAVP
certification.

Optional: `speed_sig` on the same guest measured ML-DSA-65 at 672.715 us per signature and 150.119 us per
verification on average (`speed_sig.txt`). The guest ran under KVM on a cloud Xeon, so ECU hardware will give
other numbers.

## Step 8. Keep the key in one process: /dev/pqc

`pqcd/qnx/pqcd_resmgr.c` loads the private key when it starts and serves sign and verify requests by message
passing:

- `resmgr_attach()` for `/dev/pqc/ctl` (requests through `devctl()`) and `/dev/pqc/stats`
- `thread_pool_create()` with a fixed number of threads, each with a 1 MiB stack, because ML-DSA-87 signing
  keeps large arrays on the stack
- the client's priority from `ctp->info.priority`; QNX runs the receiving thread at the sender's priority, so a
  diagnostic client at 60 and an update agent at 10 are each served at their own level (step 8's stats below
  show it)

Two points the QNX 8.0 docs settled before the first qcc build (`docs/qnx-api-doccheck-2026-11-12.json`):

1. The resource manager layer locks the attribute structure while a handler runs: `iofunc_lock_ocb_default()`
   says "iofunc_attr_lock() will be called". Held during a signature, that lock would serialize every client of
   `/dev/pqc/ctl`, so the handler unlocks around the crypto call and locks again before it returns (item D03).
2. A channel you create yourself and hand to `dispatch_create_channel()` needs "at least the flags
   _NTO_CHF_UNBLOCK and _NTO_CHF_DISCONNECT". The first draft passed only `_NTO_CHF_FIXED_PRIORITY` (item D06).

An AI review had said the opposite on both points: that the layer does not lock, and that
`dispatch_create_channel()` does not exist. The docs said otherwise, so I dropped both suggestions.

Build it with qcc:

```sh
make -C pqcd qnx QNX_ARCH=x86_64 QNX_LIBOQS_PREFIX=<liboqs install dir>
```

`evidence/raw/20261116-223856-r1/pqcd-qnx.log`: `pqcd-resmgr` is 271,680 bytes, built with `-Wall -Wextra`, and
the only messages from qcc were `cc: warning: ignoring '-pthread' as it is unnecessary for qnx`.

Run it on the target (`vm/svc.sh` does this in the service round):

```sh
./bin/pqcd -t 4 -P 10 -k 0:ML-DSA-65:ecu.sk:ecu.pk -g 1:ML-DSA-87:slot1.pk &
cat /dev/pqc/stats
```

`evidence/raw/20261119-173057-svc/pqcd-start.log`:

```text
pqcd started: threads=4 pool_prio=10 prio_mode=inherit ctl=/dev/pqc/ctl stats=/dev/pqc/stats
```

`evidence/raw/20261119-173057-svc/devpqc-stats.txt` (first lines). Requests from the priority 60 client ran on
threads at 60, and requests from the priority 10 client on threads at 10:

```text
prio count stored p50_us p99_us max_us over_p2 errors svc_p50_us svc_p99_us
10 2 2 170 173 173 0 0 163 165
60 15 15 203 1553 1553 0 2 196 1551
prio_trace client_prio 10 requests 2 thread_prio_min 10 thread_prio_max 10 assigned_min 10 assigned_max 10
prio_trace client_prio 60 requests 15 thread_prio_min 60 thread_prio_max 60 assigned_min 60 assigned_max 60
```

The key scan (`pqc-keyscan` reads `/proc/<pid>/as` of each process) finds the private key only in processes
that load it. The diagnostic app that asks `/dev/pqc` to sign has none of it
(`evidence/raw/20261119-173057-svc/keyscan.txt`):

```text
KEYSCAN pid 12177430 name diagd regions 25 bytes 2994176 unreadable 1 hits K=0 s1=0 t0=0 ABSENT
KEYSCAN pid 12156949 name pqcd regions 33 bytes 7970816 unreadable 5 hits K=1 s1=1 t0=1 FOUND
KEYSCAN pid 12189719 name diagd regions 25 bytes 4050944 unreadable 1 hits K=1 s1=1 t0=1 FOUND
```

The first line is the diagnostic app using `/dev/pqc`, the second is the service, and the third is the same
diagnostic app built with liboqs linked in directly, kept as a baseline.

## Where each output comes from

| Step | File |
|---|---|
| 1 | `evidence/raw/2026-11-16-env/sdp-install.txt`, `qcc-version.txt` |
| 2 to 4 | `evidence/raw/20261116-223856-r1/fetch.txt`, `build.log`, `cmake-args.txt`, `build-status.txt`, `loop.txt` |
| 5 | `evidence/raw/2026-11-16-env/target-smoke.txt`, `mkqnximage-cmd.txt`, `qemu-cmdline.txt`, `qemu-console-minimal.txt`, `target-uname.txt`, `hello.txt` |
| 6 | `evidence/raw/20261116-223856-r1/push.txt`, `tests.txt`, `kat.txt` |
| 7 | `evidence/raw/20261116-223856-r1/acvp-summary.txt`, `speed_sig.txt` |
| 8 | `evidence/raw/20261116-223856-r1/pqcd-qnx.log`, `docs/qnx-api-doccheck-2026-11-12.json`, `evidence/raw/20261119-173057-svc/pqcd-start.log`, `devpqc-stats.txt`, `keyscan.txt` |

`conformance/stage1.py` recounts steps 5 to 7 from those files and writes `evidence/stage1.json`.

AI use: AI coding agents drafted much of the code and this text; every command and output above was checked
against the files named here.
