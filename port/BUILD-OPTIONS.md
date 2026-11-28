# liboqs build options and test list

**Linux baseline (aarch64 on an OCI Ampere VM, x86_64 on an Azure VM), not QNX values.** Everything measured on this page comes from Linux build servers
without a QNX SDP or license. It checks the build script, the configuration and the conformance harness
before the QNX cross build (QX10). None of these numbers is submission evidence.

## Source

- liboqs 0.16.0, tarball SHA-256 `162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae`
  (GitHub tag archive, checked by `port/fetch-liboqs.sh`). The source is unpacked into `ext/` and never committed.
- ACVP-Server vectors: NIST `usnistgov/ACVP-Server` commit `975de31eb83d87039ec88934fdc47d8c312b892d`,
  ML-KEM-768 and ML-DSA-65 cases only (180 rows).

## CMake options (fixed)

`port/build-liboqs.sh --host <linux|qnx-x86_64|qnx-aarch64le> --print-config` prints these 19 arguments.
`port/ports/liboqs/common.mk` passes the same OQS values.

| Option | Value | Why |
|---|---|---|
| `CMAKE_BUILD_TYPE` | `Release` | CMake release flags (`-O3 -DNDEBUG` with GCC) |
| `BUILD_SHARED_LIBS` | `OFF` | one static `liboqs.a` linked into each service binary |
| `OQS_MINIMAL_BUILD` | `KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87` | only the FIPS 203 and FIPS 204 parameter sets |
| `OQS_USE_OPENSSL` | `OFF` | no OpenSSL on the target; SHA-3, SHA-2 and AES come from liboqs C code |
| `OQS_DIST_BUILD` | `OFF` | no runtime CPU dispatch |
| `OQS_OPT_TARGET` | `generic` | no `-march=native` (GCC and Clang on aarch64 still get `-march=armv8-a+crypto`, see below) |
| `OQS_ENABLE_KEM_ml_kem_{512,768,1024}_{x86_64,aarch64}` | `OFF` (6) | portable C reference code only |
| `OQS_ENABLE_SIG_ml_dsa_{44,65,87}_{x86_64,aarch64}` | `OFF` (6) | portable C reference code only |
| `OQS_BUILD_ONLY_LIB` | `OFF` | build the upstream test programs listed below (`--no-tests` sets `ON`) |
| `CMAKE_TOOLCHAIN_FILE` | `port/toolchain/<host>.cmake` | QNX hosts only |

Generator: Ninja when `ninja` is on `PATH`, otherwise Unix Makefiles. The build servers have neither
CMake nor Ninja, so the baseline job installs both from PyPI into a venv outside the job folder.
On the OCI aarch64 VM (Ubuntu 26.04, Python 3.14) `python3 -m venv` fails because `ensurepip` is missing, so
`run.sh` falls back to `venv --without-pip` and installs into it with the system pip (`pip --python`).

## Configuration checks (fixed)

`port/build-liboqs.sh` stops with exit 3 unless the generated `oqsconfig.h` has exactly these eight
`OQS_ENABLE_` lines and no `_x86_64` or `_aarch64` implementation macro:

```
OQS_ENABLE_KEM_ML_KEM  OQS_ENABLE_KEM_ml_kem_512  OQS_ENABLE_KEM_ml_kem_768  OQS_ENABLE_KEM_ml_kem_1024
OQS_ENABLE_SIG_ML_DSA  OQS_ENABLE_SIG_ml_dsa_44  OQS_ENABLE_SIG_ml_dsa_65  OQS_ENABLE_SIG_ml_dsa_87
```

With this configuration liboqs compiles the `mlkem-native_ml-kem-*_ref` and `mldsa-native_ml-dsa-*_ref`
sources (seen in the recorded compile commands).

Compile flags seen with GCC 13.3 on Linux x86_64 (from `ninja -t commands`, file
`remote/linux-base/results/x86_64/compile-commands.txt`):

```
-O3 -DNDEBUG -std=gnu11 -fPIC -fvisibility=hidden -Wa,--noexecstack -fomit-frame-pointer
-fdata-sections -ffunction-sections -Wl,--gc-sections
```

Compile flags seen with GCC 15.2 on Linux aarch64 (file `remote/linux-base/results/aarch64/compile-commands.txt`):

```
-O3 -DNDEBUG -std=gnu11 -fPIC -fvisibility=hidden -march=armv8-a+crypto -Wa,--noexecstack
-fomit-frame-pointer -fdata-sections -ffunction-sections -Wl,--gc-sections
```

`-O3 -DNDEBUG` is the CMake release default. `-std=gnu11`, `-fPIC` and `-fvisibility=hidden` follow from
liboqs `CMakeLists.txt` (`CMAKE_C_STANDARD 11`, `CMAKE_POSITION_INDEPENDENT_CODE ON`,
`CMAKE_C_VISIBILITY_PRESET hidden`). The rest is added by `.CMake/compiler_opts.cmake` for GCC.

The two native Linux builds do not compile the same common code:

| Common code | Linux x86_64 | Linux aarch64 |
|---|---|---|
| CPU features found by liboqs `try_run` (`oqsconfig.h`) | `OQS_USE_SSE_INSTRUCTIONS`, `OQS_USE_SSE2_INSTRUCTIONS` | `OQS_USE_ARM_AES_INSTRUCTIONS`, `OQS_USE_ARM_SHA2_INSTRUCTIONS`, `OQS_USE_ARM_NEON_INSTRUCTIONS` |
| AES (used by the NIST KAT DRBG in the tests) | `aes_c.c` only | `aes_c.c` plus `aes128_armv8.c`, `aes256_armv8.c` |
| SHA-2 | `sha2_c.c` only | `sha2_c.c` plus `sha2_armv8.c` |
| SHA-3 | `xkcp_low` plain 64-bit C | same |
| ML-KEM, ML-DSA | `mlkem-native` / `mldsa-native` `_ref` C | same |

liboqs runs that feature detection only when it is not cross compiling (`.CMake/compiler_opts.cmake`,
`if(NOT ${OQS_DIST_BUILD} AND NOT CMAKE_CROSSCOMPILING)`), so a QNX cross build should get the C AES and
SHA-2 code, which the x86_64 baseline covers. Not checked against a QNX build yet (QX10).

## Test list (fixed)

Run in this order by `remote/linux-base/run.sh` on Linux. The QNX target run (QX10) uses the same
binaries, arguments and pass rules.

| Step | Command | Pass rule |
|---|---|---|
| Unit tests, KEM | `tests/test_kem <alg>` for ML-KEM-512, ML-KEM-768, ML-KEM-1024 | exit 0 for all 3 |
| Unit tests, signatures | `tests/test_sig <alg>` for ML-DSA-44, ML-DSA-65, ML-DSA-87 | exit 0 for all 3 |
| KAT | `tests/kat_kem <alg>` and `tests/kat_kem <alg> --all`; same for `tests/kat_sig` | SHA-256 of stdout equals `tests/KATs/{kem,sig}/kats.json` `single` and `all` (12 checks), as in upstream `test_kat.py` and `test_kat_all.py` (`remote/linux-base/kat_check.py`) |
| Speed | `tests/speed_kem`, `tests/speed_sig` (default 3 s per operation) | exit 0; numbers recorded, not judged |
| ACVP-Server vectors | `acvp/acvp_oqs <cases>` | `conformance/acvp/run.sh --summarize-only`: FAIL 0, PASS + N/A = 180 rows, exit 0 |
| Harness self-test | `acvp/acvp_oqs <cases-mutated>` (expected values flipped by the kit's `mutate.py`) | PASS 0, all 180 rows reported, exit 1 |

The ACVP cases and their mutated copies are generated on the Mac (`conformance/acvp/run.sh --prepare-only`)
and are not committed.

## Linux baseline results

| Item | Linux x86_64 | Linux aarch64 |
|---|---|---|
| Host | Azure VM ( Ubuntu 24.04, kernel 7.0.0-1014-azure, 2 vCPU) | OCI VM ( Ubuntu 26.04.1, kernel 7.0.0-1015-oracle, 4 Neoverse-N1 cores) |
| Date (UTC) | 2026-11-10 10:13 | 2026-11-10 11:30 |
| Compiler | GCC 13.3.0 | GCC 15.2.0 |
| CMake, Ninja | 4.4.4, 1.13.2 (PyPI) | 4.4.4, 1.13.2 (PyPI) |
| Limits | cgroup cpu.max 150%, memory.max 2 GiB, nice 15 | cgroup cpu.max 200%, memory.max 6 GiB, nice 15 |
| Build (`-j2`) | exit 0, 25 s, 0 compiler warnings | exit 0, 16 s, 0 compiler warnings |
| Unit tests | 6/6 exit 0 | 6/6 exit 0 |
| KAT | 12/12 hash match | 12/12 hash match |
| ACVP-Server vectors | 180/180 PASS, 0 FAIL, 0 N/A | 180/180 PASS, 0 FAIL, 0 N/A |
| Self-test | 0/180 PASS (exit 1) | 0/180 PASS (exit 1) |
| Raw files | `remote/linux-base/results/x86_64/` | `remote/linux-base/results/aarch64/` |

The `cmake-args.txt` files of both runs are identical, and both `oqsconfig.h` files have the same eight
`OQS_ENABLE_` lines. The `job.log` in `remote/linux-base/` is the aarch64 run; the x86_64 one is kept in
`results/x86_64/job.log`.

Speed output is in `results/<arch>/speed_*.txt`. It ran under a CPU quota and `nice 15` on a shared VM,
so it is only a rough reference and is not compared with QNX numbers.

## What may differ on QNX (check in QX10)

- liboqs `.CMake/compiler_opts.cmake` adds flags only for compiler IDs `Clang` and `GNU`. If CMake
  identifies `qcc` as `QCC`, none of the flags above are added and `OQS_USE_PTHREADS` is not set.
  Optimization then depends on CMake's own release flags for QCC (not checked yet).
- On aarch64 with `OQS_OPT_TARGET=generic`, liboqs adds `-march=armv8-a+crypto` for GCC and Clang only
  (seen in the Linux aarch64 compile commands above).
- The ARM AES, SHA-2 and NEON feature detection is skipped when cross compiling, so the QNX aarch64le
  build should use C AES and SHA-2 where the Linux aarch64 baseline used the ARMv8 crypto code.
- Random bytes: liboqs checks for `getentropy` at configure time (`src/common/CMakeLists.txt`); which
  path QNX 8.0 takes is not checked yet.
- `system_info` prints `OQS_LIBJADE_BUILD` because the header defines it as `0` and the printer uses
  `#ifdef`. libjade is not built (`OQS_LIBJADE_BUILD 0` in `oqsconfig.h`).

## Reproduce

```
port/fetch-liboqs.sh
conformance/acvp/run.sh --kit <ACVP case kit> --no-extract --prepare-only --out remote/linux-base/work/acvp
# write the ACVP-Server commit (975de31...) into remote/linux-base/work/acvp/VECTORS.txt
# copy port/, conformance/acvp/ and ext/liboqs-0.16.0.tar.gz into remote/linux-base/work/src/
# copy remote/linux-base/ to a Linux host, then inside it:
bash run.sh        # results/<uname -m>/, exit 0 when every rule above holds
```
