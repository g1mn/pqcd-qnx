Title: Proposal: QNX 8.0 x86_64 (qcc) as a Tier 3 platform

Template: Feature request

### Description

liboqs 0.16.0 builds for QNX 8.0 x86_64 with the QNX SDP 8.0 compiler (qcc 12.2.0) with no source changes, and its tests pass on a QNX 8.0.0 target. QNX is not listed in PLATFORMS.md, and a search for "qnx" in the 0.16.0 source tree finds nothing. I'd like to propose x86_64 for QNX 8.0 as a Tier 3 platform and write the build notes that tier asks for.

What I built: liboqs 0.16.0 from the GitHub tag archive (SHA-256 `162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae`), cross-compiled on an Ubuntu 22.04 x86_64 host with CMake 3.22.1 and Ninja:

```
-DCMAKE_TOOLCHAIN_FILE=<file setting CMAKE_SYSTEM_NAME QNX, qcc, CMAKE_C_COMPILER_TARGET gcc_ntox86_64>
-DCMAKE_BUILD_TYPE=Release
-DBUILD_SHARED_LIBS=OFF
-DOQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87
-DOQS_USE_OPENSSL=OFF
-DOQS_DIST_BUILD=OFF
-DOQS_OPT_TARGET=generic
-DOQS_ENABLE_KEM_ml_kem_{512,768,1024}_{x86_64,aarch64}=OFF
-DOQS_ENABLE_SIG_ml_dsa_{44,65,87}_{x86_64,aarch64}=OFF
-DOQS_BUILD_ONLY_LIB=OFF
```

Target: QNX 8.0.0 x86_64, a `mkqnximage --type=qemu` image under QEMU 6.2 with KVM. I copied the test programs to the target and ran them there:

| Check | Result |
|---|---|
| `tests/test_kem` for ML-KEM-512, ML-KEM-768, ML-KEM-1024 | 3/3 pass |
| `tests/test_sig` for ML-DSA-44, ML-DSA-65, ML-DSA-87 | 3/3 pass |
| `tests/kat_kem` and `tests/kat_sig`, single and `--all`: SHA-256 of stdout against `tests/KATs/{kem,sig}/kats.json` (as in `test_kat.py` and `test_kat_all.py`) | 12/12 match |
| NIST ACVP-Server vectors (usnistgov/ACVP-Server `975de31`), ML-KEM-768 and ML-DSA-65, 180 cases | 180/180 pass |
| Same 180 cases with one expected value in each case flipped by one bit | 0/180 pass, as intended |

The ACVP rows use a small harness in my project repository, not the upstream `vectors_kem`/`vectors_sig` tests. It calls the public `OQS_KEM_*` and `OQS_SIG_*` API, plus the mldsa-native internal verify functions for the internal, external-mu and pre-hash sigVer groups (45 of the 180 cases).

Three things I noticed on this target:

- CMake identifies the compiler as `QCC 12.2.0`. `.CMake/compiler_opts.cmake` keys its option blocks on `Clang|GNU`, `Clang`, `GNU` and `MSVC`, so from reading it, none of them apply to QCC. That includes `-Wa,--noexecstack`, even though the `CC_SUPPORTS_WA_NOEXECSTACK` check passed at configure time. A verbose build through the qnx-ports files confirms it: none of the 113 x86_64 compile commands has that flag.
- The configure check did not find `getentropy`, so `OQS_randombytes_system` takes the `/dev/urandom` branch in `src/common/rand/rand.c`. It found `memset_s`, which `OQS_MEM_cleanse` then uses.
- I only built the minimal configuration above. I haven't tried a default build with all algorithms. aarch64le (`gcc_ntoaarch64le`) builds through the qnx-ports files, but I haven't run it on a target.

PLATFORMS.md asks a proposal to quote each requirement and answer it:

> Tier 3 targets are those which the `liboqs` codebase has support for, but which the CI system does not build or test automatically, so they may or may not work. Platform-specific build documentation should exist.

The code support exists today: 0.16.0 builds for this target with no patches. I'm not asking for CI coverage. For the build documentation, the README in the qnx-ports PR linked below has the steps (SDP setup, the options above, running the tests on a target), and I'll adapt it to whatever form you want.

> Several parts of this policy require providing target-specific documentation. Such documentation should typically appear in a subdirectory of the platform-support section of the `liboqs` manual, with a link from the target's entry in platform support.

I'll follow this. Where would you like the page: a file under `docs/`, or the wiki page on platform-specific build notes that the README links to?

> Before filing an issue or pull request (PR) to introduce or promote a target, the target should already meet the corresponding tier requirements.

x86_64 meets the two points above. aarch64le stays out of this proposal until I have tested it on a target.

> Change of tier is subject to approval by the `liboqs` technical governance team.

Understood.

> The availability or tier of a target in stable `liboqs` is not a hard stability guarantee about the future availability or tier of that target.

Understood.

### Describe the solution you'd like

1. Add "x86_64 for QNX 8.0 (QNX SDP 8.0, qcc 12.2)" to the Tier 3 list in PLATFORMS.md.
2. Add the build notes in the place you choose, linked from that entry.

If you agree, I'll send both in one PR with DCO sign-off.

### Describe alternatives you've considered

Keeping the build notes only in the QNX ports repository, where I've proposed build files for liboqs ([qnx-ports PR link]). That helps people who already use QNX ports, but someone reading PLATFORMS.md would not find QNX.

### Are you willing to help develop the solution?

Yes. I'll write the notes and the PLATFORMS.md change, and I can be the contact for QNX questions about this target.

### Use of generative AI

AI assistants wrote most of the build scripts, the ACVP harness and the text of this issue. The builds and tests ran on my own setup, and I checked the numbers in this issue against the raw logs.

Context: I'm doing this as part of the QNX Global Hackathon (Open-Source Contribution & Ports category).
