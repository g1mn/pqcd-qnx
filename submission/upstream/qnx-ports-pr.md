Title: liboqs: add build files for 0.16.0 (ML-KEM and ML-DSA, generic C)

This adds build files for [liboqs](https://github.com/open-quantum-safe/liboqs) 0.16.0, the Open Quantum Safe C library, so you can cross-compile it for QNX 8.0 with qcc.

The port builds a minimal library: ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203), ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204), portable C only, OpenSSL off, static by default. It follows the layout of the other CMake ports here, for example `ports/aws-c-cal`: you clone upstream liboqs at tag `0.16.0` next to `build-files`, or point `QNX_PROJECT_ROOT` at a checkout elsewhere. The PR vendors nothing and needs no patches.

## Files

- `ports/liboqs/`: Makefile, common.mk, toolchain file, `nto-x86_64-o` and `nto-aarch64-le` variants, and a README with build steps and how to run the upstream tests on a target.
- `.github/workflows/liboqs.yml`: builds for QNX 8.0, same shape as the other port workflows.
- `README.md`: one row in the port status table.

## Tested on

- Host: Ubuntu 22.04 x86_64, QNX SDP 8.0, qcc 12.2.0 (`gcc_ntox86_64`), CMake 3.22.1
- Target: QNX 8.0.0 x86_64, a `mkqnximage --type=qemu` image under QEMU 6.2 with KVM

## Results

The first three rows are liboqs's own test programs and the two ACVP rows use my harness. All five ran on the QNX 8.0.0 target:

| Check | Result |
|---|---|
| `test_kem` for ML-KEM-512, ML-KEM-768, ML-KEM-1024 | 3/3 pass |
| `test_sig` for ML-DSA-44, ML-DSA-65, ML-DSA-87 | 3/3 pass |
| `kat_kem` and `kat_sig`, single and `--all`: SHA-256 of stdout against `tests/KATs/{kem,sig}/kats.json` | 12/12 match |
| NIST ACVP-Server vectors for ML-KEM-768 and ML-DSA-65 (180 cases, a small harness in my project repository) | 180/180 pass |
| Same 180 cases with one expected value in each case flipped by one bit, to check the harness can fail | 0/180 pass, as intended |
| `make -C build-files/ports/liboqs install`, `nto-x86_64-o` | builds; its `test_kem` 3/3, `test_sig` 3/3 and KAT 12/12 pass on the target |
| `make -C build-files/ports/liboqs install`, `nto-aarch64-le` | builds (not run on a target) |

The first five rows come from my project's build script. It passes the same liboqs CMake options as `common.mk` (the same `OQS_*` values), but it runs CMake with Ninja and its own toolchain file. The last two rows are one run of the files in this PR: `make -C build-files/ports/liboqs install JLEVEL=4` with liboqs cloned at `0.16.0` next to `build-files`. For x86_64 it produced the same `oqsconfig.h` as my script, and I copied its test programs to the target and ran them there. qcc printed no warnings for the liboqs sources in either build.

## License

I made these build files with AI coding assistants. My project repository has these files under the MIT License, and you can take them under MIT or under whatever terms you prefer for build files here. The workflow is adapted from `.github/workflows/libwebsockets.yml` in this repository (names changed, libuv steps removed). liboqs itself is MIT. The ML-KEM and ML-DSA code it builds comes from mlkem-native and mldsa-native, whose files carry `SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT`. This PR copies no liboqs code.

## AI use

AI coding assistants drafted these build files and this description. I reviewed and edited them, and the results above come from runs on my own setup.

This port is part of my entry to the QNX Global Hackathon, Open-Source Contribution & Ports category.
