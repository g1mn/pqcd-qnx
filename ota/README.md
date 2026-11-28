# OTA Bundle Signing Tool and Verification Agent

Tools for creating and verifying post-quantum firmware bundles signed with ML-DSA-65.

## Bundle Format

An OTA bundle consists of a directory with three components:
1. `manifest.txt`: Exactly five LF-terminated lines in fixed order without trailing whitespace:
   ```
   pqc-ota-bundle 1
   name <payload filename>
   size <payload size in decimal bytes>
   sha256 <64 lowercase hex characters>
   sig-alg ML-DSA-65
   ```
2. `manifest.sig`: 3309-byte pure ML-DSA-65 signature over the raw bytes of `manifest.txt`.
3. `<name>`: Uncompressed or compressed payload file matching the manifest entry.

Notice on payload signing: The PQC service request message buffer is capped at 65536 bytes, so SHA-256 is bound in the manifest and the manifest is signed.

Public keys:
- The verification agent expects the raw 1952-byte ML-DSA-65 public key (`ota-signer.pk`).
- OpenSSL SPKI DER files (`ota-signer.spki.der`) are 1974 bytes: the first 22 bytes contain the standard AlgorithmIdentifier header (`30 82 07 b2 30 0b 06 09 60 86 48 01 65 03 04 03 12 03 82 07 a1 00`), followed by the 1952 raw public key bytes.

## Signing Tool (`ota/sign-bundle.sh`)

Bash script invoking OpenSSL 3.5+ with ML-DSA-65 support.

Subcommands:
- `keygen [--keydir D]`: Generate `ota-signer.key.pem`, `ota-signer.spki.der`, and `ota-signer.pk` (077 umask). Exits with code 73 if keys already exist.
- `sign <payload> <bundle_dir> [--keydir D]`: Package and sign a payload file.
- `tamper <bundle_dir> <out_dir> --what payload|manifest|sig`: Invert one bit in the middle of the selected file for test validation.
- `verify <bundle_dir> [--keydir D | --pk <spki.der>]`: Check manifest format (the file must equal the five canonical lines byte for byte), verify signature, validate name, size, and SHA-256 digest. Outputs `OK` or `FAIL <reason>`.
- `demo`: Signs `ext/liboqs-0.16.0.tar.gz` into `ext/ota-bundle/liboqs-0.16.0/` (keys in `ext/ota-keys/`, created if missing), makes a 1-byte tampered copy, and prints both verify results. Existing bundles are reused.
- `--selftest`: Self-contained verification in temporary storage.

## OTA Agent (`ota-agent`)

C11 POSIX application verifying and staging bundles via the PQC backend API (`pqc_backend_verify`).

### Options

`ota-agent -b <backend> -k <pk_file> -i <install_dir> [-p <prio>] [-n] [-r <repeat>] [-I <interval_ms>] [-o <csv>] <bundle_dir>`

- `-b <spec>`: PQC backend specification (`direct:`, `sock:<path>`, `devpqc:<path>`)
- `-k <pk_file>`: Path to raw 1952-byte ML-DSA-65 public key
- `-i <dir>`: Target installation directory
- `-p <prio>`: Thread scheduling priority (SCHED_FIFO, default 10)
- `-n`: Dry-run mode (verify only, do not install to target directory)
- `-r <count>`: Number of processing runs (default 1, 0 = loop until SIGINT/SIGTERM)
- `-I <ms>`: Delay interval between consecutive runs in milliseconds (default 0)
- `-o <csv>`: Path to output execution timing CSV log
- `<bundle_dir>`: Path to directory containing bundle

### Processing Order

1. Read `manifest.txt` (at most 4096 bytes) and `manifest.sig` (exactly 3309 bytes).
2. Verify the signature through the PQC service before reading any manifest field, so unsigned input is never parsed.
3. Parse the manifest strictly: five LF-terminated lines, digits-only size, lowercase hex digest, name `[A-Za-z0-9._-]+` not starting with `.`.
4. Open the payload only if it is a regular file (symlinks are refused), hash it in 64 KiB chunks and, unless `-n`, write the same buffer to `install/.<name>.part.<pid>`; on a size and digest match, `fsync` and `rename` to `install/<name>`, otherwise delete the partial file.

### Exit Codes

- `0`: Success (`INSTALLED` or `VERIFIED`)
- `2`: Bundle rejected (`REJECTED`)
- `3`: Processing or backend error (`ERROR`)
- `64`: Command-line usage error

### Build and Test

```bash
make -C ota/agent LIBOQS_PREFIX=<liboqs install dir> BUILD=<build dir> PQCD_BUILD=<pqcd build dir> all test
bash ota/agent/e2e.sh <build dir>
```

`test` runs the SHA-256 standard vectors. `e2e.sh` signs a random 256 KiB payload in a temporary directory and checks: original INSTALLED and byte-identical, tampered payload REJECTED digest, tampered manifest and tampered signature REJECTED signature, `-n` VERIFIED with nothing installed, a validly signed non-canonical manifest REJECTED manifest, and a symlinked payload REJECTED io.

### Current Limitations

1. Archive unpacking: The agent does not extract tar archives; it verifies and stages the validated archive.
2. Anti-rollback: Monotonic version numbers and downgrade protection are not evaluated.
3. Key storage: Demo keys are stored on the local filesystem rather than in hardware security modules.
