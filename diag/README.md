# diagd: diagnostic app on the target

`diagd` answers UDS style requests over plain TCP and runs certificate based
authentication modeled on UDS service 0x29 (APCE). Message layouts, NRC values
and P2 timing follow secondary sources; the ISO 14229-1:2020 text has not been
checked. Not DoIP, not a real ECU. The wire format is in `docs/PROTOCOL.md`.

Every signature and verification goes through the PQC service API
(`pqcd/core/pqc_backend.h`). The app holds key slot numbers, never key bytes,
unless the direct backend is chosen.

## Backends

| Spec | Configuration | Private key lives in |
|---|---|---|
| `direct:<slot>:<ML-DSA-44\|65\|87>:<sk>[:<pk>]` | 1, direct link | this app |
| `sock:<path>` | 2, `pqcd-sockd` socket daemon | the daemon |
| `devpqc:/dev/pqc/ctl` or `devpqc:/dev/pqc/ctl?rw` | 3, QNX resource manager | `pqcd` |

## Run

```bash
diagd -l 0.0.0.0 -P 18029 -b sock:/tmp/pqcd.sock -s 0 -C ca.der -E ecu.der -p 60 -w 45 -W 4000 -o diag.csv
```

| Option | Meaning | Default |
|---|---|---|
| `-l`, `-P` | listen address and port | `0.0.0.0`, `18029` |
| `-b` | backend spec (table above) | `sock:/tmp/pqcd.sock` |
| `-s` | ECU key slot used for the 0x29 0x02 proof | `0` |
| `-C`, `-E` | CA certificate and ECU certificate, DER | none (0x29 answers NRC 0x22) |
| `-p` | SCHED_FIFO priority of every diagd thread | `60` |
| `-w`, `-W` | send `7F <SID> 78` after `-w` ms, repeat every `-W` ms | `45`, `4000` |
| `-n` | skip the validity period check | off |
| `-o` | CSV log, one row per final response | none |

Without SCHED_FIFO privilege (for example a Linux test host) diagd prints
`priority not applied: ...` once and continues at the default priority.

## Tests

`make -C diag LIBOQS_PREFIX=... all test` builds `test_x509min`, which checks
malformed DER and then builds ML-DSA certificates in memory and runs the 0x29
flow (0x02, 0x03, write after authentication) and every rejection NRC through
the direct backend. Set `X509_TEST_CERT` and `X509_TEST_CA` to DER files to
also check an external certificate.
