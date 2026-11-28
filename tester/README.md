# UDS Host Tester (`tester/uds_tester.py`)

Host tester implementing the diagnostic client side of the UDS service 0x29 certificate exchange over TCP (length-prefixed framing per `docs/PROTOCOL.md`).

The tool runs with standard Python 3.10+ and `cryptography>=50.0.2`. The `udsoncan` library is optional; when absent, the built-in raw encoder handles all UDS PDUs.

Timing verdicts are computed by bench/collect.py.

When `udsoncan` 1.26.1 is importable, `selftest` also checks that the udsoncan encoder and the raw encoder give the same request bytes and that udsoncan's response interpretation matches this tool's parser. Both checks passed with the 1.26.1 wheel on 2026-11-10. Sockets and framing are always this tool's own (udsoncan's `SocketConnection` framing is not used).

## Subcommands

1. `selftest`: Offline self-test verifying frame encoding/decoding, raw encoder PDU bytes, synthetic response parsing, in-memory ML-DSA-65 signatures, and certificate generation.
   ```bash
   python3 -I tester/uds_tester.py selftest
   ```

2. `mkcerts`: Generate root CA, tester client, ECU server, and negative test certificates.
   The output directory must reside either under `ext/`, `build*/`, or outside the repository (e.g. temporary directory) so private keys are never committed.
   ```bash
   python3 -I tester/uds_tester.py mkcerts --out ext/certs --ecu-pk ext/ecu.pk --alg ML-DSA-65
   ```

3. `auth`: Execute a single positive authentication flow on a new TCP connection (29 08 -> 29 02 -> ECU cert check -> 29 03 -> 2E F1 A0 write -> 22 F1 A0 read).
   ```bash
   python3 -I tester/uds_tester.py auth --host 127.0.0.1 --port 18029 --certs ext/certs --label sockd
   ```

4. `negative`: Run test suite of positive and negative cases against the target, opening a fresh connection for each case. The `valid` case also checks the ECU certificate, the ECU proof and returnValue `0x11`/`0x12`, like `auth`.
   ```bash
   python3 -I tester/uds_tester.py negative --host 127.0.0.1 --port 18029 --certs ext/certs --label sockd
   ```

5. `load`: Run repeated authentication requests at fixed intervals over a persistent TCP connection and log raw timing measurements to CSV.
   `--count`, `--interval-ms` and `--label` are required parameters without defaults. The ECU certificate and ECU proof are checked once, on the first authentication, outside any timed request.
   ```bash
   python3 -I tester/uds_tester.py load --host 127.0.0.1 --port 18029 --certs ext/certs --count 20 --interval-ms 100 --label sockd --out run/tester.csv
   ```

## Negative Test Cases

| Case | Request Flow | Expected Result |
|---|---|---|
| valid | 29 02 normal -> 29 03 normal | positive (69 03 12) |
| write_unauth | 2E F1 A0 01 | 0x34 |
| pown_without_cert | 29 03 (zero-filled proof) | 0x24 |
| tampered_sig | 29 02 neg/tampered_sig.der | 0x51 |
| wrong_issuer | 29 02 neg/wrong_issuer.der | 0x52 |
| expired | 29 02 neg/expired.der | 0x50 |
| garbage | 29 02 neg/garbage.der | 0x54 |
| wrong_type | 29 02 neg/wrong_type.der | 0x53 |
| bad_proof | 29 02 normal -> 29 03 (bad challenge) | 0x58 |
| short_proof | 29 02 normal -> 29 03 (10-byte proof) | 0x58 |

## Output CSV Columns

The `load` subcommand outputs CSV with the following header:
`seq,label,step,t_send_ns,t_first_ns,t_final_ns,first_ms,final_ms,pending_count,max_pending_gap_ms,outcome,nrc`

- `seq`: 0-based request sequence number
- `label`: Configuration label passed via `--label`
- `step`: UDS request step (`29-02`, `29-03`, `2E`)
- `t_send_ns`: Monotonic timestamp immediately before `sendall`
- `t_first_ns`: Monotonic timestamp when the first response (including 0x78) is fully received
- `t_final_ns`: Monotonic timestamp when the final response is fully received
- `first_ms`: Elapsed time from send to first response in milliseconds (3 decimals)
- `final_ms`: Elapsed time from send to final response in milliseconds (3 decimals)
- `pending_count`: Count of intermediate 0x78 frames received
- `max_pending_gap_ms`: Maximum gap between a 0x78 frame and the next frame in milliseconds
- `outcome`: Request outcome (`positive`, `negative`, `no_response`, `conn_error`)
- `nrc`: Hex-formatted Negative Response Code (e.g. `0x51`) for negative outcomes
