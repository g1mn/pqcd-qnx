#!/usr/bin/env python3
"""Compute PH(M) for ML-DSA pre-hash ACVP test cases.

Origin and references:
- FIPS 204 Section 5.4, Algorithm 4/5 (HashML-DSA)
- liboqs tests/test_acvp_vectors.py (calc_hash)
"""

import hashlib
import os
import sys


def compute_ph(msg_hex: str, hash_alg: str) -> str:
    try:
        msg_bytes = bytes.fromhex(msg_hex)
    except Exception:
        return ""

    try:
        if hash_alg == "SHA2-224":
            return hashlib.sha224(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA2-256":
            return hashlib.sha256(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA2-384":
            return hashlib.sha384(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA2-512":
            return hashlib.sha512(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA2-512/224":
            return hashlib.new("sha512_224", msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA2-512/256":
            return hashlib.new("sha512_256", msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA3-224":
            return hashlib.sha3_224(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA3-256":
            return hashlib.sha3_256(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA3-384":
            return hashlib.sha3_384(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHA3-512":
            return hashlib.sha3_512(msg_bytes).hexdigest().upper()
        elif hash_alg == "SHAKE-128":
            return hashlib.shake_128(msg_bytes).hexdigest(32).upper()
        elif hash_alg == "SHAKE-256":
            return hashlib.shake_256(msg_bytes).hexdigest(64).upper()
        else:
            return ""
    except Exception:
        # If hash algorithm is not supported by hashlib (e.g. sha512_224 missing)
        return ""


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <cases_dir>", file=sys.stderr)
        sys.exit(64)

    cases_dir = sys.argv[1]
    in_file = os.path.join(cases_dir, "dsa65_sigver_prehash.tsv")
    out_file = os.path.join(cases_dir, "dsa65_sigver_prehash_ph.tsv")

    if not os.path.isfile(in_file):
        print(f"ERROR: input file {in_file} not found", file=sys.stderr)
        sys.exit(1)

    with open(in_file, "r", encoding="utf-8") as fin, \
         open(out_file, "w", encoding="utf-8") as fout:
        header = fin.readline()
        if not header.startswith("#"):
            print("ERROR: expected header starting with #", file=sys.stderr)
            sys.exit(1)
        fout.write("#tcId\tpk\tph\tctx\thashAlg\tsig\texpect\treason\n")
        rows = empty_ph = 0
        for line in fin:
            line = line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            # A short row is passed through (padded) so acvp_oqs reports it as FAIL instead of losing it.
            cols += [""] * (8 - len(cols))
            tcid = cols[0]
            pk = cols[1]
            msg = cols[2]
            ctx = cols[3]
            hash_alg = cols[4]
            sig = cols[5]
            expect = cols[6]
            reason = cols[7]

            ph = compute_ph(msg, hash_alg)
            rows += 1
            empty_ph += (ph == "")
            fout.write(f"{tcid}\t{pk}\t{ph}\t{ctx}\t{hash_alg}\t{sig}\t{expect}\t{reason}\n")
    print(f"{out_file}: {rows} rows, {empty_ph} without PH (counted as FAIL by acvp_oqs)")


if __name__ == "__main__":
    main()
