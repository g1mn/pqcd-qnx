#!/usr/bin/env python3
"""Run liboqs kat_kem / kat_sig and compare the SHA-256 of their stdout with tests/KATs/<kind>/kats.json.

This is the check in liboqs tests/test_kat.py ('single') and tests/test_kat_all.py ('all', the --all flag),
without pytest. Usage:
    python3 -I kat_check.py [--runner '<prefix>'] <build>/tests <liboqs>/tests/KATs
--runner runs each binary through a command prefix, e.g. an ssh command to a QNX target (vm/loop.sh), and
<build>/tests is then the directory on that target. Only stdout is hashed, so ssh notices on stderr do not count.
One line per check:
    KAT <binary> <alg> <single|all> PASS|FAIL rc=<n> sha256=<got> expected=<want>
Exit 0 only when every check is PASS.
"""
import hashlib
import json
import os
import shlex
import subprocess
import sys

KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


def main():
    args = sys.argv[1:]
    runner = []
    if len(args) >= 2 and args[0] == "--runner":
        runner, args = shlex.split(args[1]), args[2:]
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 64
    bindir, katdir = args
    total = bad = 0
    for kind, binary, algs in (("kem", "kat_kem", KEMS), ("sig", "kat_sig", SIGS)):
        with open(os.path.join(katdir, kind, "kats.json")) as fh:
            kats = json.load(fh)
        for alg in algs:
            for mode in ("single", "all"):
                cmd = runner + [os.path.join(bindir, binary), alg] + (["--all"] if mode == "all" else [])
                try:
                    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1800)
                    rc, out = p.returncode, p.stdout
                except (OSError, subprocess.TimeoutExpired) as e:
                    rc, out = -1, b""
                    print(f"# {binary} {alg} {mode}: {type(e).__name__}", file=sys.stderr)
                got = hashlib.sha256(out.decode("utf-8", "replace").replace("\r\n", "\n").encode()).hexdigest()
                want = kats.get(alg, {}).get(mode, "missing")
                # test_kat.py ignores the kat_kem return code and requires 0 from kat_sig; keep the same rule.
                ok = got == want and (rc == 0 or kind == "kem") and rc != -1
                total += 1
                bad += 0 if ok else 1
                print(f"KAT {binary} {alg} {mode} {'PASS' if ok else 'FAIL'} rc={rc} sha256={got} expected={want}")
                sys.stdout.flush()
    print(f"RESULT kat {total - bad}/{total}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
