#!/usr/bin/env python3
"""Compare two remote/linux-base result folders (for example aarch64 vs the Azure x86_64 rerun).

    python3 -I vm/compare-base.py <results/A> <results/B>

Compares what must not depend on the CPU: unit test verdicts, KAT hashes, ACVP-Server case verdicts
and RESULT lines, the CMake arguments, and the defined (not #undef) lines of oqsconfig.h.
Timings and speed numbers are not compared. Exit 0 when everything listed matches.
"""
import re
import sys
from pathlib import Path


def lines(p: Path, prefix: str) -> list[str]:
    try:
        return [l.rstrip("\n") for l in p.read_text().splitlines() if l.startswith(prefix)]
    except FileNotFoundError:
        return [f"<missing {p.name}>"]


def tests(d: Path) -> list[str]:
    # "TEST test_kem ML-KEM-512 PASS rc=0 0s" -> drop the time
    return [" ".join(l.split()[:5]) for l in lines(d / "tests.txt", "TEST ")]


def kat(d: Path) -> list[str]:
    return lines(d / "kat.txt", "KAT ") + lines(d / "kat.txt", "RESULT ")


def acvp(d: Path) -> list[str]:
    return lines(d / "acvp.txt", "CASE ") + lines(d / "acvp.txt", "RESULT ")


def selftest(d: Path) -> list[str]:
    return lines(d / "acvp-selftest.txt", "RESULT ")


def cmake(d: Path) -> list[str]:
    return lines(d / "cmake-args.txt", "")


def config(d: Path) -> list[str]:
    try:
        txt = (d / "oqsconfig.h").read_text()
    except FileNotFoundError:
        return ["<missing oqsconfig.h>"]
    # CPU-dependent defines (ARCH_*, build target string, OQS_USE_*_INSTRUCTIONS) are expected to differ.
    arch = re.compile(r"#define (ARCH_|OQS_COMPILE_BUILD_TARGET|OQS_USE_\w+_INSTRUCTIONS)")
    return sorted(l for l in txt.splitlines() if l.startswith("#define ") and not arch.match(l))


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    a, b = Path(sys.argv[1]), Path(sys.argv[2])
    bad = 0
    for name, fn in [("unit tests", tests), ("KAT", kat), ("ACVP cases", acvp), ("ACVP self-test", selftest),
                     ("cmake args", cmake), ("oqsconfig defines", config)]:
        la, lb = fn(a), fn(b)
        same = la == lb and not any(l.startswith("<missing") for l in la)
        print(f"{'SAME' if same else 'DIFF'} {name}: {len(la)} vs {len(lb)} lines")
        if not same:
            bad = 1
            sa, sb = set(la), set(lb)
            for l in sorted(sa - sb)[:5]:
                print(f"  only {a.name}: {l}")
            for l in sorted(sb - sa)[:5]:
                print(f"  only {b.name}: {l}")
    for d in (a, b):
        env = (d / "env.txt")
        if env.exists():
            u = [l for l in env.read_text().splitlines() if l.startswith("uname ")]
            print(f"{d.name}: {u[0] if u else 'uname ?'}")
    print("RESULT compare", "same" if bad == 0 else "different")
    return bad


if __name__ == "__main__":
    sys.exit(main())
