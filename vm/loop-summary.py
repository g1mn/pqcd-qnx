#!/usr/bin/env python3
"""Summarise one vm/loop.sh round into <out>/SUMMARY.json. Reads only text files the round wrote.

    python3 -I vm/loop-summary.py <out dir> <mode>

The last stdout line is 'RESULT round=<id> mode=<mode> pass=<true|false> failed=<stages> sig=<hash>'.
'sig' is a hash of the first error lines of the failed stages with paths, line numbers and long numbers
removed, so vm/cycle.sh can stop when two rounds in a row fail the same way.
"""
import hashlib
import json
import os
import re
import sys

REQUIRED = ["env", "fetch", "build", "pqcd", "target", "push", "tests", "kat", "speed", "acvp"]
# Stages whose failures come from repo code agy may touch (port/, conformance/acvp/, pqcd/qnx/).
CODE_STAGES = {"build", "pqcd", "tests", "kat", "speed", "acvp"}
# Hard errors first, then softer failure words. CMake '-- Looking for x - not found' status lines are not errors.
ERR_HARD = re.compile(r"(\berror\b|CMake Error|CHECK FAILED|undefined reference|fatal error|cannot find -l)", re.I)
ERR_SOFT = re.compile(r"(No such file|not found|STOP|FAIL|Segmentation|Abort|timed out)", re.I)
FILE_REF = re.compile(r"([\w./+-]+\.(?:c|h|cmake|txt|sh|mk|py)):\d+")


def read(out, name):
    try:
        with open(os.path.join(out, name), errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def first_errors(text, limit):
    lines = [ln.strip() for ln in text.splitlines() if not ln.startswith(("#", "-- "))]
    hard = [ln for ln in lines if ERR_HARD.search(ln)]
    soft = [ln for ln in lines if ERR_SOFT.search(ln) and not ERR_HARD.search(ln)]
    return (hard + soft)[:limit]


def rel(path, home):
    """Repo-relative path for files under <home>/src/ (and pqcd-relative names from 'make -C pqcd')."""
    for pre in (home.rstrip("/") + "/src/",):
        if path.startswith(pre):
            return path[len(pre):]
    if re.match(r"(core|qnx|sockd|direct)/", path):
        return "pqcd/" + path
    return path


def norm(line, home):
    line = line.replace(home, "")
    line = re.sub(r"/[\w./+-]*/(src|work|kit)/", "/", line)
    line = re.sub(r":\d+(:\d+)?", ":N", line)
    line = re.sub(r"0x[0-9a-fA-F]+", "0xN", line)
    line = re.sub(r"\b\d{3,}\b", "N", line)
    line = re.sub(r"\b\d+s\b", "Ns", line)
    return line


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 64
    out, mode = sys.argv[1], sys.argv[2]
    rid = os.path.basename(os.path.normpath(out))
    home = os.path.dirname(os.path.dirname(os.path.normpath(out)))
    stages = {}
    for ln in read(out, "stages.tsv").splitlines():
        parts = ln.split("\t")
        if len(parts) >= 2:
            stages[parts[0]] = {"status": parts[1], "detail": parts[2] if len(parts) > 2 else ""}
    env = read(out, "env.txt")
    accel = next((ln.split(" ", 1)[1] for ln in env.splitlines() if ln.startswith("accel ")), "not reached")
    qv = env.split("qcc_V\n", 1)[1].splitlines()[:2] if "qcc_V\n" in env else []

    tests = read(out, "tests.txt")
    kat = read(out, "kat.txt")
    acvp_sum = read(out, "acvp-summary.txt")
    acvp = {}
    for key, label in (("normal", "Normal cases"), ("selftest", "Mutated cases")):
        m = re.search(label + r".*?: (\d+) total of (\d+) rows \| (\d+) PASS \| (\d+) FAIL \| (\d+) N/A \| exit=(\S+)",
                      acvp_sum)
        if m:
            acvp[key] = dict(zip(["total", "rows", "pass", "fail", "na", "exit"],
                                 [int(x) for x in m.groups()[:5]] + [m.group(6)]))
    kat_result = re.search(r"^RESULT kat (\d+)/(\d+)", kat, re.M)

    errors = {}
    sources = {"build": "build.log", "pqcd": "pqcd-qnx.log", "tests": "tests.txt", "kat": "kat.txt",
               "speed": None, "acvp": "acvp-summary.txt"}
    for name in REQUIRED:
        st = stages.get(name, {"status": "NOT_RUN"})["status"]
        if st != "FAIL":
            continue
        src = sources.get(name)
        lines = first_errors(read(out, src), 8) if src else []
        if name == "speed":
            lines = [ln for f in ("speed_kem.txt", "speed_sig.txt") for ln in read(out, f).splitlines()[-3:]]
        if name == "acvp":
            lines += [ln for ln in read(out, "acvp.txt").splitlines() if re.match(r"CASE \S+ \S+ FAIL", ln)][:3]
        if not lines:
            lines = [stages[name]["detail"]]
        errors[name] = lines

    failed = [n for n in REQUIRED if stages.get(n, {}).get("status") == "FAIL"]
    not_run = [n for n in REQUIRED if n not in stages]
    passed = not failed and all(stages.get(n, {}).get("status") == "PASS" for n in REQUIRED)
    error_files = sorted({rel(m.group(1), home) for ls in errors.values() for ln in ls for m in FILE_REF.finditer(ln)})
    errors = {n: [ln.replace(home.rstrip("/") + "/src/", "") for ln in ls] for n, ls in errors.items()}
    sig_src = sorted(f"{n}|{norm(ln, home)}" for n, ls in errors.items() for ln in ls[:3])
    sig = hashlib.sha256("\n".join(sig_src).encode()).hexdigest()[:12] if sig_src else ""

    summary = {
        "round": rid,
        "mode": mode,
        # vm/selftest/qnx-double/run.sh sets QNX_LOOP_EVIDENCE_KIND so a test double round never reads as QNX.
        "evidence_kind": os.environ.get("QNX_LOOP_EVIDENCE_KIND")
        or ("QNX target" if mode == "qnx" else "rehearsal on a Linux host, not QNX evidence"),
        "accel": accel,
        "qcc": qv,
        "target_uname": read(out, "target-uname.txt").strip()[:200],
        "stages": {n: stages.get(n, {"status": "NOT_RUN", "detail": ""}) for n in REQUIRED},
        "pass": passed,
        "failed": failed,
        "not_run": not_run,
        "infra_failure": [n for n in failed if n not in CODE_STAGES],
        "tests_pass": len(re.findall(r"^TEST \S+ \S+ PASS", tests, re.M)),
        "tests_lines": [ln for ln in tests.splitlines() if ln.startswith("TEST ")],
        "kat": {"pass": int(kat_result.group(1)), "total": int(kat_result.group(2))} if kat_result else None,
        "speed_lines": {f: len(read(out, f).splitlines()) for f in ("speed_kem.txt", "speed_sig.txt")},
        "acvp": acvp,
        "acvp_result_lines": [ln for ln in read(out, "acvp.txt").splitlines() if ln.startswith("RESULT ")],
        "errors": errors,
        "error_files": error_files,
        "signature": sig,
    }
    with open(os.path.join(out, "SUMMARY.json"), "w") as fh:
        json.dump(summary, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"RESULT round={rid} mode={mode} pass={'true' if passed else 'false'} "
          f"failed={','.join(failed) or '-'} sig={sig or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
