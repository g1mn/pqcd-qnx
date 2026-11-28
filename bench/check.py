#!/usr/bin/env python3
"""bench/check.py: QX12 checks of the measurement against bench/SPEC.md. Standard library only.

  python3 -I bench/check.py --frozen
      the tag spec-frozen exists, bench/SPEC.md in the working copy equals the tagged file, no blanks.
  python3 -I bench/check.py [--results bench/results] [--rehearsal]
      1. spec-frozen commit time is earlier than the oldest tester.csv under the results folder
      2. per configuration, 29-02 rows = auths_per_run x runs of that configuration in the SPEC order
         (one 29-02 row per authentication attempt; 29-03 rows follow positive 29 02 only)
      3. every run's env.txt command line carries the spec-params values
      4. summary.json has, per configuration, the P2 ratio, 0x78 count, over 5000 ms count, p50, p99, max,
         and its counts equal a recount from the tester.csv files
      5. every run says where: target and a QNX uname (not with --rehearsal)
      --rehearsal skips 1 and 5 and accepts a subset of the configurations (a Linux host has no devpqc).
  python3 -I bench/check.py --selftest
Exit 0 PASS, 1 FAIL, 64 usage.
"""
import argparse
import csv
import datetime
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIELDS = ("final_within_p2_ratio", "needed_0x78", "final_over_p2star", "p50_ms", "p99_ms", "max_ms")
FLAG_OF = {"auths_per_run": "--auths", "interval_ms": "--interval-ms", "warmup_s": "--warmup-s",
           "threads": "--threads", "service_prio": "--service-prio", "load_busy_ms": "--load-busy-ms",
           "load_idle_ms": "--load-idle-ms", "p2_client_margin_ms": "--p2-client-margin-ms",
           "hard_timeout_ms": "--hard-timeout-ms", "ota_interval_ms": "--ota-interval-ms",
           "pending_ms": "--pending-ms", "repeat_ms": "--repeat-ms", "port": "--port"}


def spec_params(text):
    m = re.search(r"^```spec-params\n(.*?)^```", text, re.S | re.M)
    if not m:
        raise ValueError("no spec-params block")
    out = {}
    for line in m.group(1).splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    return r.returncode, r.stdout.strip()


def check_frozen(repo):
    errs = []
    rc, _ = git(repo, "rev-parse", "-q", "--verify", "refs/tags/spec-frozen")
    if rc != 0:
        return ["tag spec-frozen does not exist (bash bench/freeze-spec.sh)"]
    rc, tagged = git(repo, "show", "spec-frozen:bench/SPEC.md")
    if rc != 0:
        errs.append("bench/SPEC.md is not in the spec-frozen commit")
    else:
        with open(os.path.join(repo, "bench", "SPEC.md"), encoding="utf-8") as f:
            if f.read().strip() != tagged.strip():
                errs.append("bench/SPEC.md differs from the spec-frozen version")
        if "____" in tagged:
            errs.append("the frozen SPEC still has blanks")
    return errs


def run_dirs(results):
    return sorted(d for d in glob.glob(os.path.join(results, "*")) if os.path.isfile(os.path.join(d, "tester.csv")))


def recount(rows):
    n29 = sum(1 for r in rows if r["step"] == "29-02")
    within = sum(1 for r in rows if r["pending_count"] in ("", "0") and r["final_ms"] and float(r["final_ms"]) <= 50.0)
    pend = sum(1 for r in rows if r["pending_count"] not in ("", "0"))
    return n29, within, pend


def check_results(repo, results, rehearsal):
    errs, info = [], []
    with open(os.path.join(repo, "bench", "SPEC.md"), encoding="utf-8") as f:
        p = spec_params(f.read())
    order = [r.split(",") for r in p["order"].split(";")]
    runs_per_cfg = {}
    for rnd in order:
        for c in rnd:
            runs_per_cfg[c] = runs_per_cfg.get(c, 0) + 1
    dirs = run_dirs(results)
    if not dirs:
        return ["no run folders with tester.csv under " + results], info

    # 1. freeze time before the first CSV
    first_csv = min(os.path.getmtime(os.path.join(d, "tester.csv")) for d in dirs)
    first_iso = datetime.datetime.fromtimestamp(first_csv, datetime.timezone.utc).isoformat(timespec="seconds")
    info.append(f"first tester.csv {first_iso}")
    if not rehearsal:
        rc, ci = git(repo, "log", "-1", "--format=%cI", "spec-frozen")
        if rc != 0 or not ci:
            errs.append("no spec-frozen commit")
        else:
            t_frozen = datetime.datetime.fromisoformat(ci).timestamp()
            info.append(f"spec-frozen {ci}")
            if not t_frozen < first_csv:
                errs.append(f"spec-frozen {ci} is not earlier than the first tester.csv {first_iso}")

    # 2, 3, 5 per run
    rows_by_cfg, total_rows = {}, 0
    for d in dirs:
        with open(os.path.join(d, "tester.csv"), newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        total_rows += len(rows)
        labels = {r["label"] for r in rows}
        if len(labels) != 1:
            errs.append(f"{os.path.basename(d)}: labels {sorted(labels)}")
            continue
        cfg = labels.pop()
        rows_by_cfg.setdefault(cfg, []).extend(rows)
        env = open(os.path.join(d, "env.txt"), encoding="utf-8", errors="replace").read()
        cmd = next((l for l in env.splitlines() if l.startswith("cmdline: ")), "")
        toks = cmd.split()
        for k, flag in FLAG_OF.items():
            if flag not in toks or toks.index(flag) + 1 >= len(toks) or toks[toks.index(flag) + 1] != p[k]:
                errs.append(f"{os.path.basename(d)}: {flag} is not {p[k]} in env.txt cmdline")
        if not rehearsal:
            if "where: target" not in env:
                errs.append(f"{os.path.basename(d)}: not a target run")
            tu = next((l for l in env.splitlines() if l.startswith("target_uname: ")), "")
            if "QNX" not in tu:
                errs.append(f"{os.path.basename(d)}: target uname is not QNX")
    want_cfgs = set(runs_per_cfg)
    if not rehearsal and set(rows_by_cfg) != want_cfgs:
        errs.append(f"configurations {sorted(rows_by_cfg)} != {sorted(want_cfgs)}")
    auths = int(p["auths_per_run"])
    for cfg, rows in sorted(rows_by_cfg.items()):
        n29, within, pend = recount(rows)
        want = auths * runs_per_cfg.get(cfg, 0)
        info.append(f"{cfg}: 29-02 rows {n29} (want {want}), all rows {len(rows)}")
        if n29 != want:
            errs.append(f"{cfg}: 29-02 rows {n29}, SPEC wants {want}")
    info.append(f"tester.csv rows in total {total_rows}, 29-02 rows {sum(recount(r)[0] for r in rows_by_cfg.values())}")

    # 4. summary.json
    sp = os.path.join(results, "summary.json")
    if not os.path.isfile(sp):
        errs.append("no summary.json in " + results)
    else:
        s = json.load(open(sp, encoding="utf-8"))
        by = {c["name"]: c for c in s.get("configs", [])}
        for cfg, rows in rows_by_cfg.items():
            c = by.get(cfg)
            if not c:
                errs.append(f"summary.json has no {cfg}")
                continue
            miss = [k for k in FIELDS if k not in c]
            if miss:
                errs.append(f"summary.json {cfg} lacks {miss}")
            n29, within, pend = recount(rows)
            if (c.get("requests"), c.get("final_within_p2"), c.get("needed_0x78"), c.get("authentications")) != \
                    (len(rows), within, pend, n29):
                errs.append(f"summary.json {cfg} counts differ from the recount")
            else:
                info.append(f"{cfg}: within P2 {within}/{len(rows)}, 0x78 {pend}, over 5000 ms {c.get('final_over_p2star')}, "
                            f"p50 {c.get('p50_ms')} p99 {c.get('p99_ms')} max {c.get('max_ms')}")
    return errs, info


def selftest():
    hdr = "seq,label,step,t_send_ns,t_first_ns,t_final_ns,first_ms,final_ms,pending_count,max_pending_gap_ms,outcome,nrc\n"
    spec = ("# s\n\n```spec-params\nconfigs=direct,sockd\norder=direct,sockd;sockd,direct\nauths_per_run=2\n"
            "interval_ms=100\nwarmup_s=0\nthreads=4\nservice_prio=10\nload_busy_ms=8\nload_idle_ms=2\n"
            "p2_client_margin_ms=5\nhard_timeout_ms=10000\nota_interval_ms=0\npending_ms=45\nrepeat_ms=4000\nport=18029\n```\n")
    flags = ("--auths 2 --interval-ms 100 --warmup-s 0 --threads 4 --service-prio 10 --load-busy-ms 8 "
             "--load-idle-ms 2 --p2-client-margin-ms 5 --hard-timeout-ms 10000 --ota-interval-ms 0 "
             "--pending-ms 45 --repeat-ms 4000 --port 18029")
    passed = 0
    with tempfile.TemporaryDirectory() as t:
        os.makedirs(os.path.join(t, "bench"))
        open(os.path.join(t, "bench", "SPEC.md"), "w").write(spec)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@t", GIT_COMMITTER_DATE="2026-01-01T00:00:00+00:00",
                   GIT_AUTHOR_DATE="2026-01-01T00:00:00+00:00")
        for a in (["init", "-q"], ["add", "bench/SPEC.md"], ["commit", "-q", "-m", "spec"], ["tag", "spec-frozen"]):
            subprocess.run(["git", "-C", t, *a], check=True, env=env, capture_output=True)
        assert check_frozen(t) == [], "frozen"
        res = os.path.join(t, "bench", "results")

        def make(n_auth_last=2, cmd_flags=flags, uname="QNX localhost 8.0.0"):
            if os.path.isdir(res):
                import shutil
                shutil.rmtree(res)
            os.makedirs(res)
            dirs = []
            for i, c in enumerate(["direct", "sockd", "sockd", "direct"]):
                d = os.path.join(res, f"{i + 1:02d}-{c}")
                os.makedirs(d)
                n = n_auth_last if i == 3 else 2
                lines = [hdr]
                for k in range(n):
                    lines.append(f"{2 * k},{c},29-02,1,2,3,10.000,10.000,0,,positive,\n")
                    lines.append(f"{2 * k + 1},{c},29-03,1,2,3,60.000,60.000,1,10.000,positive,\n")
                open(os.path.join(d, "tester.csv"), "w").write("".join(lines))
                open(os.path.join(d, "env.txt"), "w").write(
                    f"where: target\ntarget_uname: {uname}\ncmdline: bench/run.sh --config {c} {cmd_flags}\n")
                dirs.append(d)
            sys.dont_write_bytecode = True
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import collect
            import io
            import contextlib
            with contextlib.redirect_stdout(io.StringIO()):
                collect.run_collection(dirs, os.path.join(res, "summary.json"), p2_client_margin_ms=5.0)

        make()
        e, _ = check_results(t, res, False)
        assert e == [], e
        passed += 1
        make(n_auth_last=1)
        e, _ = check_results(t, res, False)
        assert any("29-02 rows" in x for x in e), e
        passed += 1
        make(cmd_flags=flags.replace("--auths 2", "--auths 3"))
        e, _ = check_results(t, res, False)
        assert any("--auths" in x for x in e), e
        passed += 1
        make(uname="Linux host 7.0")
        e, _ = check_results(t, res, False)
        assert any("not QNX" in x for x in e), e
        e, _ = check_results(t, res, True)
        assert e == [], e
        passed += 2
        # a CSV older than the freeze commit
        make()
        os.utime(os.path.join(res, "01-direct", "tester.csv"), (1600000000, 1600000000))
        e, _ = check_results(t, res, False)
        assert any("not earlier" in x for x in e), e
        passed += 1
        # summary.json that does not match the CSV
        make()
        s = json.load(open(os.path.join(res, "summary.json")))
        s["configs"][0]["needed_0x78"] += 1
        json.dump(s, open(os.path.join(res, "summary.json"), "w"))
        e, _ = check_results(t, res, False)
        assert any("recount" in x for x in e), e
        passed += 1
        # SPEC edited after the freeze
        open(os.path.join(t, "bench", "SPEC.md"), "a").write("x\n")
        assert any("differs" in x for x in check_frozen(t))
        passed += 1
    print(f"BENCH-CHECK SELFTEST PASS {passed}/8")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--frozen", action="store_true")
    ap.add_argument("--results", default=os.path.join(REPO, "bench", "results"))
    ap.add_argument("--rehearsal", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--repo", default=REPO)
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.frozen:
        errs = check_frozen(a.repo)
        for x in errs:
            print("FAIL", x)
        print("FROZEN PASS" if not errs else "FROZEN FAIL")
        return 0 if not errs else 1
    errs, info = check_results(a.repo, a.results, a.rehearsal)
    for x in info:
        print("INFO", x)
    for x in errs:
        print("FAIL", x)
    print(("BENCH PASS" if not errs else "BENCH FAIL") + (" (rehearsal: freeze time and QNX not checked)" if a.rehearsal else ""))
    return 0 if not errs else 1


if __name__ == "__main__":
    sys.exit(main())
