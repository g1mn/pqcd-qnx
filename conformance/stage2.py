#!/usr/bin/env python3
"""conformance/stage2.py: QX12 judge of a service round (vm/svc.sh) and of the target ACVP library path.

Recounts everything from the raw files, never from stages.tsv:
  acvp-target          the newest QNX loop round's acvp.txt (vm/loop.sh, library path, all ACVP-Server cases):
                       every tcId once, FAIL 0, PASS + N/A = N; its acvp-selftest.txt PASS 0
  acvp-devpqc-sigver   ML-DSA-65 sigVer (external interface, context strings) through the service:
                       every tcId of dsa65_sigver_pure.tsv once, FAIL 0, exit 0; the mutated copy PASS 0
  ietf-target          rows = conformance/ietf/MANIFEST.json m; tampered copies rejected = 2 x rows;
                       verdict agreement with the OpenSSL 3.5.9 raw judgement in ext/ietf-cases.tsv
  stress               STRESS ... PASS with 8 clients, no tamper accepted
  priority             reported, not a verdict (bench/SPEC.md 2: "checked on the target with `pidin` and the
                       `prio_trace` lines of `/dev/pqc/stats`, and reported either way"). The verdict needs the
                       report: prio_trace lines for clients 10 and 60 on the normal channel and client 60 on the
                       fixed channel, and pidin samples kept. The pattern checks keep their strict rules and go to
                       stage2.json "reported" with their ok values: client 60 served at 60 and client 10 at 10
                       (normal channel); client 60 served below 60 (fixed channel, -F).
                       11-19: these were verdict checks until the service round 20261119-173057-svc, where client 10
                       showed 10 to 60 (assigned 10). The probe round 20261119-181729-svc (pqcd -DPQCD_PRIO_PROBE)
                       found the rise only while the /dev/pqc/ctl attribute lock was held, each time with a priority
                       60 thread waiting for it (mutex priority inheritance), never after the unlock; client 60 was
                       never below 60. The rule for that change was written down before the probe round.
  keyscan              diagd with the service backend ABSENT, the service FOUND, diagd direct FOUND
  uds29                AUTH ACCEPTED and the negative suite exit 0
  ota                  INSTALLED with the upstream SHA-256, tampered REJECTED
  target               target-uname says QNX (not with --rehearsal)
  secrets              no key prefixes or private key blocks in the round

  python3 -I conformance/stage2.py --round evidence/raw/<id>-svc [--loop-round evidence/raw/<id>]
                                   [--rehearsal] [--write]
  python3 -I conformance/stage2.py --selftest
--write copies the judged raw files to evidence/ (acvp-target.txt, acvp-target-selftest.txt,
acvp-devpqc-sigver.txt, acvp-devpqc-sigver-selftest.txt, ietf-target.tsv, pidin-priority.txt, keyscan.txt,
stress.txt, uds29.txt, ota.txt, devpqc-stats.txt) and writes evidence/stage2.json. Not with --rehearsal.
It also copies the round's bench/ (the SPEC measurement, bench/run-all.sh) to bench/results/ with file times
kept, because bench/check.py, bench/SPEC.md 7 and the images read bench/results/. An existing bench/results/
is never overwritten.
Exit 0 pass, 1 fail, 64 usage.
"""
import argparse
import csv
import datetime
import json
import os
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import stage1  # noqa: E402  (tsv_cases, parse_case_file, judge_case_set)

CASES = os.path.join(REPO, "conformance", "acvp", "build-out", "cases")
MANIFEST = os.path.join(REPO, "conformance", "ietf", "MANIFEST.json")
IETF_TSV = os.path.join(REPO, "ext", "ietf-cases.tsv")
UPSTREAM_SHA256 = "162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae"
KEY_RE = re.compile(r"sb" r"p_|gh" r"p_|AK" r"IA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIV" r"ATE KEY")
PROMOTE = {  # evidence/ name: (which round, file in the round)
    "acvp-target.txt": ("loop", "acvp.txt"), "acvp-target-selftest.txt": ("loop", "acvp-selftest.txt"),
    "acvp-devpqc-sigver.txt": ("svc", "acvp-devpqc-sigver.txt"),
    "acvp-devpqc-sigver-selftest.txt": ("svc", "acvp-devpqc-sigver-selftest.txt"),
    "ietf-target.tsv": ("svc", "ietf-target.tsv"), "pidin-priority.txt": ("svc", "pidin-priority.txt"),
    "keyscan.txt": ("svc", "keyscan.txt"), "stress.txt": ("svc", "stress.txt"), "uds29.txt": ("svc", "uds29.txt"),
    "ota.txt": ("svc", "ota.txt"), "devpqc-stats.txt": ("svc", "devpqc-stats.txt"),
}


def rd(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def exit_of(text):
    m = re.findall(r"^# exit=(\d+)", text or "", re.M)
    return int(m[-1]) if m else None


def judge_sigver(rdir, cases_dir):
    want = {"dsa.sigver.pure": stage1.tsv_cases(cases_dir)["dsa.sigver.pure"]}
    out = {}
    checks = []
    for name, normal in (("acvp-devpqc-sigver.txt", True), ("acvp-devpqc-sigver-selftest.txt", False)):
        path = os.path.join(rdir, name)
        parsed = stage1.parse_case_file(path)
        if parsed is not None:
            parsed["exit"] = exit_of(rd(path))
        res, ck = stage1.judge_case_set(parsed, want, normal)
        res.pop("per_test", None)
        out[name] = res
        checks += [(f"{name}: {c}", ok, d) for c, ok, d in ck]
    return out, checks


def judge_acvp_target(loop_dir, cases_dir):
    if not loop_dir:
        return {"round": None}, [("acvp-target: a QNX loop round", False, "none given or found")]
    want = stage1.tsv_cases(cases_dir)
    out, checks = {"round": os.path.relpath(loop_dir, REPO)}, []
    for name, normal in (("acvp.txt", True), ("acvp-selftest.txt", False)):
        res, ck = stage1.judge_case_set(stage1.parse_case_file(os.path.join(loop_dir, name)), want, normal)
        res.pop("per_test", None)
        out[name] = res
        checks += [(f"acvp-target {name}: {c}", ok, d) for c, ok, d in ck]
    return out, checks


def judge_ietf(rdir, manifest, ietf_tsv):
    path = os.path.join(rdir, "ietf-target.tsv")
    text = rd(path)
    m = json.load(open(manifest))["counts"]["m_certificates"]
    if text is None:
        return {"m": m}, [("ietf-target.tsv present", False, "missing")]
    rows = list(csv.DictReader(text.splitlines(), delimiter="\t"))
    ref = {}
    if ietf_tsv and os.path.isfile(ietf_tsv):
        with open(ietf_tsv, newline="") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                ref[(r["impl"], r["level"])] = r
    keys = [(r["impl"], r["level"]) for r in rows]
    passed = sum(1 for r in rows if r["verdict"] == "pass")
    rejected = sum((r["tamper_sig"] == "fail") + (r["tamper_tbs"] == "fail") for r in rows)
    agree = sum(1 for r in rows if (r["impl"], r["level"]) in ref and
                r["verdict"] == ref[(r["impl"], r["level"])]["ossl_raw"] and
                r["tamper_sig"] == ref[(r["impl"], r["level"])]["tamper_sig_raw"] and
                r["tamper_tbs"] == ref[(r["impl"], r["level"])]["tamper_tbs_raw"])
    errors = sum(1 for r in rows if "error" in (r["verdict"], r["tamper_sig"], r["tamper_tbs"]))
    out = {"rows": len(rows), "m": m, "pass": passed, "tampered": 2 * len(rows), "tampered_rejected": rejected,
           "openssl_agree_rows": agree, "openssl_agree_rate": round(agree / len(rows), 4) if rows else None,
           "errors": errors, "backend": sorted({r["backend"] for r in rows})}
    checks = [("ietf rows = MANIFEST m", len(rows) == m and len(set(keys)) == len(keys), f"rows {len(rows)}, m {m}"),
              ("ietf tampered copies all rejected", rejected == 2 * len(rows), f"{rejected}/{2 * len(rows)}"),
              ("ietf no error verdicts", errors == 0, f"errors {errors}"),
              ("ietf agreement with OpenSSL raw judgement recorded", bool(ref), f"{agree}/{len(rows)}")]
    return out, checks


def judge_stress(rdir):
    t = rd(os.path.join(rdir, "stress.txt")) or ""
    m = re.search(r"^STRESS backend=(\S+) clients=(\d+) requests=(\d+) ok=(\d+) errors=(\d+) (PASS|FAIL)$", t, re.M)
    tam = sum(int(x) for x in re.findall(r"tamper_accepted (\d+)", t))
    if not m:
        return {}, [("stress line", False, "no STRESS line")]
    out = {"backend": m.group(1), "clients": int(m.group(2)), "requests": int(m.group(3)), "ok": int(m.group(4)),
           "tamper_accepted": tam}
    return out, [("stress: 8 clients, every request ok, no tamper accepted",
                  m.group(6) == "PASS" and int(m.group(2)) == 8 and int(m.group(3)) == int(m.group(4)) and tam == 0,
                  m.group(0))]


TRACE_RE = re.compile(r"^prio_trace client_prio (\d+) requests (\d+) thread_prio_min (-?\d+) thread_prio_max (-?\d+)"
                      r"(?: assigned_min (-?\d+) assigned_max (-?\d+))?", re.M)


def judge_priority(rdir, rehearsal):
    t = rd(os.path.join(rdir, "pidin-priority.txt")) or ""
    parts = re.split(r"^### fixed", t, maxsplit=1, flags=re.M)
    inherit = {int(a): (int(n), int(lo), int(hi)) for a, n, lo, hi, _, _ in TRACE_RE.findall(parts[0])}
    fixed = {int(a): (int(n), int(lo), int(hi)) for a, n, lo, hi, _, _ in TRACE_RE.findall(parts[1])} if len(parts) > 1 else {}
    samples = len(re.findall(r"^## sample ", t, re.M))
    out = {"inherit": {str(k): v for k, v in inherit.items()}, "fixed": {str(k): v for k, v in fixed.items()},
           "pidin_samples": samples}
    if rehearsal:
        return out, [("priority samples kept (rehearsal: no inheritance check)", samples > 0, f"samples {samples}")]
    ok_in = 60 in inherit and inherit[60][1:] == (60, 60) and 10 in inherit and inherit[10][1:] == (10, 10)
    ok_fx = 60 in fixed and fixed[60][1] == fixed[60][2] and fixed[60][2] < 60
    # SPEC 2: reported either way. Same strict rules as before, kept out of the verdict.
    out["reported"] = [{"name": "normal channel: client 60 served at 60, client 10 at 10", "ok": ok_in,
                        "detail": str(out["inherit"])},
                       {"name": "fixed channel (-F): client 60 served below 60", "ok": ok_fx, "detail": str(out["fixed"])}]
    present = 10 in inherit and 60 in inherit and 60 in fixed
    return out, [("priority reported: prio_trace for clients 10 and 60 (normal channel), client 60 (fixed channel)",
                  present, f"normal {sorted(inherit)}, fixed {sorted(fixed)}"),
                 ("pidin samples kept", samples > 0, f"samples {samples}")]


def judge_keyscan(rdir):
    t = rd(os.path.join(rdir, "keyscan.txt")) or ""
    got = re.findall(r"^KEYSCAN pid \S+ name \S+ .* (FOUND|ABSENT)$", t, re.M)
    # diagd opens its backend per connection: the scan counts only after one accepted authentication on each diagd
    auths = len(re.findall(r"^AUTH ACCEPTED", t, re.M))
    return {"results": got, "auths_before_scan": auths}, [
        ("keyscan: diagd(service) ABSENT, service FOUND, diagd(direct) FOUND, after one auth on each diagd",
         got == ["ABSENT", "FOUND", "FOUND"] and auths == 2, (" ".join(got) or "no KEYSCAN lines") + f", auths {auths}/2")]


def judge_uds29(rdir):
    t = rd(os.path.join(rdir, "uds29.txt")) or ""
    exits = [int(x) for x in re.findall(r"^# exit=(\d+)", t, re.M)]
    passes = len(re.findall(r"\bPASS\b", t))
    ok = "AUTH ACCEPTED" in t and exits == [0, 0]
    return {"exits": exits, "pass_words": passes}, [("uds29: auth accepted, negative suite exit 0", ok, f"exits {exits}")]


def judge_ota(rdir):
    t = rd(os.path.join(rdir, "ota.txt")) or ""
    ok = ("OTA RESULT INSTALLED" in t and "OTA RESULT REJECTED" in t and
          re.search(rf"^{UPSTREAM_SHA256}\b", t, re.M) is not None)
    return {}, [("ota: installed with the upstream SHA-256, tampered REJECTED", ok, "see ota.txt")]


def judge_target(rdir, rehearsal):
    u = (rd(os.path.join(rdir, "target-uname.txt")) or "").strip()
    if rehearsal:
        return {"uname": u[:80]}, []
    return {"uname": u[:80]}, [("target uname says QNX", "QNX" in u, u[:80])]


def judge_secrets(*dirs):
    hits = []
    for d in dirs:
        if not d:
            continue
        for root, _, files in os.walk(d):
            for f in files:
                p = os.path.join(root, f)
                if f.endswith((".sk", ".pem", ".key")):
                    hits.append(p)
                    continue
                t = rd(p)
                if t and KEY_RE.search(t):
                    hits.append(p)
    return {"hits": [os.path.relpath(h, REPO) for h in hits]}, [("no key material", not hits, f"{len(hits)} files")]


def judge(svc, loop, rehearsal, cases_dir=CASES, manifest=MANIFEST, ietf_tsv=IETF_TSV):
    res, checks = {}, []
    for name, (r, c) in {
        "acvp_target": judge_acvp_target(loop, cases_dir),
        "acvp_devpqc_sigver": judge_sigver(svc, cases_dir),
        "ietf_target": judge_ietf(svc, manifest, ietf_tsv),
        "stress": judge_stress(svc),
        "priority": judge_priority(svc, rehearsal),
        "keyscan": judge_keyscan(svc),
        "uds29": judge_uds29(svc),
        "ota": judge_ota(svc),
        "target": judge_target(svc, rehearsal),
        "secrets": judge_secrets(svc, loop),
    }.items():
        res[name] = r
        checks += c
    return res, checks


def newest(root, suffix):
    if not os.path.isdir(root):
        return None
    c = sorted(d for d in os.listdir(root) if d.endswith(suffix) and os.path.isdir(os.path.join(root, d)))
    return os.path.join(root, c[-1]) if c else None


def selftest():
    """Synthetic rounds: one good, then one broken file each; the judge must catch every break."""
    cases = stage1.tsv_cases(CASES)
    ids = cases["dsa.sigver.pure"]
    m = json.load(open(MANIFEST))["counts"]["m_certificates"]

    def good(d):
        os.makedirs(d)
        w = lambda n, t: open(os.path.join(d, n), "w").write(t)  # noqa: E731
        w("acvp-devpqc-sigver.txt", "".join(f"CASE dsa.sigver.pure {i} PASS x\n" for i in ids) +
          f"RESULT service dsa.sigver.pure {len(ids)}/{len(ids)}\n# exit=0, service path\n")
        w("acvp-devpqc-sigver-selftest.txt", "".join(f"CASE dsa.sigver.pure {i} FAIL x\n" for i in ids) +
          f"RESULT m dsa.sigver.pure 0/{len(ids)}\n# exit=1, service path\n")
        hdr = "impl\tlevel\tbackend\tverdict\ttamper_sig\ttamper_tbs\tnote\n"
        w("ietf-target.tsv", hdr + "".join(f"i{k}\tML-DSA-65\tdevpqc\tpass\tfail\tfail\t\n" for k in range(m)))
        w("stress.txt", "CLIENT 0 tamper_accepted 0\nSTRESS backend=devpqc clients=8 requests=800 ok=800 errors=0 PASS\n")
        w("pidin-priority.txt", "### inherit\n## sample 1\n"
          "prio_trace client_prio 10 requests 5 thread_prio_min 10 thread_prio_max 10 assigned_min 10 assigned_max 10\n"
          "prio_trace client_prio 60 requests 5 thread_prio_min 60 thread_prio_max 60 assigned_min 10 assigned_max 10\n"
          "### fixed (-F)\n## sample 1\nprio_trace client_prio 60 requests 5 thread_prio_min 10 thread_prio_max 10\n")
        w("keyscan.txt", "AUTH ACCEPTED\nAUTH ACCEPTED\n"
          "KEYSCAN pid 1 name diagd regions 3 bytes 9 unreadable 0 hits K=0 s1=0 t0=0 ABSENT\n"
          "KEYSCAN pid 2 name pqcd regions 3 bytes 9 unreadable 0 hits K=1 s1=1 t0=1 FOUND\n"
          "KEYSCAN pid 3 name diagd regions 3 bytes 9 unreadable 0 hits K=1 s1=1 t0=1 FOUND\n")
        w("uds29.txt", "AUTH ACCEPTED\n# exit=0\nPASS valid\n# exit=0\n")
        w("ota.txt", f"OTA RESULT INSTALLED reason=ok\n# exit=0\nOTA RESULT REJECTED reason=digest\n{UPSTREAM_SHA256}  -\n")
        w("target-uname.txt", "QNX localhost 8.0.0 2025/01/01-00:00:00EST x86pc x86_64\n")

    def loop_round(d):
        os.makedirs(d)
        lines = "".join(f"CASE {t} {i} PASS x\n" for t, v in cases.items() for i in v)
        res = "".join(f"RESULT l {t} {len(v)}/{len(v)}\n" for t, v in cases.items())
        open(os.path.join(d, "acvp.txt"), "w").write(lines + res + "# exit=0, 1s\n")
        lines = "".join(f"CASE {t} {i} FAIL x\n" for t, v in cases.items() for i in v)
        res = "".join(f"RESULT l {t} 0/{len(v)}\n" for t, v in cases.items())
        open(os.path.join(d, "acvp-selftest.txt"), "w").write(lines + res + "# exit=1, 1s\n")

    breaks = [
        ("sigver one FAIL", "acvp-devpqc-sigver.txt", lambda t: t.replace(" PASS x", " FAIL x", 1)),
        ("sigver one tcId missing", "acvp-devpqc-sigver.txt", lambda t: t.split("\n", 1)[1]),
        ("mutated sigver one PASS", "acvp-devpqc-sigver-selftest.txt", lambda t: t.replace(" FAIL x", " PASS x", 1)),
        ("ietf one row short", "ietf-target.tsv", lambda t: t.rsplit("\n", 2)[0] + "\n"),
        ("ietf tamper accepted", "ietf-target.tsv", lambda t: t.replace("pass\tfail\tfail", "pass\tpass\tfail", 1)),
        ("stress tamper accepted", "stress.txt", lambda t: t.replace("tamper_accepted 0", "tamper_accepted 1")),
        ("priority trace line missing", "pidin-priority.txt",
         lambda t: t.replace("prio_trace client_prio 10 requests 5 thread_prio_min 10 thread_prio_max 10 assigned_min 10 assigned_max 10\n", "")),
        ("key in diagd", "keyscan.txt", lambda t: t.replace("t0=0 ABSENT", "t0=1 FOUND")),
        ("keyscan without the auths", "keyscan.txt", lambda t: t.replace("AUTH ACCEPTED\n", "")),
        ("negative suite failed", "uds29.txt", lambda t: t.replace("# exit=0\nPASS valid\n# exit=0", "# exit=0\nPASS valid\n# exit=1")),
        ("ota digest differs", "ota.txt", lambda t: t.replace(UPSTREAM_SHA256[:8], "00000000")),
        ("linux uname", "target-uname.txt", lambda t: "Linux host 7.0.0 aarch64\n"),
        ("key block in a log", "stress.txt", lambda t: t + "-----BEGIN PRIV" "ATE KEY-----\n"),
    ]
    caught = 0
    with tempfile.TemporaryDirectory() as tmp:
        g, lp = os.path.join(tmp, "good"), os.path.join(tmp, "loop")
        good(g)
        loop_round(lp)
        _, ck = judge(g, lp, False, ietf_tsv=None)
        bad = [c for c in ck if not c[1] and not c[0].startswith("ietf agreement")]
        assert not bad, bad
        for i, (what, f, fn) in enumerate(breaks):
            d = os.path.join(tmp, f"b{i}")
            good(d)
            p = os.path.join(d, f)
            t = open(p).read()
            open(p, "w").write(fn(t))
            _, ck = judge(d, lp, False, ietf_tsv=None)
            if any(not ok for name, ok, _ in ck if not name.startswith("ietf agreement")):
                caught += 1
            else:
                print("NOT CAUGHT:", what)
        # priority patterns are reported, not judged: a broken pattern leaves the verdict alone and shows in 'reported'
        reports = [
            ("no inheritance", lambda t: t.replace("client_prio 60 requests 5 thread_prio_min 60 thread_prio_max 60",
                                                   "client_prio 60 requests 5 thread_prio_min 10 thread_prio_max 60")),
            ("client 10 raised", lambda t: t.replace("client_prio 10 requests 5 thread_prio_min 10 thread_prio_max 10",
                                                     "client_prio 10 requests 5 thread_prio_min 10 thread_prio_max 60")),
            ("fixed channel at 60", lambda t: t.replace("requests 5 thread_prio_min 10 thread_prio_max 10\n",
                                                        "requests 5 thread_prio_min 60 thread_prio_max 60\n")),
        ]
        r0, _ = judge(g, lp, False, ietf_tsv=None)
        assert all(r["ok"] for r in r0["priority"]["reported"]), r0["priority"]["reported"]
        for i, (what, fn) in enumerate(reports):
            d = os.path.join(tmp, f"r{i}")
            good(d)
            p = os.path.join(d, "pidin-priority.txt")
            t = open(p).read()
            open(p, "w").write(fn(t))
            r, ck = judge(d, lp, False, ietf_tsv=None)
            gate_ok = all(ok for name, ok, _ in ck if not name.startswith("ietf agreement"))
            if gate_ok and not all(x["ok"] for x in r["priority"]["reported"]):
                caught += 1
            else:
                print("NOT REPORTED (or judged):", what)
        # loop round with a FAIL in the library path
        d = os.path.join(tmp, "loopbad")
        loop_round(d)
        p = os.path.join(d, "acvp.txt")
        t = open(p).read()
        open(p, "w").write(t.replace(" PASS x", " FAIL x", 1))
        _, ck = judge(g, d, False, ietf_tsv=None)
        caught += any(not ok for name, ok, _ in ck if name.startswith("acvp-target"))
    total = len(breaks) + len(reports) + 1
    print(f"STAGE2-JUDGE SELFTEST {'PASS' if caught == total else 'FAIL'} {caught}/{total}")
    return 0 if caught == total else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--round", help="service round folder (evidence/raw/<id>-svc or evidence/rehearsal/<id>-svc)")
    ap.add_argument("--loop-round", help="QNX loop round with acvp.txt (default: newest under evidence/raw/ with SUMMARY.json)")
    ap.add_argument("--rehearsal", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--json-out", help="also write the result JSON here (any mode, nothing promoted)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    svc = a.round or newest(os.path.join(REPO, "evidence", "raw"), "-svc")
    if not svc or not os.path.isdir(svc):
        print("STAGE2 PENDING: no service round (vm/svc-run.sh --target vm)")
        return 2
    loop = a.loop_round
    if not loop and not a.rehearsal:
        loop = stage1.newest_round(os.path.join(REPO, "evidence", "raw"))
    res, checks = judge(svc, loop, a.rehearsal)
    fails = [c for c in checks if not c[1]]
    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    reported = [r for v in res.values() if isinstance(v, dict) for r in v.get("reported", [])]
    for r in reported:
        print(f"REPORT {'yes' if r['ok'] else 'no '}  {r['name']}: {r['detail']}")
    verdict = "pass" if not fails else "fail"
    print(f"STAGE2 {verdict.upper()} {len(checks) - len(fails)}/{len(checks)}" + (" (rehearsal, not QNX evidence)" if a.rehearsal else ""))
    out = {"verdict": verdict, "rehearsal": a.rehearsal,
           "judged_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "service_round": os.path.relpath(svc, REPO), "loop_round": os.path.relpath(loop, REPO) if loop else None,
           "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
           "reported": reported, "results": res}
    if a.json_out:
        with open(a.json_out, "w") as f:
            json.dump(out, f, indent=1)
    if a.write:
        if a.rehearsal:
            print("--write is not used with --rehearsal")
            return 64
        ev = os.path.join(REPO, "evidence")
        for name, (which, f) in PROMOTE.items():
            src = os.path.join(loop if which == "loop" else svc, f) if (loop or which == "svc") else None
            if src and os.path.isfile(src):
                shutil.copyfile(src, os.path.join(ev, name))
        with open(os.path.join(ev, "stage2.json"), "w") as f:
            json.dump(out, f, indent=1)
        print("wrote evidence/stage2.json and the promoted files")
        bench_src, bench_dst = os.path.join(svc, "bench"), os.path.join(REPO, "bench", "results")
        if not os.path.isdir(bench_src):
            print("no bench/ in the round (QNX_SVC_BENCH=0?), bench/results/ not written")
        elif os.path.exists(bench_dst):
            print("bench/results/ exists, left as it is (the SPEC allows one measurement)")
        else:
            shutil.copytree(bench_src, bench_dst)  # copy2 keeps mtimes: bench/check.py compares them with spec-frozen
            print(f"copied {os.path.relpath(bench_src, REPO)}/ to bench/results/")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
