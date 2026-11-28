#!/usr/bin/env python3
"""Stage 1 judge (QX11): did liboqs pass on the QNX target? Reads only text evidence, standard library only.

    python3 -I conformance/stage1.py --auto [--write]      newest evidence/raw/<round>/ with mode qnx
    python3 -I conformance/stage1.py --round DIR [--env DIR] [--write]
    python3 -I conformance/stage1.py --selftest            judge self test on synthetic rounds (no files kept)
Options: --rehearsal DIR  also judge a rehearsal or test-double round as a dry run (repeatable). It never counts
                          as QNX evidence: the same round is judged as a target too and must fail there
         --out FILE       default evidence/stage1.json        --g0 FILE  refresh the 'stage1' block of a G0 file
         --readme FILE    default README.md                    --vectors DIR  ACVP-Server JSON (optional recount)

It recomputes every number from the raw files and never trusts a summary:
- KAT: sha256 printed per run in kat.txt against tests/KATs/{kem,sig}/kats.json read from the liboqs 0.16.0
  tarball (sha256 checked), 6 algorithms x single/all. The 'expected=' column in kat.txt is not trusted.
- ACVP: CASE lines of acvp.txt and acvp-selftest.txt against the tcId set of every case TSV (n/N per test,
  duplicates, missing ids), then cross-checked with acvp-summary.txt and SUMMARY.json. With --vectors the case
  TSVs are recounted from the NIST ACVP-Server JSON with the filters of the kit's lib/extract.py.
Verdict: pass | fail | pending (no QNX round yet). Exit 0 pass, 1 fail, 2 pending, 64 usage.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIBOQS_SHA256 = "162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae"
KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
TSV_TEST = {
    "kem768_keygen": "kem.keygen", "kem768_encap": "kem.encap", "kem768_decap": "kem.decap",
    "kem768_ekcheck": "kem.ekcheck", "kem768_dkcheck": "kem.dkcheck", "dsa65_keygen": "dsa.keygen",
    "dsa65_sigver_pure": "dsa.sigver.pure", "dsa65_sigver_prehash": "dsa.sigver.prehash",
    "dsa65_sigver_internal": "dsa.sigver.internal", "dsa65_sigver_mu": "dsa.sigver.mu",
    "dsa65_siggen_det": "dsa.siggen.det",
}
NM = "not measured"
# ACVP kit (lib/extract.py, vectors/): same default as conformance/acvp/run.sh
KIT = os.path.abspath(os.environ.get("KAT_KIT") or os.path.expanduser("~/work/pqc-2026/prep/kat"))
CASE_RE = re.compile(r"^CASE (\S+) (\S+) (PASS|FAIL|N/A)(?: |$)")
RESULT_RE = re.compile(r"^RESULT \S+ (\S+) (\d+)/(\d+)\s*$")
SUMMARY_RE = r": (\d+) total of (\d+) rows \| (\d+) PASS \| (\d+) FAIL \| (\d+) N/A \| exit=(\S+)"
# Upstream files that are the same code as mlkem-native / mldsa-native (liboqs 0.16.0 ships them).
ALG_CODE = re.compile(r"(^|/)src/(kem/ml_kem|sig/ml_dsa)/")
COMMON_CODE = re.compile(r"(^|/)(src/common/|src/oqsconfig|CMakeLists\.txt|[\w.-]+\.cmake$|tests/)")
# Our own files (toolchain, patches, ACVP driver, pqcd): fixed in the QX10 loop, never a reason to switch.
OUR_CODE = re.compile(r"^(port|conformance|pqcd|vm|remote)/")
FALLBACK = {
    "mlkem-native": {"tag": "v2.0.0", "commit": "d1b2fe782888bdb761a50336012923180be7f502",
                     "url": "https://github.com/pq-code-package/mlkem-native", "released": "2026-08-07"},
    "mldsa-native": {"tag": "v2.0.0", "commit": "834a90d5e846ffa1e1611bd24e160bb2e9b86d35",
                     "url": "https://github.com/pq-code-package/mldsa-native", "released": "2026-08-07"},
    "already_in_liboqs_0_16_0": "ML-KEM is mlkem-native 0ba906c (2026-06-20), ML-DSA is mldsa-native 9b0ee84 "
                                "(2026-05-23); both are ancestors of v2.0.0 (prep/research-2026-11.json R5)",
}


def read(path):
    try:
        with open(path, errors="replace") as fh:
            return fh.read().replace("\r\n", "\n")
    except OSError:
        return None


def rel(path):
    p = os.path.abspath(path)
    return os.path.relpath(p, REPO) if p.startswith(REPO + os.sep) else p


def scrub(s):
    """stage1.json may be published: home folders of build hosts (user names) become '~'."""
    return re.sub(r"/(home|Users)/[^/\s]+", "~", s)


def qcc_lines(env):
    """From the 'qcc_V' block of env.txt: the first line and the gcc_ntox86_64 line, home folders scrubbed.
    The real qcc -V layout is unverified until the first SDP round, so this only picks lines, it parses nothing."""
    if "qcc_V\n" not in env:
        return []
    block = []
    for ln in env.split("qcc_V\n", 1)[1].splitlines():
        if ln.startswith(("QNX_HOST ", "QNX_TARGET ", "accel ", "img_dir ", "target_dir ")):
            break
        if ln.strip():
            block.append(ln.strip())
    pick = block[:1] + [ln for ln in block[1:] if "gcc_ntox86_64" in ln][:1]
    return [scrub(ln) for ln in pick]


def uname_fields(uname, qcc):
    """(is_qnx, release, arch, how) from the first line of 'uname -a' on the target.
    The QNX 8.0 layout is unverified until the first SDP round. Expected 'QNX <node> <release> <date> <machine>'
    and possibly a processor field after the machine ('x86pc x86_64'), so x86_64 is accepted anywhere after the
    date. 'x86pc' alone names the PC machine class, not the word size: it counts as x86_64 only when the same
    round's binaries were built with gcc_ntox86_64 (qcc lines in env.txt) and therefore ran as x86_64 code."""
    parts = uname.split()
    is_qnx = len(parts) >= 3 and parts[0] == "QNX"
    release = parts[2] if is_qnx and re.fullmatch(r"\d+\.\d+(\.\d+)*", parts[2]) else NM
    tail = parts[4:] if is_qnx else parts[-1:]
    if "x86_64" in tail:
        return is_qnx, release, "x86_64", "x86_64 in uname"
    if is_qnx and "x86pc" in tail and any("gcc_ntox86_64" in ln for ln in qcc):
        return is_qnx, release, "x86_64", "uname machine x86pc, binaries built with gcc_ntox86_64"
    return is_qnx, release, (tail[-1] if tail else NM), "no x86_64 in uname"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---- reference data -----------------------------------------------------------------------------------
def load_kats(tarball, katdir):
    """kats.json for kem and sig, from the verified tarball when present, else from the unpacked tree."""
    if tarball and os.path.isfile(tarball):
        got = sha256_file(tarball)
        if got != LIBOQS_SHA256:
            raise SystemExit(f"liboqs tarball sha256 {got} is not {LIBOQS_SHA256}")
        out = {}
        with tarfile.open(tarball) as t:
            for kind in ("kem", "sig"):
                fh = t.extractfile(f"liboqs-0.16.0/tests/KATs/{kind}/kats.json")
                out[kind] = json.load(fh)
        return out, f"{rel(tarball)} sha256={got} tests/KATs/{{kem,sig}}/kats.json"
    out = {k: json.load(open(os.path.join(katdir, k, "kats.json"))) for k in ("kem", "sig")}
    return out, f"{rel(katdir)}/{{kem,sig}}/kats.json (unpacked tree, tarball not found)"


def tsv_cases(casedir):
    """{test: [tcId, ...]} from the case TSVs (the *_ph.tsv helper files repeat prehash rows and are skipped)."""
    out = {}
    for name in sorted(os.listdir(casedir)):
        stem = name[:-4] if name.endswith(".tsv") else None
        if not stem or stem.endswith("_ph"):
            continue
        if stem not in TSV_TEST:
            raise SystemExit(f"unknown case file {name}")
        ids = [ln.split("\t", 1)[0] for ln in read(os.path.join(casedir, name)).splitlines()
               if ln and not ln.startswith("#")]
        out[TSV_TEST[stem]] = ids
    return out


def vector_cases(vdir):
    """Recount the ML-KEM-768 / ML-DSA-65 cases from ACVP-Server JSON (same filters as the kit's extract.py)."""
    src = read(os.path.join(vdir, "SOURCE.md")) or ""
    m = re.search(r"^commit: *([0-9a-f]{40})", src, re.M)
    commit = m.group(1) if m else "unknown"
    sha_bad = []
    for d, f, want in re.findall(r"^\| (ML-[\w-]+) \| (\w+\.json) \| \d+ \| `([0-9a-f]{64})`", src, re.M):
        if sha256_file(os.path.join(vdir, d, f)) != want:
            sha_bad.append(f"{d}/{f}")

    def groups(d, **want):
        with open(os.path.join(vdir, d, "prompt.json")) as fh:
            p = json.load(fh)
        for g in p["testGroups"]:
            if all(g.get(k) == v for k, v in want.items()):
                for t in g["tests"]:
                    yield str(t["tcId"])

    KG, ED = "ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203"
    DK, DV, DG = "ML-DSA-keyGen-FIPS204", "ML-DSA-sigVer-FIPS204", "ML-DSA-sigGen-FIPS204"
    sel = {
        "kem.keygen": (KG, dict(parameterSet="ML-KEM-768")),
        "kem.encap": (ED, dict(parameterSet="ML-KEM-768", function="encapsulation")),
        "kem.decap": (ED, dict(parameterSet="ML-KEM-768", function="decapsulation")),
        "kem.ekcheck": (ED, dict(parameterSet="ML-KEM-768", function="encapsulationKeyCheck")),
        "kem.dkcheck": (ED, dict(parameterSet="ML-KEM-768", function="decapsulationKeyCheck")),
        "dsa.keygen": (DK, dict(parameterSet="ML-DSA-65")),
        "dsa.sigver.pure": (DV, dict(parameterSet="ML-DSA-65", signatureInterface="external", preHash="pure")),
        "dsa.sigver.prehash": (DV, dict(parameterSet="ML-DSA-65", signatureInterface="external", preHash="preHash")),
        "dsa.sigver.internal": (DV, dict(parameterSet="ML-DSA-65", signatureInterface="internal", externalMu=False)),
        "dsa.sigver.mu": (DV, dict(parameterSet="ML-DSA-65", signatureInterface="internal", externalMu=True)),
        "dsa.siggen.det": (DG, dict(parameterSet="ML-DSA-65", deterministic=True, signatureInterface="external",
                                    preHash="pure")),
    }
    return {k: list(groups(d, **w)) for k, (d, w) in sel.items()}, commit, sha_bad


# ---- one round ------------------------------------------------------------------------------------------
def parse_case_file(path):
    text = read(path)
    if text is None:
        return None
    cases, results = [], {}
    for ln in text.splitlines():
        m = CASE_RE.match(ln.strip())
        if m:
            cases.append(m.groups())
            continue
        m = RESULT_RE.match(ln.strip())
        if m:
            results[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    ex = re.findall(r"^# exit=(\d+),", text, re.M)
    vec = re.search(r"^# vectors: NIST ACVP-Server (\S+)", text, re.M)
    return {"cases": cases, "results": results, "exit": int(ex[-1]) if ex else None,
            "vectors": vec.group(1) if vec else None}


def idkey(x):
    return (not x.isdigit(), int(x) if x.isdigit() else 0, x)


def judge_case_set(parsed, expected, normal):
    """Recount one ACVP output against the expected tcId sets. normal=True wants FAIL 0, else PASS 0."""
    checks, per_test = [], {}
    if parsed is None:
        return {"N": sum(len(v) for v in expected.values()), "n": None}, [("file present", False, "missing")]
    seen = {}
    for test, tcid, st in parsed["cases"]:
        seen.setdefault(test, []).append((tcid, st))
    tot = {"PASS": 0, "FAIL": 0, "N/A": 0}
    dup = missing = extra = 0
    for test in sorted(set(expected) | set(seen)):
        want = expected.get(test, [])
        got = seen.get(test, [])
        ids = [t for t, _ in got]
        d = len(ids) - len(set(ids))
        mi = sorted(set(want) - set(ids), key=idkey)
        ex = sorted(set(ids) - set(want), key=idkey)
        c = {s: sum(1 for _, x in got if x == s) for s in tot}
        for s in tot:
            tot[s] += c[s]
        dup += d
        missing += len(mi)
        extra += len(ex)
        r = parsed["results"].get(test)
        per_test[test] = {"N": len(want), "pass": c["PASS"], "fail": c["FAIL"], "na": c["N/A"],
                          "result_line": f"{r[0]}/{r[1]}" if r else None,
                          "result_line_matches": bool(r) and r == (c["PASS"], len(got))}
        if mi:
            per_test[test]["missing_tcIds"] = mi[:10]
        if ex:
            per_test[test]["unexpected_tcIds"] = ex[:10]
    N = sum(len(v) for v in expected.values())
    rows = len(parsed["cases"])
    checks.append(("every tcId once", dup == 0 and missing == 0 and extra == 0 and rows == N,
                   f"rows {rows}, expected {N}, duplicates {dup}, missing {missing}, unexpected {extra}"))
    checks.append(("RESULT lines agree with CASE lines",
                   all(v["result_line_matches"] for v in per_test.values() if v["N"]),
                   ", ".join(f"{k} {v['result_line']}" for k, v in per_test.items() if not v["result_line_matches"])
                   or "all agree"))
    if normal:
        checks.append(("FAIL 0 and PASS + N/A = N", tot["FAIL"] == 0 and tot["PASS"] + tot["N/A"] == N,
                       f"PASS {tot['PASS']}, FAIL {tot['FAIL']}, N/A {tot['N/A']}, N {N}"))
        checks.append(("exit 0", parsed["exit"] == 0, f"exit={parsed['exit']}"))
    else:
        checks.append(("mutated copy PASS 0", tot["PASS"] == 0 and rows == N,
                       f"PASS {tot['PASS']}, FAIL {tot['FAIL']}, N/A {tot['N/A']}, N {N}"))
        checks.append(("mutated copy exit non-zero", parsed["exit"] not in (None, 0), f"exit={parsed['exit']}"))
    out = {"n": tot["PASS"], "N": N, "rows": rows, "fail": tot["FAIL"], "na": tot["N/A"], "exit": parsed["exit"],
           "vectors_commit": parsed["vectors"], "per_test": per_test}
    return out, checks


def judge_round(rdir, kats, expected, vec_commit, env_dir=None, want_qnx=True):
    checks = []

    def ck(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    summary = json.loads(read(os.path.join(rdir, "SUMMARY.json")) or "{}")
    env = read(os.path.join(rdir, "env.txt")) or ""
    uname = (read(os.path.join(rdir, "target-uname.txt")) or "").strip().splitlines()
    uname = uname[0] if uname else ""
    qcc = qcc_lines(env)
    accel = next((ln.split(" ", 1)[1] for ln in env.splitlines() if ln.startswith("accel ")), NM)
    is_qnx, release, arch, arch_how = uname_fields(uname, qcc)
    target = {
        "round": os.path.basename(os.path.normpath(rdir)), "evidence_dir": rel(rdir),
        "mode": summary.get("mode", NM), "evidence_kind": summary.get("evidence_kind", NM),
        "uname": uname or NM, "qnx_version": release,
        "arch": arch, "arch_from": arch_how, "qcc": qcc or NM, "accel": accel,
    }
    if env_dir:
        target["env_dir"] = rel(env_dir)
        host = read(os.path.join(env_dir, "host.txt")) or ""
        a = re.search(r"^ACCEL (\S+)", host, re.M)
        target["host_accel"] = a.group(1) if a else NM
        hello = (read(os.path.join(env_dir, "hello.txt")) or "").strip()
        target["hello"] = hello.splitlines()[:2] if hello else NM
        sdp = None
        for f in ("sdp-install.txt", "qcc-version.txt"):
            m = re.search(r"\b8\.0\.\d+\b", read(os.path.join(env_dir, f)) or "")
            if m:
                sdp = f"{m.group(0)} ({f})"
                break
        target["sdp_point_release"] = sdp or NM
    if want_qnx:
        ck("target is QNX (uname, mode qnx, evidence_kind 'QNX target')",
           is_qnx and summary.get("mode") == "qnx" and summary.get("evidence_kind") == "QNX target",
           f"uname '{uname[:60]}', mode {summary.get('mode')}, kind {summary.get('evidence_kind')}")
        ck("target arch x86_64", target["arch"] == "x86_64", f"{target['arch']} ({arch_how})")
        ck("QNX release 8.x", release.startswith("8."), release)

    # upstream unit tests
    tl = [ln for ln in (read(os.path.join(rdir, "tests.txt")) or "").splitlines() if ln.startswith("TEST ")]
    per = {}
    for ln in tl:
        p = ln.split()
        if len(p) >= 4:
            per[p[2]] = p[3]
    tests = {"per_alg": {a: per.get(a, NM) for a in KEMS + SIGS}, "lines": tl}
    tests["pass"] = sum(1 for a in KEMS + SIGS if per.get(a) == "PASS")
    tests["total"] = 6
    ck("upstream test_kem/test_sig 6/6", tests["pass"] == 6 and len(tl) == 6, f"{tests['pass']}/6, {len(tl)} lines")

    # KAT hashes against kats.json (the 'expected=' column is only compared, never used as truth)
    kt = read(os.path.join(rdir, "kat.txt")) or ""
    got = {}
    for m in re.finditer(r"^KAT (kat_kem|kat_sig) (\S+) (single|all) (PASS|FAIL) rc=(-?\d+) sha256=([0-9a-f]{64}) "
                         r"expected=(\S+)", kt, re.M):
        b, alg, mode, _, rc, h, exp = m.groups()
        got.setdefault((alg, mode), []).append((b, int(rc), h, exp))
    kat = {"per_alg": {}, "pass": 0, "total": 12}
    for kind, algs in (("kem", KEMS), ("sig", SIGS)):
        for alg in algs:
            row = {}
            ok_alg = True
            for mode in ("single", "all"):
                want = kats[kind].get(alg, {}).get(mode)
                runs = got.get((alg, mode), [])
                if len(runs) != 1 or not want:
                    row[mode] = {"result": "missing" if not runs else "duplicate", "expected": want}
                    ok_alg = False
                    continue
                b, rc, h, exp = runs[0]
                ok = h == want and (rc == 0 or kind == "kem") and rc != -1
                row[mode] = {"result": "PASS" if ok else "FAIL", "sha256": h, "expected": want, "rc": rc,
                             "expected_column_matches_kats_json": exp == want}
                kat["pass"] += 1 if ok else 0
                ok_alg = ok_alg and ok
            row["result"] = "PASS" if ok_alg else "FAIL"
            kat["per_alg"][alg] = row
    nlines = len(re.findall(r"^KAT ", kt, re.M))
    ck("KAT 12/12 hashes equal kats.json (6 algorithms x single/all)", kat["pass"] == 12 and nlines == 12,
       f"{kat['pass']}/12, {nlines} KAT lines, failing: "
       + (", ".join(a for a, r in kat["per_alg"].items() if r["result"] != "PASS") or "none"))

    # ACVP library path, normal and mutated
    norm, c1 = judge_case_set(parse_case_file(os.path.join(rdir, "acvp.txt")), expected, True)
    mut, c2 = judge_case_set(parse_case_file(os.path.join(rdir, "acvp-selftest.txt")), expected, False)
    for name, ok, detail in c1:
        ck("ACVP normal: " + name, ok, detail)
    for name, ok, detail in c2:
        ck("ACVP mutated: " + name, ok, detail)
    ck("ACVP vectors commit", norm.get("vectors_commit") == vec_commit, f"{norm.get('vectors_commit')} vs {vec_commit}")
    # cross-check with the round's own summaries (they must agree with the recount)
    asum = read(os.path.join(rdir, "acvp-summary.txt")) or ""
    agree = []
    for key, label, rec in (("normal", "Normal cases", norm), ("selftest", "Mutated cases", mut)):
        m = re.search(label + r".*?" + SUMMARY_RE, asum)
        s = (summary.get("acvp") or {}).get(key) or {}
        mine = (rec.get("N"), rec.get("rows"), rec.get("n"), rec.get("fail"), rec.get("na"))
        theirs = tuple(int(x) for x in m.groups()[:5]) if m else None
        sj = (s.get("total"), s.get("rows"), s.get("pass"), s.get("fail"), s.get("na")) if s else None
        agree.append(f"{key}: recount {mine}, acvp-summary {theirs}, SUMMARY.json {sj}")
        ck(f"ACVP {key} recount equals acvp-summary.txt and SUMMARY.json", theirs == mine and sj == mine, agree[-1])

    speed = {}
    for f in ("speed_kem.txt", "speed_sig.txt"):
        t = read(os.path.join(rdir, f))
        speed[f] = {"present": t is not None, "lines": len(t.splitlines()) if t else 0,
                    "exit": (re.findall(r"^# exit=(\d+)", t, re.M) or [None])[-1] if t else None}
    ok_all = all(c["ok"] for c in checks)
    return {"target": target, "tests": tests, "kat": kat,
            "acvp": {"normal": norm, "selftest": mut, "cross_check": agree},
            "speed_raw": speed, "summary_stages": {k: v.get("status") for k, v in (summary.get("stages") or {}).items()},
            "checks": checks, "pass": ok_all,
            "failed_checks": [c["check"] for c in checks if not c["ok"]]}, summary


def fallback_advice(res, summary):
    if res is None:
        return {"state": "not needed yet (no QNX round)", "rule": RULE}
    if res["pass"]:
        return {"state": "not needed (stage 1 passed)", "rule": RULE}
    failed = summary.get("failed") or []
    infra = summary.get("infra_failure") or []
    files = [scrub(f) for f in summary.get("error_files") or []]
    ours = [f for f in files if OUR_CODE.search(f)]
    alg = [f for f in files if ALG_CODE.search(f) and f not in ours]
    com = [f for f in files if COMMON_CODE.search(f) and not ALG_CODE.search(f) and f not in ours]
    if infra:
        rec = ("environment failure (" + ", ".join(infra) + "): not a liboqs problem, do not switch. "
               "Fix VM, SDP or image and rerun the round")
    elif ours and not (alg or com):
        rec = ("failure in our own files (" + ", ".join(ours[:4]) + "): fix them in the QX10 loop, no switch "
               "(mlkem-native/mldsa-native would need the same toolchain and driver)")
    elif alg and not com:
        rec = ("failure inside src/kem/ml_kem or src/sig/ml_dsa, which is the same code as mlkem-native/mldsa-native: "
               "switching does not help. Try build options first (generic C, no asm, OQS_DIST_BUILD off, -O0 vs -O2)")
    elif com:
        rec = ("failure in liboqs common code or CMake (" + ", ".join(com[:4]) + "): switch candidate. On the decision "
               "day build mlkem-native and mldsa-native v2.0.0 (C90 ref backend, asm off) with qcc, keep the /dev/pqc plan")
    else:
        rec = ("no file named in the errors (" + (", ".join(failed) or "checks only") + "). Compare with the Linux "
               "rehearsal of the same tree; decide by hand on the decision day")
    return {"state": "decide", "recommendation": rec, "failed_stages": failed, "error_files": files, "rule": RULE}


RULE = ("11/23 (one day later because of the PQC final, tasks.json defaults_applied): if the failing file is under "
        "src/common or CMake, switch to mlkem-native/mldsa-native v2.0.0 (pinned commits in 'switch_to'); if it is "
        "under src/kem/ml_kem or src/sig/ml_dsa the code is the same, so change build options first; environment "
        "failures never trigger a switch. The /dev/pqc plan stays either way")


def readme_unmeasured(path):
    text = read(path) or ""
    sec = re.search(r"^## QNX connection evidence\n(.*?)(?=^## )", text, re.M | re.S)
    rows = []
    for ln in (sec.group(1) if sec else "").splitlines():
        if ln.startswith("|") and NM in ln.lower():
            rows.append(ln.strip("| ").split("|")[0].strip())
    rest = text.replace(sec.group(1), "") if sec else text
    other = sorted({m.strip() for m in re.findall(r"^\|([^|\n]+)\|[^\n]*" + NM, rest, re.M | re.I)})
    return rows, other


def newest_round(root, mode=None):
    best = None
    for d in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        p = os.path.join(root, d)
        if d.endswith("-env") or not os.path.isfile(os.path.join(p, "SUMMARY.json")):
            continue
        if mode and json.loads(read(os.path.join(p, "SUMMARY.json")) or "{}").get("mode") != mode:
            continue
        best = p
    return best


def newest_env(root):
    envs = sorted(d for d in (os.listdir(root) if os.path.isdir(root) else []) if d.endswith("-env"))
    return os.path.join(root, envs[-1]) if envs else None


def kst_now():
    return datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime("%Y-%m-%d %H:%M KST")


def cells(res, N):
    """The numbers the README and G0 need, per algorithm, 'not measured' until a QNX round exists."""
    t = res or {}
    kat = (t.get("kat") or {}).get("per_alg", {})
    tests = (t.get("tests") or {}).get("per_alg", {})
    acvp = t.get("acvp") or {}
    return {
        "qnx_version": (t.get("target") or {}).get("qnx_version", NM),
        "accel": (t.get("target") or {}).get("accel", NM),
        "qcc": (t.get("target") or {}).get("qcc", NM),
        "per_alg": {a: {"unit_test": tests.get(a, NM), "kat_single": (kat.get(a, {}).get("single") or {}).get("result", NM),
                        "kat_all": (kat.get(a, {}).get("all") or {}).get("result", NM)} for a in KEMS + SIGS},
        "acvp_library_path_n_of_N": f"{acvp['normal']['n']}/{acvp['normal']['N']}" if acvp else f"{NM}/{N}",
        "acvp_mutated_PASS_of_N": f"{acvp['selftest']['n']}/{acvp['selftest']['N']}" if acvp else f"{NM}/{N}",
    }


def build_report(args, kats, katsrc, expected, tsv_dir, vec):
    rdir = args.round or (newest_round(os.path.join(REPO, "evidence", "raw"), "qnx") if args.auto else None)
    env_dir = args.env or (newest_env(os.path.join(REPO, "evidence", "raw")) if args.auto or args.round else None)
    vec_commit = (read(os.path.join(tsv_dir, "..", "VECTORS.txt")) or "").strip() or "unknown"
    res, summary = (judge_round(rdir, kats, expected, vec_commit, env_dir, True) if rdir else (None, {}))
    unmeasured, unmeasured_other = readme_unmeasured(args.readme)
    if res is None:
        verdict, reason = "pending", ("no QNX round in evidence/raw/ yet (QX09 VM/SDP and QX10 loop wait for approvals "
                                      "U1, A1, A2, A3)")
    else:
        verdict = "pass" if res["pass"] else "fail"
        reason = "all checks passed" if res["pass"] else "failed: " + "; ".join(res["failed_checks"])
    rep = {
        "file": "evidence/stage1.json",
        "task": "QX11 stage 1 verdict",
        "generated": kst_now(),
        "by": "python3 -I conformance/stage1.py" + (" --auto" if args.auto else "")
              + (f" --round {rel(args.round)}" if args.round else "")
              + "".join(f" --rehearsal {rel(r)}" for r in args.rehearsal or []) + " --write"
              + (f" --g0 {rel(args.g0)}" if args.g0 else ""),
        "verdict": verdict,
        "verdict_reason": reason,
        "decision_day": "2026-11-23 (final.json checkpoint 11/22, one day later because the PQC final is 11/16)",
        "criteria": [
            "target uname says QNX, x86_64, round mode qnx",
            "upstream test_kem and test_sig PASS for ML-KEM-512/768/1024 and ML-DSA-44/65/87 (6/6)",
            "kat_kem/kat_sig stdout sha256 equals liboqs 0.16.0 tests/KATs kats.json for 6 algorithms x single/all (12/12)",
            "ACVP-Server public vectors ML-KEM-768 and ML-DSA-65 through the library path: every tcId once, FAIL 0, "
            "PASS + N/A = N, exit 0",
            "mutated copy (expected values flipped by one bit): PASS 0 of N, exit non-zero",
            "recount equals acvp-summary.txt and SUMMARY.json",
        ],
        "reference": {
            "kats": katsrc,
            "acvp_cases": f"{rel(tsv_dir)} (vectors {vec_commit})",
            "acvp_N_per_test": {k: len(v) for k, v in expected.items()},
            "acvp_N": sum(len(v) for v in expected.values()),
            "acvp_vector_recount": vec,
        },
        "target_cells": cells(res, sum(len(v) for v in expected.values())),
        "target_round": res,
        "fallback": fallback_advice(res, summary),
        "readme_not_measured": unmeasured,
        "readme_not_measured_other_tables": unmeasured_other,
        "rerun": "after QX10 pulls a QNX round: python3 -I conformance/stage1.py --auto --write "
                 "--g0 prep/G0-2026-11-24.json",
    }
    rep["fallback"]["switch_to"] = FALLBACK
    dry_runs = []
    for rpath in args.rehearsal or []:
        dry, dsum = judge_round(rpath, kats, expected, vec_commit, None, False)
        # The same round judged as a target must fail ('target is QNX'); if it passed, the judge would let a
        # rehearsal or a test double count as QNX evidence, so stop instead of writing anything.
        as_t, _ = judge_round(rpath, kats, expected, vec_commit, None, True)
        if as_t["pass"]:
            raise SystemExit(f"judge bug: {rel(rpath)} passes as a QNX target although it is a dry run")
        kind = dsum.get("evidence_kind", NM)
        # Host names and QNX-looking version strings of a dry run stay out of this file (it may be published).
        dry["target"]["uname"] = "(not QNX evidence, see evidence_kind)"
        dry["target"]["qnx_version"] = "(not QNX evidence)"
        dry["kind"] = ("test double: loop.sh qnx mode with fake qcc, mkqnximage and target ssh on a Linux x86_64 host"
                       if dsum.get("mode") == "qnx" else "rehearsal: loop.sh rehearsal mode, Linux build on a Linux host")
        dry["as_target"] = {"pass": as_t["pass"], "failed_checks": as_t["failed_checks"]}
        dry["note"] = ("Checks the judge and the loop output format. Not QNX evidence; no number from it goes to the "
                       "README or the G0 stage1 cells")
        dry_runs.append(dry)
    if dry_runs:
        rep["dry_runs_not_qnx"] = dry_runs
    return rep


def refresh_g0(path, rep):
    g0 = json.loads(read(path))
    tr = rep.get("target_round") or {}
    g0["stage1"] = {
        "source": "evidence/stage1.json (" + rep["generated"] + ")",
        "verdict": rep["verdict"],
        "reason": rep["verdict_reason"],
        "qnx_version": (tr.get("target") or {}).get("qnx_version", NM),
        "accel": (tr.get("target") or {}).get("accel", NM),
        "tests": f"{tr['tests']['pass']}/6" if tr else NM,
        "kat": f"{tr['kat']['pass']}/12" if tr else NM,
        "acvp_library_path": f"{tr['acvp']['normal']['n']}/{tr['acvp']['normal']['N']}" if tr else NM,
        "acvp_mutated_pass": f"{tr['acvp']['selftest']['n']}/{tr['acvp']['selftest']['N']}" if tr else NM,
        "fallback": rep["fallback"].get("recommendation", rep["fallback"]["state"]),
    }
    if rep.get("dry_runs_not_qnx"):
        g0["stage1"]["dry_runs_not_qnx"] = [
            f"{d['target']['round']} ({d['kind'].split(':')[0]}): tests {d['tests']['pass']}/6, KAT {d['kat']['pass']}/12, "
            f"ACVP {d['acvp']['normal']['n']}/{d['acvp']['normal']['N']}, mutated PASS {d['acvp']['selftest']['n']}/"
            f"{d['acvp']['selftest']['N']}, as target: {'PASS (judge bug)' if d['as_target']['pass'] else 'rejected'}"
            for d in rep["dry_runs_not_qnx"]]
    with open(path, "w") as fh:
        json.dump(g0, fh, ensure_ascii=False, indent=1)
        fh.write("\n")


# ---- self test --------------------------------------------------------------------------------------------
def make_round(d, kats, expected, vec_commit):
    os.makedirs(d)
    w = lambda n, s: open(os.path.join(d, n), "w").write(s)
    w("target-uname.txt", "QNX selftest 8.0.0 2025/01/01-00:00:00EST x86_64\n")
    w("env.txt", "mode qnx\nqcc_V\ncc: targets available in selftest:\n gcc_ntox86_64\naccel kvm\n")
    w("tests.txt", "".join(f"TEST {'test_kem' if a in KEMS else 'test_sig'} {a} PASS rc=0 1s\n" for a in KEMS + SIGS))
    kl = []
    for kind, b, algs in (("kem", "kat_kem", KEMS), ("sig", "kat_sig", SIGS)):
        for a in algs:
            for m in ("single", "all"):
                h = kats[kind][a][m]
                kl.append(f"KAT {b} {a} {m} PASS rc=0 sha256={h} expected={h}\n")
    w("kat.txt", "".join(kl) + "RESULT kat 12/12\n")
    N = sum(len(v) for v in expected.values())
    for name, st, ex in (("acvp.txt", "PASS", 0), ("acvp-selftest.txt", "FAIL", 1)):
        body = [f"# vectors: NIST ACVP-Server {vec_commit} / cases: x\n"]
        for t, ids in expected.items():
            body += [f"CASE {t} {i} {st} selftest\n" for i in ids]
            body.append(f"RESULT liboqs-0.16.0 {t} {len(ids) if st == 'PASS' else 0}/{len(ids)}\n")
        w(name, "".join(body) + f"# exit={ex}, 0s\n")
    w("acvp-summary.txt", f"Normal cases  (a): {N} total of {N} rows | {N} PASS | 0 FAIL | 0 N/A | exit=0\n"
                          f"Mutated cases (b): {N} total of {N} rows | 0 PASS | {N} FAIL | 0 N/A | exit=1\n")
    w("SUMMARY.json", json.dumps({"mode": "qnx", "evidence_kind": "QNX target", "failed": [], "error_files": [],
                                  "acvp": {"normal": {"total": N, "rows": N, "pass": N, "fail": 0, "na": 0},
                                           "selftest": {"total": N, "rows": N, "pass": 0, "fail": N, "na": 0}}}))
    for f in ("speed_kem.txt", "speed_sig.txt"):
        w(f, "# exit=0\n")


def edit(d, name, fn):
    p = os.path.join(d, name)
    s = open(p).read()
    open(p, "w").write(fn(s))


def selftest(kats, expected, vec_commit, tmproot):
    t0 = next(iter(expected))
    first = expected[t0][0]
    sig65 = kats["sig"]["ML-DSA-65"]["all"]
    bad = ("0" if sig65[0] != "0" else "1") + sig65[1:]
    cases = [
        ("clean synthetic round", None, None, True, None),
        ("KAT hash flipped", "kat.txt", lambda s: s.replace("sha256=" + sig65, "sha256=" + bad, 1), False, "KAT"),
        ("KAT hash and expected column both forged", "kat.txt",
         lambda s: s.replace(sig65, bad), False, "KAT"),
        ("KAT line missing", "kat.txt", lambda s: "".join(s.splitlines(True)[1:]), False, "KAT"),
        ("ACVP case line dropped", "acvp.txt", lambda s: s.replace(f"CASE {t0} {first} PASS selftest\n", "", 1),
         False, "ACVP normal: every tcId once"),
        ("ACVP case PASS -> FAIL", "acvp.txt", lambda s: s.replace(f"CASE {t0} {first} PASS", f"CASE {t0} {first} FAIL", 1),
         False, "ACVP normal: FAIL 0"),
        ("ACVP duplicate case", "acvp.txt", lambda s: s.replace(f"CASE {t0} {first} PASS selftest\n",
                                                               f"CASE {t0} {first} PASS selftest\n" * 2, 1),
         False, "ACVP normal: every tcId once"),
        ("mutated copy passes one case", "acvp-selftest.txt",
         lambda s: s.replace(f"CASE {t0} {first} FAIL", f"CASE {t0} {first} PASS", 1), False, "ACVP mutated: mutated copy PASS 0"),
        ("summary disagrees with recount", "acvp-summary.txt", lambda s: s.replace(" 0 FAIL", " 1 FAIL", 1),
         False, "ACVP normal recount"),
        ("Linux uname", "target-uname.txt", lambda s: "Linux host 6.8.0 x86_64 GNU/Linux\n", False, "target is QNX"),
        ("test double: QNX-looking uname, evidence_kind test double", "SUMMARY.json",
         lambda s: s.replace('"QNX target"', '"test double on a Linux host, not QNX evidence"'), False, "target is QNX"),
        ("uname with machine and processor fields 'x86pc x86_64'", "target-uname.txt",
         lambda s: s.replace(" x86_64\n", " x86pc x86_64\n"), True, None),
        ("uname machine 'x86pc' only, binaries built with gcc_ntox86_64", "target-uname.txt",
         lambda s: s.replace(" x86_64\n", " x86pc\n"), True, None),
        ("uname 'x86pc' only and no gcc_ntox86_64 in the qcc lines",
         [("target-uname.txt", lambda s: s.replace(" x86_64\n", " x86pc\n")),
          ("env.txt", lambda s: s.replace(" gcc_ntox86_64\n", " gcc_ntoaarch64le\n"))], None, False, "target arch x86_64"),
        ("aarch64le target", "target-uname.txt", lambda s: s.replace(" x86_64\n", " aarch64le\n"), False,
         "target arch x86_64"),
        ("QNX 7.1 target", "target-uname.txt", lambda s: s.replace(" 8.0.0 ", " 7.1.0 "), False, "QNX release 8.x"),
        ("one unit test fails", "tests.txt", lambda s: s.replace("ML-DSA-87 PASS", "ML-DSA-87 FAIL"), False, "upstream"),
        ("wrong vectors commit", "acvp.txt", lambda s: s.replace(vec_commit, "0" * 40, 1), False, "ACVP vectors commit"),
    ]
    base = tempfile.mkdtemp(prefix="stage1-selftest-", dir=tmproot)
    ok = 0
    try:
        for i, (name, f, fn, want_pass, want_check) in enumerate(cases):
            d = os.path.join(base, f"r{i}")
            make_round(d, kats, expected, vec_commit)
            for name_fn in (f if isinstance(f, list) else [(f, fn)] if f else []):
                edit(d, *name_fn)
            res, _ = judge_round(d, kats, expected, vec_commit, None, True)
            hit = want_check is None or any(c.startswith(want_check) for c in res["failed_checks"])
            good = res["pass"] == want_pass and hit
            ok += good
            print(f"{'ok  ' if good else 'BAD '} {name}: pass={res['pass']} failed={res['failed_checks'][:3]}")
    finally:
        shutil.rmtree(base)
    print(f"STAGE1-JUDGE SELFTEST {'PASS' if ok == len(cases) else 'FAIL'} {ok}/{len(cases)}")
    return 0 if ok == len(cases) else 1


def main():
    ap = argparse.ArgumentParser(add_help=True, description="QX11 stage 1 judge")
    ap.add_argument("--auto", action="store_true")
    ap.add_argument("--round")
    ap.add_argument("--env")
    ap.add_argument("--rehearsal", action="append")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--out", default=os.path.join(REPO, "evidence", "stage1.json"))
    ap.add_argument("--g0")
    ap.add_argument("--readme", default=os.path.join(REPO, "README.md"))
    ap.add_argument("--tarball", default=os.path.join(REPO, "ext", "liboqs-0.16.0.tar.gz"))
    ap.add_argument("--katdir", default=os.path.join(REPO, "ext", "liboqs-0.16.0", "tests", "KATs"))
    ap.add_argument("--cases", default=os.path.join(REPO, "remote", "linux-base", "work", "acvp", "cases"))
    ap.add_argument("--vectors", default=os.path.join(KIT, "vectors"))
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--tmp", default=None, help="parent dir for --selftest scratch rounds")
    try:
        args = ap.parse_args()
    except SystemExit:
        return 64
    kats, katsrc = load_kats(args.tarball, args.katdir)
    tsv = tsv_cases(args.cases)
    vec_commit = (read(os.path.join(args.cases, "..", "VECTORS.txt")) or "").strip() or "unknown"
    if args.selftest:
        return selftest(kats, tsv, vec_commit, args.tmp)
    if not (args.auto or args.round):
        print(__doc__, file=sys.stderr)
        return 64
    vec = None
    if args.vectors and os.path.isdir(args.vectors):
        vc, commit, sha_bad = vector_cases(args.vectors)
        same = {k: sorted(vc.get(k, [])) == sorted(tsv.get(k, [])) for k in sorted(set(vc) | set(tsv))}
        vec = {"dir": "$KAT_KIT/vectors" if os.path.abspath(args.vectors) == os.path.join(KIT, "vectors") else rel(args.vectors),
               "commit": commit,
               "sha256_mismatch": sha_bad, "N": sum(len(v) for v in vc.values()),
               "tcId_sets_equal_case_tsv": all(same.values()), "per_test_equal": same,
               "commit_equals_cases": commit == vec_commit}
    rep = build_report(args, kats, katsrc, tsv, args.cases, vec)
    text = json.dumps(rep, ensure_ascii=False, indent=1) + "\n"
    if args.write:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w") as fh:
            fh.write(text)
        if args.g0:
            refresh_g0(args.g0, rep)
    tr = rep["target_round"]
    line = (f"RESULT stage1 verdict={rep['verdict']}"
            + (f" tests={tr['tests']['pass']}/6 kat={tr['kat']['pass']}/12 acvp={tr['acvp']['normal']['n']}/"
               f"{tr['acvp']['normal']['N']} mutated_pass={tr['acvp']['selftest']['n']}" if tr else ""))
    for d in rep.get("dry_runs_not_qnx", []):
        line += (f" | dry-run {d['target']['round']} (not QNX) pass={d['pass']} tests={d['tests']['pass']}/6 "
                 f"kat={d['kat']['pass']}/12 acvp={d['acvp']['normal']['n']}/{d['acvp']['normal']['N']} "
                 f"mutated_pass={d['acvp']['selftest']['n']} as_target={'PASS' if d['as_target']['pass'] else 'rejected'}")
    if not args.write:
        sys.stdout.write(text)
    print(line)
    return {"pass": 0, "fail": 1, "pending": 2}[rep["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
