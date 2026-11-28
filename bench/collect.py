#!/usr/bin/env python3
"""
Benchmark results collector and summary generator.
Reads tester.csv, diagd.csv, events.jsonl, ota.log and produces summary.json.
Implements timing verdict rules from PROTOCOL.md 4.2 and Section 2.3.
"""

import argparse
import csv
import datetime
import json
import math
import os
import re
import sys
import tempfile

EXPECTED_HEADER = [
    "seq", "label", "step", "t_send_ns", "t_first_ns", "t_final_ns",
    "first_ms", "final_ms", "pending_count", "max_pending_gap_ms",
    "outcome", "nrc"
]

def parse_float_or_none(val: str):
    if val is None or val == "":
        return None
    try:
        return float(val)
    except ValueError:
        return None

def parse_int_or_none(val: str):
    if val is None or val == "":
        return None
    try:
        return int(val)
    except ValueError:
        return None

def compute_nearest_rank(values, q: float):
    """Compute q-th percentile using nearest-rank method: p = ceil(q/100 * n)."""
    if not values:
        return None
    s = sorted(values)
    n = len(s)
    rank = math.ceil((q / 100.0) * n)
    idx = max(0, min(n - 1, rank - 1))
    return round(s[idx], 3)

def compute_histogram(values, bin_ms: float, hist_max_ms: float):
    num_bins = int(hist_max_ms // bin_ms)
    counts = [0] * num_bins
    overflow = 0
    for v in values:
        if v < 0:
            continue
        if v >= hist_max_ms:
            overflow += 1
        else:
            idx = int(v // bin_ms)
            if 0 <= idx < num_bins:
                counts[idx] += 1
            else:
                overflow += 1
    return {
        "bin_ms": bin_ms,
        "hist_max_ms": hist_max_ms,
        "counts": counts,
        "overflow": overflow
    }

DIAGD_HEADER = ["seq", "conn", "t_recv_ns", "t_final_ns", "sid", "subfn", "result", "nrc", "pending_sent", "backend"]

def process_target_diagd(diagd_paths):
    durations_ms = []
    total_pending_sent = 0
    total_requests = 0

    for diagd_path in diagd_paths:
        if not os.path.exists(diagd_path):
            continue
        with open(diagd_path, "r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != DIAGD_HEADER:
                sys.stderr.write(f"Invalid diagd.csv header in {diagd_path}: {reader.fieldnames}\n")
                sys.exit(65)
            for row in reader:
                total_requests += 1
                t_recv = parse_int_or_none(row.get("t_recv_ns"))
                t_final = parse_int_or_none(row.get("t_final_ns"))
                if t_recv is not None and t_final is not None and t_final >= t_recv:
                    durations_ms.append((t_final - t_recv) / 1e6)
                ps = parse_int_or_none(row.get("pending_sent"))
                if ps is not None:
                    total_pending_sent += ps

    if total_requests == 0:
        return None

    return {
        "requests": total_requests,
        "p50_ms": compute_nearest_rank(durations_ms, 50),
        "p99_ms": compute_nearest_rank(durations_ms, 99),
        "max_ms": compute_nearest_rank(durations_ms, 100),
        "pending_sent": total_pending_sent
    }

def process_tester_rows(rows, p2_ms: float, p2star_ms: float, p2_client_margin_ms: float):
    requests = len(rows)
    final_within_p2 = 0
    needed_0x78 = 0
    p2star_exceeded = 0
    negative = 0
    errors = 0
    unexpected = 0
    authentications = 0
    final_over_p2star = 0
    final_ms_list = []
    series_raw = []

    for r in rows:
        seq = r.get("x", r["seq"])
        first_ms = r["first_ms"]
        final_ms = r["final_ms"]
        pending_count = r["pending_count"]
        max_pending_gap_ms = r["max_pending_gap_ms"]
        outcome = r["outcome"]

        series_raw.append([seq, round(final_ms, 3) if final_ms is not None else None, pending_count, outcome])

        if final_ms is not None:
            final_ms_list.append(final_ms)
            if final_ms > p2star_ms:
                final_over_p2star += 1

        # Verdict definitions
        if pending_count == 0 and final_ms is not None and final_ms <= p2_ms:
            final_within_p2 += 1

        if pending_count > 0:
            needed_0x78 += 1

        # P2* exceeded
        if pending_count > 0:
            if max_pending_gap_ms is not None and max_pending_gap_ms > p2star_ms:
                p2star_exceeded += 1
        else:
            if first_ms is None or first_ms > (p2_ms + p2_client_margin_ms):
                p2star_exceeded += 1

        if outcome == "negative":
            negative += 1
        elif outcome in ("no_response", "conn_error"):
            errors += 1
        elif outcome != "positive":
            unexpected += 1  # e.g. 69 03 without returnValue 0x12 (tester load, QX06 ISSUES 3)
        if r.get("step") == "29-02":
            authentications += 1

    # Downsample series if > 5000 points
    n = len(series_raw)
    if n > 5000:
        k = math.ceil(n / 5000)
        series = series_raw[::k]
        series_step = k
    else:
        series = series_raw
        series_step = 1

    return {
        "requests": requests,
        "final_within_p2": final_within_p2,
        "needed_0x78": needed_0x78,
        "p2star_exceeded": p2star_exceeded,
        "negative": negative,
        "errors": errors,
        "unexpected": unexpected,
        "authentications": authentications,
        "final_over_p2star": final_over_p2star,
        "p50_ms": compute_nearest_rank(final_ms_list, 50),
        "p99_ms": compute_nearest_rank(final_ms_list, 99),
        "max_ms": compute_nearest_rank(final_ms_list, 100),
        "final_ms_list": final_ms_list,
        "series_step": series_step,
        "series": series
    }

def run_collection(run_dirs, out_path, p2_client_margin_ms, p2_ms=50.0, p2star_ms=5000.0,
                   bin_ms=1.0, hist_max_ms=100.0, hist_csv_dir=None):
    source_names = [os.path.basename(os.path.normpath(d)) for d in run_dirs]

    # Group by label
    configs_data = {}
    auth_events = []
    ota_events = []

    ota_re = re.compile(
        r"^OTA RESULT (INSTALLED|VERIFIED|REJECTED|ERROR)\s+reason=([^\s]+)\s+name=([^\s]+)\s+verify_us=([0-9]+)\s+total_us=([0-9]+)"
    )

    for rdir in run_dirs:
        tester_csv_path = os.path.join(rdir, "tester.csv")
        if not os.path.exists(tester_csv_path):
            sys.stderr.write(f"Missing tester.csv in {rdir}\n")
            sys.exit(1)

        # Read tester.csv
        with open(tester_csv_path, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            try:
                header = next(reader)
            except StopIteration:
                sys.stderr.write(f"Empty tester.csv in {rdir}\n")
                sys.exit(65)

            if header != EXPECTED_HEADER:
                diff_col = None
                for idx, (exp, got) in enumerate(zip(EXPECTED_HEADER, header)):
                    if exp != got:
                        diff_col = f"col {idx}: expected '{exp}', got '{got}'"
                        break
                if not diff_col:
                    diff_col = f"header length mismatch: expected {len(EXPECTED_HEADER)}, got {len(header)}"
                sys.stderr.write(f"Invalid CSV header in {tester_csv_path}: {diff_col}\n")
                sys.exit(65)

            rdir_labels = []
            # Repeated runs of one configuration restart seq at 0. The series x value continues after the
            # previous run of the same label so that merged runs do not draw on top of each other.
            run_offsets = {}
            for line_no, row in enumerate(reader, start=2):
                if not row:
                    continue
                if len(row) != len(EXPECTED_HEADER):
                    sys.stderr.write(f"{tester_csv_path}:{line_no}: expected {len(EXPECTED_HEADER)} columns, got {len(row)}\n")
                    sys.exit(65)
                label = row[1]
                if label not in configs_data:
                    configs_data[label] = {
                        "rows": [],
                        "diagd_paths": [],
                        "next_x": 0,
                    }
                if label not in rdir_labels:
                    rdir_labels.append(label)
                    run_offsets[label] = configs_data[label]["next_x"]
                seq_v = parse_int_or_none(row[0])
                configs_data[label]["rows"].append({
                    "x": (seq_v if seq_v is not None else 0) + run_offsets[label],
                    "seq": seq_v,
                    "label": row[1],
                    "step": row[2],
                    "t_send_ns": parse_int_or_none(row[3]),
                    "t_first_ns": parse_int_or_none(row[4]),
                    "t_final_ns": parse_int_or_none(row[5]),
                    "first_ms": parse_float_or_none(row[6]),
                    "final_ms": parse_float_or_none(row[7]),
                    "pending_count": parse_int_or_none(row[8]) or 0,
                    "max_pending_gap_ms": parse_float_or_none(row[9]),
                    "outcome": row[10],
                    "nrc": row[11]
                })
            for label in rdir_labels:
                configs_data[label]["next_x"] = max(r["x"] for r in configs_data[label]["rows"]) + 1

        # Target diagd.csv
        diagd_path = os.path.join(rdir, "diagd.csv")
        if os.path.exists(diagd_path):
            # a run directory holds one configuration; attach its diagd.csv to the labels of this directory only
            for label in rdir_labels:
                if diagd_path not in configs_data[label]["diagd_paths"]:
                    configs_data[label]["diagd_paths"].append(diagd_path)
        run_label = rdir_labels[0] if rdir_labels else os.path.basename(os.path.normpath(rdir))

        # events.jsonl
        events_path = os.path.join(rdir, "events.jsonl")
        if os.path.exists(events_path):
            with open(events_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                        if ev.get("kind") == "auth":
                            auth_events.append(ev)
                        elif ev.get("kind") == "ota":
                            ota_events.append(ev)
                    except Exception:
                        pass

        # ota.log: the agent runs with -r 0 during a run and prints one line per pass, so the lines are
        # grouped per (result, reason, name). One event per group: count, and verify_us / total_us as the
        # nearest-rank median with the maximum next to it. ota.log has no wall clock, so t_utc is null.
        ota_log_path = os.path.join(rdir, "ota.log")
        if os.path.exists(ota_log_path):
            groups = {}
            with open(ota_log_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = ota_re.match(line.strip())
                    if m:
                        key = (m.group(1), m.group(2), m.group(3))
                        g = groups.setdefault(key, {"verify": [], "total": []})
                        g["verify"].append(int(m.group(4)))
                        g["total"].append(int(m.group(5)))
            for (result, reason, name), g in groups.items():
                ota_events.append({
                    "kind": "ota",
                    "t_utc": None,
                    "label": run_label,
                    "result": result,
                    "reason": reason,
                    "name": name,
                    "count": len(g["verify"]),
                    "verify_us": int(compute_nearest_rank(g["verify"], 50)),
                    "verify_us_max": max(g["verify"]),
                    "total_us": int(compute_nearest_rank(g["total"], 50)),
                    "total_us_max": max(g["total"])
                })

    configs_output = []
    print(f"{'Config':<12} {'Auths':<7} {'Reqs':<8} {'WithinP2':<16} {'Needed0x78':<12} {'P2*Exceed':<12} {'Negative':<10} {'Errors':<8} {'p50(ms)':<10} {'p99(ms)':<10} {'max(ms)':<10}")
    print("-" * 110)

    if hist_csv_dir:
        os.makedirs(hist_csv_dir, exist_ok=True)

    for name, data in configs_data.items():
        res = process_tester_rows(data["rows"], p2_ms, p2star_ms, p2_client_margin_ms)
        hist = compute_histogram(res["final_ms_list"], bin_ms, hist_max_ms)

        if hist_csv_dir:
            hist_csv_file = os.path.join(hist_csv_dir, f"hist-{name}.csv")
            with open(hist_csv_file, "w", encoding="utf-8") as hf:
                hf.write("bin_start_ms,count\n")
                for b_idx, count in enumerate(hist["counts"]):
                    bin_start = b_idx * bin_ms
                    hf.write(f"{bin_start:.1f},{count}\n")
                hf.write(f"overflow,{hist['overflow']}\n")

        # Target side: all diagd.csv files of this configuration together
        target_side = process_target_diagd(data["diagd_paths"])

        cfg_entry = {
            "name": name,
            "authentications": res["authentications"],
            "requests": res["requests"],
            "final_within_p2": res["final_within_p2"],
            "final_within_p2_ratio": (round(res["final_within_p2"] / res["requests"], 6)
                                      if res["requests"] else None),
            "needed_0x78": res["needed_0x78"],
            "final_over_p2star": res["final_over_p2star"],
            "p2star_exceeded": res["p2star_exceeded"],
            "negative": res["negative"],
            "errors": res["errors"],
            "unexpected": res["unexpected"],
            "p50_ms": res["p50_ms"],
            "p99_ms": res["p99_ms"],
            "max_ms": res["max_ms"],
            "hist": hist,
            "series_step": res["series_step"],
            "series": res["series"],
            "target_side": target_side
        }
        configs_output.append(cfg_entry)

        pct = (res["final_within_p2"] / res["requests"] * 100.0) if res["requests"] > 0 else 0.0
        p2_str = f"{res['final_within_p2']} ({pct:.1f}%)"
        print(f"{name:<12} {res['authentications']:<7} {res['requests']:<8} {p2_str:<16} {res['needed_0x78']:<12} {res['p2star_exceeded']:<12} {res['negative']:<10} {res['errors']:<8} {str(res['p50_ms']):<10} {str(res['p99_ms']):<10} {str(res['max_ms']):<10}")

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    summary = {
        "schema": "qnx-pqc-bench/1",
        "sample": False,
        "generated_utc": now_utc,
        "source": source_names,
        "params": {
            "p2_ms": p2_ms,
            "p2star_ms": p2star_ms,
            "p2_client_margin_ms": p2_client_margin_ms,
            "bin_ms": bin_ms,
            "hist_max_ms": hist_max_ms
        },
        "configs": configs_output,
        "auth_events": auth_events,
        "ota_events": ota_events
    }

    if out_path:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    return summary

def cmd_selftest():
    # 1. Nearest rank verification on 1..100
    hundred = list(range(1, 101))
    assert compute_nearest_rank(hundred, 50) == 50
    assert compute_nearest_rank(hundred, 99) == 99
    assert compute_nearest_rank(hundred, 100) == 100

    # 2. Synthetic CSV with all verdicts tested
    with tempfile.TemporaryDirectory() as tmpdir:
        run_dir = os.path.join(tmpdir, "test_run")
        os.makedirs(run_dir, exist_ok=True)
        tester_csv = os.path.join(run_dir, "tester.csv")
        diagd_csv = os.path.join(run_dir, "diagd.csv")

        # Synthetic rows
        lines = [
            ",".join(EXPECTED_HEADER),
            "0,sockd,29-02,1000000000,1020000000,1020000000,20.000,20.000,0,,positive,",
            "1,sockd,29-02,2000000000,2010000000,2060000000,10.000,60.000,1,50.000,positive,",
            "2,sockd,29-02,3000000000,3010000000,8100000000,10.000,5100.000,1,5090.000,positive,",
            "3,sockd,29-02,9000000000,,,,,0,,no_response,",
            "4,sockd,29-02,10000000000,10025000000,10055000000,25.000,55.000,0,,negative,0x51",
            "5,sockd,29-02,11000000000,11020000000,,20.000,,0,,conn_error,",
            "6,sockd,29-03,12000000000,12010000000,12010000000,10.000,10.000,0,,unexpected,"
        ]
        with open(tester_csv, "w") as f:
            f.write("\n".join(lines) + "\n")

        # Synthetic diagd.csv
        diagd_lines = [
            "seq,conn,t_recv_ns,t_final_ns,sid,subfn,result,nrc,pending_sent,backend",
            "0,1,1000000000,1015000000,41,2,positive,,0,sock",
            "1,1,2000000000,2055000000,41,2,positive,,1,sock"
        ]
        with open(diagd_csv, "w") as f:
            f.write("\n".join(diagd_lines) + "\n")

        out_json = os.path.join(tmpdir, "summary.json")
        summary = run_collection([run_dir], out_json, p2_client_margin_ms=5.0)

        cfg = summary["configs"][0]
        assert cfg["requests"] == 7 and cfg["authentications"] == 6
        assert cfg["unexpected"] == 1  # 69 03 without returnValue 0x12
        assert cfg["final_over_p2star"] == 1 and abs(cfg["final_within_p2_ratio"] - 2 / 7) < 1e-6
        assert cfg["final_within_p2"] == 2
        assert cfg["needed_0x78"] == 2
        assert cfg["p2star_exceeded"] == 2  # row 2 gap > 5000 and row 3 no response
        assert cfg["negative"] == 1
        assert cfg["errors"] == 2  # no_response and conn_error
        assert cfg["target_side"] is not None
        assert cfg["target_side"]["requests"] == 2
        assert cfg["target_side"]["pending_sent"] == 1
        assert cfg["target_side"]["p50_ms"] == 15.0 and cfg["target_side"]["max_ms"] == 55.0
        # final_ms present in rows 0, 1, 2, 4, 6: sorted 10, 20, 55, 60, 5100
        assert cfg["p50_ms"] == 55.0 and cfg["p99_ms"] == 5100.0 and cfg["max_ms"] == 5100.0
        assert cfg["hist"]["counts"][20] == 1 and cfg["hist"]["counts"][55] == 1 and cfg["hist"]["counts"][60] == 1
        assert cfg["hist"]["counts"][10] == 1
        assert cfg["hist"]["overflow"] == 1 and sum(cfg["hist"]["counts"]) == 4
        assert cfg["series"][3] == [3, None, 0, "no_response"]

        # 2b. Two run directories with different labels: diagd.csv and ota.log stay with their own run
        run_b = os.path.join(tmpdir, "run_b")
        os.makedirs(run_b)
        with open(os.path.join(run_b, "tester.csv"), "w") as f:
            f.write(",".join(EXPECTED_HEADER) + "\n")
            f.write("0,direct,29-02,1000000000,1030000000,1030000000,30.000,30.000,0,,positive,\n")
        with open(os.path.join(run_b, "ota.log"), "w") as f:
            f.write("priority not applied: test\n")
            for us in (300, 100, 200):
                f.write(f"OTA RESULT VERIFIED reason=ok name=liboqs-0.16.0.tar.gz verify_us={us} total_us={us * 10}\n")
            f.write("OTA RESULT REJECTED reason=digest name=liboqs-0.16.0.tar.gz verify_us=150 total_us=900\n")
        two = run_collection([run_dir, run_b], os.path.join(tmpdir, "two.json"), p2_client_margin_ms=0.0,
                             hist_csv_dir=os.path.join(tmpdir, "hist"))
        by_name = {c["name"]: c for c in two["configs"]}
        assert set(by_name) == {"sockd", "direct"}
        assert by_name["sockd"]["target_side"]["requests"] == 2
        assert by_name["direct"]["target_side"] is None
        ota = {(e["result"], e["reason"]): e for e in two["ota_events"]}
        assert len(two["ota_events"]) == 2
        v = ota[("VERIFIED", "ok")]
        assert v["label"] == "direct" and v["count"] == 3 and v["verify_us"] == 200 and v["verify_us_max"] == 300
        assert v["total_us"] == 2000 and v["total_us_max"] == 3000 and v["t_utc"] is None
        assert ota[("REJECTED", "digest")]["count"] == 1
        with open(os.path.join(tmpdir, "hist", "hist-direct.csv")) as f:
            hl = f.read().splitlines()
        assert hl[0] == "bin_start_ms,count" and hl[-1] == "overflow,0" and len(hl) == 102
        assert hl[31] == "30.0,1"

        # 2b2. A second run with the same label is merged and its series continues after the first run
        run_d = os.path.join(tmpdir, "run_d")
        os.makedirs(run_d)
        with open(os.path.join(run_d, "tester.csv"), "w") as f:
            f.write(",".join(EXPECTED_HEADER) + "\n")
            f.write("0,sockd,29-02,1000000000,1020000000,1020000000,20.000,20.000,0,,positive,\n")
            f.write("1,sockd,29-03,1100000000,1120000000,1120000000,20.000,20.000,0,,positive,\n")
        merged = run_collection([run_dir, run_d], None, p2_client_margin_ms=5.0)
        ms = merged["configs"][0]
        assert len(merged["configs"]) == 1 and ms["requests"] == 9 and ms["final_within_p2"] == 4
        assert ms["authentications"] == 7
        assert [p[0] for p in ms["series"]] == list(range(9))

        # 2c. Wrong header column ends with exit 65
        run_c = os.path.join(tmpdir, "run_c")
        os.makedirs(run_c)
        with open(os.path.join(run_c, "tester.csv"), "w") as f:
            f.write(",".join(EXPECTED_HEADER).replace("final_ms", "final") + "\n")
        try:
            run_collection([run_c], None, p2_client_margin_ms=0.0)
            raise AssertionError("bad header must exit 65")
        except SystemExit as e:
            assert e.code == 65

        # 3. Series downsampling test (12000 rows -> step 3)
        rows_12k = []
        for i in range(12000):
            rows_12k.append({
                "seq": i,
                "first_ms": 10.0,
                "final_ms": 20.0,
                "pending_count": 0,
                "max_pending_gap_ms": None,
                "outcome": "positive"
            })
        res_12k = process_tester_rows(rows_12k, 50.0, 5000.0, 0.0)
        assert res_12k["series_step"] == 3
        assert len(res_12k["series"]) == 4000

        # 4. JSON keys verification
        expected_root_keys = {"schema", "sample", "generated_utc", "source", "params", "configs", "auth_events", "ota_events"}
        assert set(summary.keys()) == expected_root_keys
        expected_cfg_keys = {
            "name", "authentications", "requests", "final_within_p2", "final_within_p2_ratio",
            "needed_0x78", "final_over_p2star", "p2star_exceeded",
            "negative", "errors", "unexpected", "p50_ms", "p99_ms", "max_ms", "hist",
            "series_step", "series", "target_side"
        }
        assert set(cfg.keys()) == expected_cfg_keys

    print("selftest PASS")
    sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="Collect UDS benchmark results")
    parser.add_argument("rundirs", nargs="*", help="Run directories to process")
    parser.add_argument("--out", help="Output summary JSON path (required)")
    parser.add_argument("--p2-client-margin-ms", type=float, help="Network margin in ms added to P2Server_max (required)")
    parser.add_argument("--p2-ms", type=float, default=50.0, help="P2Server_max deadline in ms (default 50)")
    parser.add_argument("--p2star-ms", type=float, default=5000.0, help="P2*Server_max deadline in ms (default 5000)")
    parser.add_argument("--bin-ms", type=float, default=1.0, help="Histogram bin width in ms (default 1)")
    parser.add_argument("--hist-max-ms", type=float, default=100.0, help="Histogram maximum range in ms (default 100)")
    parser.add_argument("--hist-csv-dir", help="Directory to output hist-<name>.csv files")
    parser.add_argument("--selftest", action="store_true", help="Run offline unit tests")

    args = parser.parse_args()

    if args.selftest:
        cmd_selftest()

    if not args.rundirs:
        sys.stderr.write("At least one run directory is required\n")
        sys.exit(64)

    if args.p2_client_margin_ms is None:
        sys.stderr.write("--p2-client-margin-ms is required\n")
        sys.exit(64)

    if not args.out:
        sys.stderr.write("--out is required\n")
        sys.exit(64)

    run_collection(
        args.rundirs,
        args.out,
        args.p2_client_margin_ms,
        p2_ms=args.p2_ms,
        p2star_ms=args.p2star_ms,
        bin_ms=args.bin_ms,
        hist_max_ms=args.hist_max_ms,
        hist_csv_dir=args.hist_csv_dir
    )

if __name__ == "__main__":
    main()
