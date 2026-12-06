#!/usr/bin/env python3
"""submission/img-src/contrast.py: image 5, the spec B result (bench/SPEC-B.md) as one picture, drawn from
evidence/rtos-contrast.txt and rasterised on this machine (rsvg-convert), no browser capture.

  python3 -I submission/img-src/contrast.py [--out submission/img/5-rtos-contrast.png] [--svg-only]

Same /dev/pqc code twice: pool threads at the caller's priority (default) and a fixed priority 10 channel (-F).
"""
import argparse
import base64
import os
import re
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(REPO, "evidence", "rtos-contrast.txt")
W, H = 1600, 900
BG, PANEL, INK, MUTE, LINE, OK, BAD = "#0e1116", "#171c24", "#e6ecf2", "#9aa6b5", "#30363d", "#3fb950", "#f85149"
FONT = "Noto Sans, Helvetica Neue, DejaVu Sans, sans-serif"


def parse(text):
    runs, cur = {}, None
    for ln in text.splitlines():
        m = re.match(r"^### rep (\d+) config (\S+)$", ln)
        if m:
            cur = m.group(2)
            runs.setdefault(cur, []).append({})
            continue
        m = re.match(r"^CLIENT 0 prio_req \d+ prio_run \d+ requests (\d+) .* max_us (\d+)$", ln)
        if m and cur:
            runs[cur][-1].update(req=int(m.group(1)), max_us=int(m.group(2)))
        m = re.match(r"^STRESS over_ms=50 over_deadline=(\d+)$", ln)
        if m and cur:
            runs[cur][-1]["over"] = int(m.group(1))
    return runs


def summary(rs):
    if not rs or any(not {"req", "max_us", "over"} <= r.keys() for r in rs):
        sys.exit("evidence/rtos-contrast.txt: a run lacks its CLIENT 0 or STRESS line")
    return {"n": len(rs), "req_min": min(r["req"] for r in rs), "req_max": max(r["req"] for r in rs),
            "max_us": max(r["max_us"] for r in rs), "over": sorted({r["over"] for r in rs})}


def t(x, y, s, size=20, fill=INK, weight=400, anchor="start"):
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" '
            f'text-anchor="{anchor}">{escape(s)}</text>')


def svg(inh, fix):
    import math
    if inh["over"] != [0] or fix["over"] != [1] or fix["req_max"] != 1:
        sys.exit(f"result is not the two-sided case this picture draws: inherit {inh}, fixed {fix}")
    runs = inh["n"]
    ims, fs = inh["max_us"] / 1000, fix["max_us"] / 1e6
    mark = os.path.join(REPO, "submission", "brand", "mark-96.png")
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{W}" '
           f'height="{H}" viewBox="0 0 {W} {H}" font-family="{FONT}">', f'<rect width="{W}" height="{H}" fill="{BG}"/>']
    if os.path.isfile(mark):
        uri = "data:image/png;base64," + base64.b64encode(open(mark, "rb").read()).decode()
        out.append(f'<image x="{W - 136}" y="40" width="72" height="72" xlink:href="{uri}"/>')
    out += [t(64, 98, "Same /dev/pqc code, one channel flag apart", 38, weight=700),
            t(64, 142, f"A priority 60 client signs while a FIFO 40 load keeps both cores busy with no idle time, "
                       f"{runs} runs each.", 20, MUTE)]
    cards = [(64, OK, "Priority inheritance (default)", f"{ims:.1f} ms", f"longest round trip, {runs} of {runs} runs",
              f"{inh['req_min']:,} to {inh['req_max']:,} sign requests per run, none over 50 ms"),
             (816, BAD, "Channel fixed at priority 10 (pqcd -F)", f"{fs:.1f} s", f"first request waited, {runs} of {runs} runs",
              "1 request per run: it waited until the load stopped")]
    for x, col, head, big, cap, line in cards:
        out += [f'<rect x="{x}" y="180" width="720" height="300" rx="12" fill="{PANEL}" stroke="{LINE}"/>',
                f'<rect x="{x}" y="180" width="720" height="6" rx="3" fill="{col}"/>',
                t(x + 36, 236, head, 24, weight=600), t(x + 36, 356, big, 96, col, 700),
                t(x + 36, 400, cap, 22, MUTE), t(x + 36, 448, line, 22)]
    # log axis, 1 ms to 20 s, with the 50 ms deadline
    x0, x1, lo, hi = 300, 1500, math.log10(0.001), math.log10(20)
    px = lambda s: x0 + (math.log10(s) - lo) / (hi - lo) * (x1 - x0)
    ya, yb = 560, 650
    out.append(t(64, 528, "Longest wait, log scale", 22, MUTE, 600))
    for s, lab in ((0.001, "1 ms"), (0.01, "10 ms"), (0.1, "100 ms"), (1, "1 s"), (10, "10 s")):
        out += [f'<line x1="{px(s):.1f}" y1="540" x2="{px(s):.1f}" y2="700" stroke="{LINE}"/>',
                t(px(s), 728, lab, 18, MUTE, anchor="middle")]
    d = px(0.05)
    out += [f'<line x1="{d:.1f}" y1="536" x2="{d:.1f}" y2="704" stroke="#d29922" stroke-width="2" stroke-dasharray="6 5"/>',
            t(d + 8, 552, "50 ms deadline", 17, "#d29922", 600)]
    for y, col, lab, s, val in ((ya, OK, "inheritance", ims / 1000, f"{ims:.1f} ms"), (yb, BAD, "fixed 10", fs, f"{fs:.1f} s")):
        out += [t(x0 - 20, y + 30, lab, 22, anchor="end"),
                f'<rect x="{x0}" y="{y}" width="{px(s) - x0:.1f}" height="44" rx="4" fill="{col}"/>',
                t(px(s) + 12, y + 30, val, 22, col, 700)]
    out += [t(64, 800, "QEMU x86_64, 2 vCPUs, FIFO 40 load with no idle time for 15 s. Round trips inside the target, "
                       "timed by QEMU, not a vehicle ECU.", 18, MUTE),
            t(64, 830, "Spec frozen before the runs (tag spec-b-frozen). Source: evidence/rtos-contrast.txt", 18, MUTE),
            "</svg>"]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(REPO, "submission", "img", "5-rtos-contrast.png"))
    ap.add_argument("--svg-only", action="store_true")
    a = ap.parse_args()
    runs = parse(open(SRC, encoding="utf-8").read())
    doc = svg(summary(runs.get("devpqc")), summary(runs.get("devpqc-F")))
    if a.svg_only:
        print(doc)
        return
    with tempfile.NamedTemporaryFile("w", suffix=".svg", delete=False, encoding="utf-8") as f:
        f.write(doc)
    try:
        subprocess.run(["rsvg-convert", "-w", str(W), "-h", str(H), "-o", a.out, f.name], check=True)
    finally:
        os.unlink(f.name)
    print(a.out)


if __name__ == "__main__":
    main()
