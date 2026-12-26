#!/usr/bin/env python3
"""Draws the README's benchmark charts from the raw rounds of the
published VPS run, after checking that the medians equal the table in
docs/BENCHMARKS.md.

    python3 scripts/bench_charts.py <rounds.jsonl> <BENCHMARKS.md> <out-dir>

Standard library only, no network. The output depends on the inputs alone,
so a second run writes the same bytes.
"""

import json
from decimal import ROUND_HALF_UP, Decimal
import math
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

SECTION = "## 0.1.0-beta.1 vs NGINX, Traefik and Caddy on a Linux VPS (2026-12-18)"
CAPTION = ("4 vCPU Linux VPS, one core per proxy · 2026-12-18 · {scenario}, "
           "median of 5 rounds · docs/BENCHMARKS.md")
# (mode in the raw lines, name, colour): one colour per proxy in every chart.
PROXIES = [
    ("gateway", "Ployrix Gateway", "#e0701f"),
    ("nginx", "NGINX", "#3f8f8a"),
    ("traefik", "Traefik", "#5b7bc4"),
    ("caddy", "Caddy", "#9a72b8"),
]
CONNS = [64, 1024, 4096]
THEMES = {
    "light": {"text": "#1f2328", "muted": "#59636e", "grid": "#d1d9e0", "bad": "#cf222e"},
    "dark": {"text": "#e6edf3", "muted": "#9198a1", "grid": "#3d444d", "bad": "#f85149"},
}
FONT = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
W = 800
LEFT, RIGHT, TOP, BOTTOM = 72, 20, 88, 312


def die(msg):
    sys.exit(f"bench_charts: {msg}")


def medians(path):
    """(profile, mode, connections) -> medians of the rounds and the sum of
    failed requests."""
    rounds = defaultdict(list)
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                d = json.loads(line, parse_float=Decimal)
                rounds[(d["profile"], d["mode"], d["result"]["connections"])].append(d)
    out = {}
    for key, rs in rounds.items():
        if len(rs) != 5:
            die(f"{key}: {len(rs)} rounds, expected 5")
        med = lambda f: statistics.median(f(r) for r in rs)
        out[key] = {
            "rps": med(lambda r: r["result"]["ok_rps"]),
            "cpu": med(lambda r: r["cpu_us_per_req"]),
            "user": med(lambda r: r["cpu_user_us_per_req"]),
            "mem": med(lambda r: r["mem_peak_mib"]),
            "p99": Decimal(med(lambda r: r["result"]["p99_us"])) / 1000,
            "errors": sum(r["result"]["errors"] for r in rs),
        }
    return out


FIELDS = (("rps", 0), ("cpu", 1), ("user", 1), ("mem", 1), ("p99", 1))


def rounded(v, decimals, mode=None):
    """`v` to `decimals` places as the table prints it: the binary float's
    rounding (13.05 -> 13.1, 38.25 -> 38.2), or with `mode` the decimal
    rounding of the raw text."""
    if mode is None:
        return Decimal(f"{float(v):.{decimals}f}")
    return Decimal(v).quantize(Decimal(1).scaleb(-decimals), rounding=mode)


def table_cell(m, mode=None):
    rps, cpu, user, mem, p99 = (f"{rounded(m[k], d, mode):,}" for k, d in FIELDS)
    s = f"{rps} / {cpu} ({user}) / {mem} / {p99}"
    if m["errors"]:
        s += f" ({m['errors']:,} errors)"
    return s


def cross_check(data, doc):
    """Every row of the published table equals the medians of the raw
    rounds. One cell the charts do not show rounds an exact half up
    (84.85 -> 84.9) and is accepted as such; the cells the charts show
    must match exactly."""
    text = Path(doc).read_text(encoding="utf-8")
    if SECTION not in text:
        die(f"{doc}: section not found: {SECTION}")
    section = text.split(SECTION, 1)[1].split("\n## ", 1)[0]
    rows, ties = 0, []
    for line in section.splitlines():
        m = re.match(r"\| (minimal|prod|slow)\b[^|]*?(\d+)(?: connections)? \|(.*)\|$", line)
        if not m:
            continue
        profile, conns = m.group(1), int(m.group(2))
        cells = [c.strip() for c in m.group(3).split("|")]
        if len(cells) != len(PROXIES):
            die(f"{doc}: {profile} {conns}: {len(cells)} cells, expected {len(PROXIES)}")
        for (mode, name, _), cell in zip(PROXIES, cells):
            med = data[(profile, mode, conns)]
            want = table_cell(med)
            if cell == want:
                continue
            charted = profile == "minimal" and conns in CONNS
            if not charted and cell == table_cell(med, ROUND_HALF_UP):
                ties.append(f"{profile} {conns} {name}")
                continue
            die(f"{doc}: {profile} {conns} {name}: table says {cell!r}, raw rounds give {want!r}")
        rows += 1
    if rows != 8:
        die(f"{doc}: {rows} table rows checked, expected 8")
    return rows, ties


def fmt(v, decimals):
    return f"{rounded(v, decimals):,}"


def nice_max(v):
    """A round top for a linear axis from 0, and its step."""
    raw = v / 5
    mag = 10 ** math.floor(math.log10(raw))
    for k in (1, 2, 2.5, 5, 10):
        if raw <= k * mag:
            step = k * mag
            break
    return step * math.ceil(v / step), step


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def num(v):
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return s if s != "-0" else "0"


def chart(data, theme, metric, title, unit, decimals, log=False, note=None):
    t = THEMES[theme]
    o = []
    o.append(f"<title>{esc(title)}</title>")
    o.append(f'<text x="{LEFT}" y="28" font-size="17" font-weight="600" fill="{t["text"]}">{esc(title)}</text>')
    o.append(f'<text x="{LEFT}" y="48" font-size="12.5" fill="{t["muted"]}">{esc(unit)}</text>')
    # Legend.
    x = LEFT
    for _, name, colour in PROXIES:
        o.append(f'<rect x="{x}" y="60" width="11" height="11" rx="2" fill="{colour}"/>')
        o.append(f'<text x="{x + 16}" y="70" font-size="12.5" fill="{t["text"]}">{esc(name)}</text>')
        x += 16 + sum(8.2 if ch.isupper() else 6.6 for ch in name) + 20
    values = [float(data[("minimal", m, c)][metric]) for c in CONNS for m, _, _ in PROXIES]
    plot_h = BOTTOM - TOP
    if log:
        lo, hi = 1.0, 10 ** math.ceil(math.log10(max(values)))
        ticks = [10 ** k for k in range(0, int(math.log10(hi)) + 1)]
        y_of = lambda v: BOTTOM - plot_h * (math.log10(v) - math.log10(lo)) / (math.log10(hi) - math.log10(lo))
    else:
        top, step = nice_max(max(values) * 1.08)
        ticks = [step * i for i in range(int(round(top / step)) + 1)]
        y_of = lambda v: BOTTOM - plot_h * v / top
    for v in ticks:
        y = y_of(v)
        o.append(f'<line x1="{LEFT}" y1="{num(y)}" x2="{W - RIGHT}" y2="{num(y)}" '
                 f'stroke="{t["grid"]}" stroke-width="1"{"" if v == ticks[0] else " stroke-dasharray=\"3 3\""}/>')
        label = fmt(v, 0) if v >= 1 or v == 0 else fmt(v, 1)
        o.append(f'<text x="{LEFT - 8}" y="{num(y + 4)}" font-size="11.5" text-anchor="end" fill="{t["muted"]}">{label}</text>')
    group_w = (W - RIGHT - LEFT) / len(CONNS)
    bar_w, gap = 44, 6
    inner = len(PROXIES) * bar_w + (len(PROXIES) - 1) * gap
    failed = []
    for gi, c in enumerate(CONNS):
        gx = LEFT + gi * group_w + (group_w - inner) / 2
        o.append(f'<text x="{num(LEFT + gi * group_w + group_w / 2)}" y="{BOTTOM + 20}" font-size="12.5" '
                 f'text-anchor="middle" fill="{t["text"]}">{c:,} connections</text>')
        for pi, (mode, name, colour) in enumerate(PROXIES):
            m = data[("minimal", mode, c)]
            v = float(m[metric])
            x = gx + pi * (bar_w + gap)
            cx = x + bar_w / 2
            y = y_of(v)
            if log:
                # On a log axis a bar's length means nothing: a dot and a stem.
                o.append(f'<line x1="{num(cx)}" y1="{BOTTOM}" x2="{num(cx)}" y2="{num(y)}" stroke="{colour}" stroke-width="2"/>')
                o.append(f'<circle cx="{num(cx)}" cy="{num(y)}" r="5.5" fill="{colour}"/>')
                ly = y - 10
            else:
                o.append(f'<rect x="{num(x)}" y="{num(y)}" width="{bar_w}" height="{num(BOTTOM - y)}" fill="{colour}"/>')
                ly = y - 6
            o.append(f'<text x="{num(cx)}" y="{num(ly)}" font-size="11" text-anchor="middle" '
                     f'fill="{t["text"]}">{fmt(m[metric], decimals)}</text>')
            if m["errors"]:
                o.append(f'<text x="{num(cx)}" y="{num(ly - 13)}" font-size="11" font-weight="600" '
                         f'text-anchor="middle" fill="{t["bad"]}">✗ failed</text>')
                failed.append(f"{name} {m['errors']:,}")
    o.append(f'<line x1="{LEFT}" y1="{BOTTOM}" x2="{W - RIGHT}" y2="{BOTTOM}" stroke="{t["muted"]}" stroke-width="1"/>')
    footer = []
    if note:
        footer.append((note, t["text"]))
    if failed:
        footer.append(("✗ failed requests at 4,096 connections, all rounds: " + ", ".join(failed) +
                       ". The gateway and NGINX had none.", t["bad"]))
    footer.append((CAPTION.format(scenario="minimal scenario"), t["muted"]))
    y = BOTTOM + 48
    for text, colour in footer:
        o.append(f'<text x="{LEFT}" y="{y}" font-size="11.5" fill="{colour}">{esc(text)}</text>')
        y += 19
    h = y - 5
    o.insert(0, f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" '
                f'viewBox="0 0 {W} {h}" role="img" font-family="{FONT}">')
    o.append("</svg>")
    return "\n".join(o) + "\n"


def main():
    if len(sys.argv) != 4:
        die("usage: bench_charts.py <rounds.jsonl> <BENCHMARKS.md> <out-dir>")
    data = medians(sys.argv[1])
    rows, ties = cross_check(data, sys.argv[2])
    # What the README must not hide: from 512 connections up the gateway
    # and NGINX are level, also in what a request costs.
    apart = max(abs(data[("minimal", "gateway", c)]["cpu"] / data[("minimal", "nginx", c)]["cpu"] - 1)
                for c in (512, 1024, 2048, 4096))
    level = ("From 512 connections up, the gateway and NGINX are equal within the "
             "spread between rounds (about ±6 %).")
    cpu_note = (f"From 512 connections up, what a request costs the gateway is within {apart:.0%} "
                "of what it costs NGINX.")
    mem_more = [(c, data[("minimal", "gateway", c)]["mem"], data[("minimal", "nginx", c)]["mem"])
                for c in CONNS
                if data[("minimal", "gateway", c)]["mem"] > data[("minimal", "nginx", c)]["mem"]]
    mem_note = " ".join(f"At {c:,} connections the gateway peaks above NGINX ({fmt(g, 1)} vs {fmt(n, 1)} MiB)."
                        for c, g, n in mem_more) or None
    out = Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    charts = [
        ("rps", "rps", "Successful requests per second (higher is better)",
         "Requests that failed are not counted.", 0, False, level),
        ("cpu", "cpu", "CPU time per request (lower is better)",
         "Microseconds per successful request, in the program and in the kernel.", 1, False, cpu_note),
        ("memory", "mem", "Peak memory (lower is better)",
         "MiB, the proxy's highest resident memory during the run.", 1, False, mem_note),
        ("p99", "p99", "p99 latency (lower is better)",
         "Milliseconds, logarithmic axis: each line is ten times the one below.", 1, True, None),
    ]
    for name, metric, title, unit, decimals, log, note in charts:
        for theme in THEMES:
            svg = chart(data, theme, metric, title, unit, decimals, log, note)
            (out / f"bench-{name}-{theme}.svg").write_text(svg, encoding="utf-8")
    if ties:
        print("bench_charts: rounded up at an exact half in the table: " + ", ".join(ties))
    print(f"bench_charts: {rows} table rows match the raw rounds; "
          f"{len(charts) * len(THEMES)} charts written to {out}")


if __name__ == "__main__":
    main()
