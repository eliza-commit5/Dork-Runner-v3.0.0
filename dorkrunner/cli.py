"""Command-line mode (same engine and outputs as the GUI)."""

from __future__ import annotations

import argparse
import os
import sys
import threading

from . import __version__
from .core import BACKENDS, RunConfig, run_dorks


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dork_runner",
                                 description="Run a case dork list and log every result.")
    ap.add_argument("dork_file", help="text file of searches (@case / @subject / @flag format)")
    ap.add_argument("--max", type=int, default=15, help="max results per search (default 15)")
    ap.add_argument("--delay", type=float, default=6.0, help="base seconds between searches (default 6)")
    ap.add_argument("--backend", default="web",
                    help=f"search backend: {', '.join(BACKENDS)} (web = all general web engines)")
    ap.add_argument("--retries", type=int, default=2, help="extra attempts after an error (default 2)")
    ap.add_argument("--timelimit", choices=["d", "w", "m", "y"], help="only results from the past day/week/month/year")
    ap.add_argument("--out-dir", default=".", help="folder for output files (default: current folder)")
    ap.add_argument("--investigator", default="", help="name recorded in the summary as 'Run by'")
    ap.add_argument("--cooldown-every", type=int, default=40,
                    help="take a break after this many searches (default 40, 0 = never)")
    ap.add_argument("--cooldown-min", type=float, default=5.0, help="length of that break in minutes (default 5)")
    ap.add_argument("--dns", choices=["system", "cloudflare", "google"], default="system",
                    help="how hostnames are looked up: system (default, the operating system's DNS), "
                         "or cloudflare / google (DNS over HTTPS)")
    ap.add_argument("--version", action="version", version=f"Dork Runner {__version__}")
    a = ap.parse_args(argv)

    try:
        import ddgs  # noqa: F401
    except ImportError:
        sys.exit("ddgs is not installed. Run:  python -m pip install ddgs")

    with open(a.dork_file, encoding="utf-8-sig") as f:
        text = f.read()
    cfg = RunConfig(out_dir=a.out_dir, max_results=a.max, delay=a.delay, backend=a.backend,
                    timelimit=a.timelimit, investigator=a.investigator, retries=max(0, a.retries),
                    cooldown_every=max(0, a.cooldown_every), cooldown_minutes=max(0.0, a.cooldown_min),
                    dns={"system": "System DNS (recommended)", "cloudflare": "Cloudflare (DNS over HTTPS)",
                         "google": "Google (DNS over HTTPS)"}[a.dns],
                    source_name=os.path.abspath(a.dork_file))

    def on_event(kind, d):
        if kind == "start":
            print(f"Dork Runner v{__version__} | case: {d['case'] or '(none)'} | "
                  f"{d['total']} searches -> saved to {os.path.abspath(cfg.out_dir)} when the run ends\n")
        elif kind == "cooldown":
            print(f"\n-- cool-down: pausing {d['seconds'] / 60:.0f} min after {d['after']} searches "
                  "to avoid rate limits (Ctrl+C to stop) --\n")
        elif kind == "retry":
            print(f"          retry {d['attempt']}/{d['of']} in {d['seconds']}s ({d['error'][:80]})")
        elif kind == "query_done":
            label = f"{d['count']:>3} results" if not d["status"].startswith("error") else "ERROR      "
            print(f"[{d['i']}/{d['total']}] {label}  {d['query']}")

    # Run in a worker so Ctrl+C stops cleanly and the summary + hashes still get written.
    stop, box = threading.Event(), {}
    t = threading.Thread(target=lambda: box.update(out=run_dorks(text, cfg, on_event, stop)), daemon=True)
    t.start()
    while t.is_alive():
        try:
            t.join(0.2)
        except KeyboardInterrupt:
            print("\nStopping after the current search... (everything so far is saved)")
            stop.set()
    out = box.get("out")
    if out is None:
        sys.exit("Run failed - see the error above.")
    print(f"\nDone. Review {out.summary_path} first (or open {os.path.basename(out.report_path)}).")
    print("Every hit is a lead: open it, confirm identity, capture URL + date.")


if __name__ == "__main__":
    main()
