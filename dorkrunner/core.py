"""
Search engine + logging core shared by the GUI and the command line.

Every hit is a LEAD, not evidence: open it yourself, confirm identity, and
capture the page with URL + date before anything goes in a report.

Each run writes, into the chosen output folder, with one shared timestamp:
    dork_list_<stamp>.txt      exact copy of the searches that were run
    dork_results_<stamp>.csv   every query + result (zero-result and error rows too)
    dork_summary_<stamp>.txt   run settings, per-subject counts, flagged hits
    dork_report_<stamp>.html   clickable report, flagged hits first
    dork_hashes_<stamp>.txt    SHA-256 of all of the above (integrity record)
"""

from __future__ import annotations

import csv
import hashlib
import html
import os
import platform
import random
import re
import threading
import time
import types
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable
from urllib.parse import urlparse

from . import __version__

# "web" = every general web engine in ddgs. ddgs's own "auto" also tries Wikipedia/Grokipedia first (no use for
# people searches) and Yandex (Russia-run), and reports only the last engine's error when nothing is found.
# "web" rotates through these one engine per search, so no single engine sees every search (that is
# what gets you rate-limited), and a failing engine is skipped at once instead of waited on.
# DuckDuckGo is left out: its HTML endpoint times out constantly from home connections.
WEB_ENGINES = ["bing", "brave", "mojeek", "yahoo", "google", "startpage"]
BACKENDS = ["web", *WEB_ENGINES]
SEARCH_TIMEOUT = 10          # seconds per engine request
RETRY_WAITS = (15, 45)       # only used when EVERY engine failed for a search
ENGINE_REST = 180            # seconds an engine sits out after it errors
JUNK_STRIKES = 2             # an engine whose results are all unusable this many times sits out the run


def backend_value(name: str) -> str:
    """Human-readable engine list for a backend choice."""
    return ",".join(WEB_ENGINES) if name in ("web", "auto", "") else name


# ------------------------------------------------------------------ result cleaning
_SITE_RE = re.compile(r'(?<![-\w])site:([^\s()"]+)', re.I)


def site_targets(query: str) -> list[tuple[str, str]]:
    """(domain, path) pairs from site: operators in a query (negated -site: ignored)."""
    out = []
    for m in _SITE_RE.finditer(query):
        host, _, path = m.group(1).lower().partition("/")
        out.append((host.removeprefix("www."), "/" + path if path else ""))
    return out


def usable(url: str, targets: list[tuple[str, str]]) -> str:
    """'' if the result is a usable link for this search, else the reason it is not."""
    if not is_web_url(url):
        return "not a web link"
    if targets:
        u = urlparse(url)
        host = (u.hostname or "").lower().removeprefix("www.")
        path = u.path.lower()
        if not any((host == d or host.endswith("." + d)) and path.startswith(p) for d, p in targets):
            return "not on the site searched"
    return ""


def clean_results(query: str, results: list[dict]) -> tuple[list[dict], int]:
    """Keep only results with a real http(s) link (and, for site: searches, on that site)."""
    targets = site_targets(query)
    kept = [r for r in results if not usable(r.get("href", "") or r.get("url", ""), targets)]
    return kept, len(results) - len(kept)


class EngineRotation:
    """Round-robin engine picker that rests engines which error and drops ones that return junk."""

    def __init__(self, engines=None):
        self.engines = list(engines or WEB_ENGINES)
        self.next_i = 0
        self.rest_until: dict[str, float] = {}
        self.junk: dict[str, int] = {}
        self.notes: list[str] = []
        self.lock = threading.Lock()

    def order(self) -> list[str]:
        """Engines to try for the next search: healthy ones first, starting from the rotation point."""
        with self.lock:
            n = len(self.engines)
            ring = [self.engines[(self.next_i + k) % n] for k in range(n)]
            self.next_i = (self.next_i + 1) % n
        now = time.monotonic()
        live = [e for e in ring if self.junk.get(e, 0) < JUNK_STRIKES]
        ready = [e for e in live if self.rest_until.get(e, 0) <= now]
        return ready or sorted(live, key=lambda e: self.rest_until.get(e, 0))[:1]

    def failed(self, engine: str, err: str):
        self.rest_until[engine] = time.monotonic() + ENGINE_REST
        self.notes.append(f"{engine} failed ({err[:70]}) - resting it {ENGINE_REST // 60} min")

    def junked(self, engine: str, n: int):
        self.junk[engine] = self.junk.get(engine, 0) + 1
        extra = " - dropped for the rest of this run" if self.junk[engine] >= JUNK_STRIKES else ""
        self.notes.append(f"{engine} returned {n} unusable results{extra}")

    def take_notes(self) -> list[str]:
        notes, self.notes = self.notes, []
        return notes


ROTATION = EngineRotation()
# DNS for the search library. Left alone, ddgs's HTTP engine (primp) uses its own built-in resolver
# (hickory), which sends DNS packets from a socket bound inside this process - that is what made
# Windows Firewall ask to "allow public and private networks". "system" hands lookups to the
# operating system instead (on Windows, the DNS Client service), so this process opens no socket
# of its own. The doh:// options use DNS over HTTPS (outgoing HTTPS only). primp's own built-in
# resolver is deliberately not offered.
DNS_CHOICES = {
    "System DNS (recommended)": "system",
    "Cloudflare (DNS over HTTPS)": "doh://cloudflare-dns.com/dns-query",
    "Google (DNS over HTTPS)": "doh://dns.google/dns-query",
}
DNS_DEFAULT = "System DNS (recommended)"
_dns_resolver: str = DNS_CHOICES[DNS_DEFAULT]


def set_dns(choice: str) -> None:
    """Pick how the search library resolves hostnames (one of DNS_CHOICES' keys)."""
    global _dns_resolver
    _dns_resolver = DNS_CHOICES.get(choice, DNS_CHOICES[DNS_DEFAULT])


def _install_dns() -> None:
    """Point ddgs's HTTP client at the chosen resolver (never primp's built-in one)."""
    import primp
    import ddgs.http_client as hc
    resolver = _dns_resolver

    def client(*args, **kwargs):
        kwargs.setdefault("dns_resolver", resolver)
        return primp.Client(*args, **kwargs)
    shim = types.SimpleNamespace(**{k: getattr(primp, k) for k in dir(primp) if not k.startswith("__")})
    shim.Client = client
    hc.primp = shim


TIMELIMITS = {"Any time": None, "Past day": "d", "Past week": "w", "Past month": "m", "Past year": "y"}

# Text that came from the web and goes into the CSV. A cell starting with one of these
# characters can run as a formula when the CSV is opened in Excel (CSV/formula injection).
WEB_FIELDS = ("title", "url", "domain", "snippet")
FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\uff1d", "\uff0b", "\uff0d", "\uff20")


def csv_safe(row: dict) -> dict:
    """Return a copy with web-sourced cells that could run as formulas prefixed by an apostrophe."""
    out = dict(row)
    for k in WEB_FIELDS:
        v = out.get(k)
        if isinstance(v, str) and v.startswith(FORMULA_START):
            out[k] = "'" + v
    return out


def csv_unsafe(row: dict) -> dict:
    """Undo csv_safe() for display (used when reloading a CSV into the app)."""
    out = dict(row)
    for k in WEB_FIELDS:
        v = out.get(k)
        if isinstance(v, str) and v.startswith("'") and v[1:].startswith(FORMULA_START):
            out[k] = v[1:]
    return out


def is_web_url(u: str) -> bool:
    return isinstance(u, str) and urlparse(u.strip()).scheme.lower() in ("http", "https")


CSV_FIELDS = ["run_timestamp", "case", "subject", "query", "rank", "title", "url",
              "domain", "snippet", "flag_hits", "first_seen_row", "status", "attempts", "engine"]


# --------------------------------------------------------------------------- parsing
@dataclass
class Job:
    subject: str
    flags: list[str]
    query: str
    line_no: int = 0


def parse_dork_text(text: str) -> tuple[str, list[Job]]:
    """Return (case, jobs) from dork-file text.

    # comment            -> ignored
    @case: <label>       -> case label written on every row
    @subject: <name>     -> tags the searches below it (resets flags)
    @flag: a, b, c       -> lowercase keywords that mark a hit for review
    anything else        -> a search
    """
    case, subject, flags, jobs = "", "", [], []
    for n, raw in enumerate(text.lstrip("﻿").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("@case:"):
            case = line.split(":", 1)[1].strip()
        elif low.startswith("@subject:"):
            subject = line.split(":", 1)[1].strip()
            flags = []
        elif low.startswith("@flag:"):
            flags = [t.strip().lower() for t in line.split(":", 1)[1].split(",") if t.strip()]
        else:
            jobs.append(Job(subject, list(flags), line, n))
    return case, jobs


def parse_dork_file(path: str) -> tuple[str, list[Job]]:
    # utf-8-sig strips the byte-order mark PowerShell adds to text files.
    with open(path, encoding="utf-8-sig") as f:
        return parse_dork_text(f.read())


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ddgs_version() -> str:
    try:
        from importlib.metadata import version
        return version("ddgs")
    except Exception:
        return "unknown"


def _engine_search(engine: str, query: str, max_results: int, timelimit: str | None, region: str) -> list[dict]:
    from ddgs import DDGS  # imported lazily so the GUI opens even before ddgs is installed
    _install_dns()
    kwargs = {"max_results": max_results, "backend": engine, "region": region}
    if timelimit:
        kwargs["timelimit"] = timelimit
    try:
        return DDGS(timeout=SEARCH_TIMEOUT).text(query, **kwargs) or []
    except Exception as e:  # ddgs raises when an engine simply has nothing
        if "no results" in str(e).lower():
            return []
        raise


def default_search(query: str, max_results: int, backend: str, timelimit: str | None,
                   region: str, rotation: EngineRotation | None = None) -> list[dict]:
    """Search one engine; on an error or unusable results, move straight on to the next engine.

    Each returned result carries "engine" = the engine that produced it. A search that is empty on
    two engines is recorded as no results. Raises only if every engine tried errored.
    """
    rotation = rotation or ROTATION
    engines = rotation.order() if backend in ("web", "auto", "") else [backend]
    errors, empties = [], 0
    for engine in engines:
        try:
            raw = _engine_search(engine, query, max_results, timelimit, region)
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            errors.append(f"{engine}: {msg}")
            if len(engines) > 1:
                rotation.failed(engine, msg)
            continue
        kept, dropped = clean_results(query, raw)
        broken = sum(1 for r in raw if not is_web_url(r.get("href", "") or r.get("url", "")))
        if raw and broken == len(raw):  # an engine handing back links nobody can open
            rotation.junked(engine, len(raw))
            continue
        if kept:
            return [{**r, "engine": engine} for r in kept]
        empties += 1
        if empties >= 2:
            return []
    if errors and not empties:
        raise RuntimeError("all engines failed - " + " | ".join(e[:120] for e in errors))
    return []


# --------------------------------------------------------------------------- run
@dataclass
class RunConfig:
    out_dir: str = ""               # "" = keep results in memory (desktop app); a folder = write package there
    max_results: int = 15
    delay: float = 6.0
    jitter: float = 3.0
    backend: str = "web"
    retries: int = 2                # extra attempts after an error (timeouts, blocks)
    timelimit: str | None = None
    region: str = "us-en"
    investigator: str = ""
    source_name: str = "(unsaved list)"
    cooldown_every: int = 40        # take a break after this many searches (0 = never)
    cooldown_minutes: float = 5.0   # length of that break
    dns: str = DNS_DEFAULT          # key of DNS_CHOICES


@dataclass
class RunOutputs:
    """Everything a run produced. Held in memory; nothing is on disk until write_package() is called."""
    stamp: str
    text: str = ""
    case: str = ""
    cfg: RunConfig | None = None
    rows: list[dict] = field(default_factory=list)
    stats: dict[str, dict] = field(default_factory=dict)
    total: int = 0
    started: datetime | None = None
    finished: datetime | None = None
    stopped_early: bool = False
    flagged: list[dict] = field(default_factory=list)
    # filled in by write_package()
    list_path: str = ""
    csv_path: str = ""
    summary_path: str = ""
    report_path: str = ""
    hash_path: str = ""

    @property
    def saved(self) -> bool:
        return bool(self.csv_path)


def run_dorks(text: str, cfg: RunConfig,
              on_event: Callable[[str, dict], None] | None = None,
              stop: threading.Event | None = None,
              search_fn: Callable[..., list[dict]] = default_search) -> RunOutputs:
    """Run every search in `text` and return the results.

    Results stay in memory. If cfg.out_dir is set (command line), the run package is written there at the
    end; the desktop app leaves it empty and writes only when the user exports.

    on_event(kind, data) is called with kind in:
      start, query_start, retry, result, query_done, cooldown, wait, finished
    """
    emit = on_event or (lambda k, d: None)
    stop = stop or threading.Event()
    set_dns(cfg.dns)
    case, jobs = parse_dork_text(text)
    if not jobs:
        raise ValueError("No searches found in the dork list.")

    out = RunOutputs(datetime.now().strftime("%Y-%m-%d_%H%M%S"), text=text.lstrip("\ufeff"), case=case,
                     cfg=cfg, total=len(jobs), started=datetime.now())
    seen: dict[str, int] = {}
    stats, rows = out.stats, out.rows
    row_no = 1  # header is row 1 in Excel

    global ROTATION
    ROTATION = EngineRotation()  # fresh engine health for each run
    emit("start", {"case": case, "total": len(jobs)})
    for i, job in enumerate(jobs, 1):
        if stop.is_set():
            out.stopped_early = True
            break
        subj = job.subject or "(untagged)"
        st = stats.setdefault(subj, {"searches": 0, "results": 0, "empty": 0, "errors": 0, "flagged": 0})
        st["searches"] += 1
        ts = datetime.now().isoformat(timespec="seconds")
        base = {"run_timestamp": ts, "case": case, "subject": subj, "query": job.query}
        emit("query_start", {"i": i, "total": len(jobs), "query": job.query, "subject": subj})
        attempt = 0
        while True:
            attempt += 1
            try:
                results = search_fn(job.query, cfg.max_results, cfg.backend, cfg.timelimit, cfg.region)
                status = "ok" if results else "no results"
            except Exception as e:  # ddgs raises when nothing comes back, too
                msg = f"{type(e).__name__}: {e}"
                results = []
                status = "no results" if "no results" in msg.lower() else f"error: {msg}"
            for note in ROTATION.take_notes():
                emit("note", {"text": note})
            if not status.startswith("error") or attempt > cfg.retries or stop.is_set():
                break
            wait = RETRY_WAITS[min(attempt - 1, len(RETRY_WAITS) - 1)]
            emit("retry", {"i": i, "total": len(jobs), "query": job.query, "attempt": attempt + 1,
                           "of": cfg.retries + 1, "seconds": wait, "error": status})
            end = time.monotonic() + wait
            while time.monotonic() < end and not stop.is_set():
                time.sleep(0.1)
        base["attempts"] = attempt
        results, dropped = clean_results(job.query, results)  # safety net for any search function
        st["dropped"] = st.get("dropped", 0) + dropped

        if not results:
            st["empty" if status == "no results" else "errors"] += 1
            row_no += 1
            rows.append({**base, "status": status})
        for rank, r in enumerate(results, 1):
            url = r.get("href", "") or r.get("url", "")
            title, snip = r.get("title", ""), r.get("body", "")
            hay = f"{title} {url} {snip}".lower()
            hits = [t for t in job.flags if t in hay]
            row_no += 1
            first = seen.setdefault(url, row_no) if url else row_no
            row = {**base, "rank": rank, "engine": r.get("engine", cfg.backend), "title": title, "url": url,
                   "domain": urlparse(url).netloc, "snippet": snip,
                   "flag_hits": "; ".join(hits),
                   "first_seen_row": "" if first == row_no else first, "status": "ok"}
            rows.append(row)
            st["results"] += 1
            if hits and first == row_no:
                st["flagged"] += 1
                out.flagged.append(row)
            emit("result", row)
        emit("query_done", {"i": i, "total": len(jobs), "query": job.query, "subject": subj, "attempts": attempt,
                            "count": len(results), "status": status})
        if i < len(jobs):
            wait = cfg.delay + random.uniform(0, cfg.jitter)  # nosec B311
            if cfg.cooldown_every and i % cfg.cooldown_every == 0:
                wait = max(wait, cfg.cooldown_minutes * 60)
                emit("cooldown", {"seconds": wait, "after": i, "total": len(jobs)})
            emit("wait", {"seconds": wait})
            end = time.monotonic() + wait
            while time.monotonic() < end and not stop.is_set():
                time.sleep(0.1)

    if stop.is_set():
        out.stopped_early = True
    out.finished = datetime.now()
    if cfg.out_dir:
        write_package(out, cfg.out_dir)
    emit("finished", {"outputs": out})
    return out


def package_names(out: RunOutputs) -> list[str]:
    return [f"{n}_{out.stamp}.{ext}" for n, ext in (("dork_list", "txt"), ("dork_results", "csv"),
            ("dork_summary", "txt"), ("dork_report", "html"), ("dork_hashes", "txt"))]


def write_package(out: RunOutputs, folder: str) -> list[str]:
    """Write the run package (list, results CSV, summary, HTML report, SHA-256 hashes) into `folder`."""
    os.makedirs(folder, exist_ok=True)
    names = package_names(out)
    out.list_path, out.csv_path, out.summary_path, out.report_path, out.hash_path = (
        os.path.join(folder, n) for n in names)
    with open(out.list_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(out.text)
    with open(out.csv_path, "w", newline="", encoding="utf-8-sig") as fh:  # -sig so Excel reads UTF-8
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for row in out.rows:
            w.writerow(csv_safe(row))
    _write_summary(out, out.cfg, out.case, out.stats, out.started, out.finished or datetime.now(), out.total)
    _write_report(out, out.cfg, out.case, out.stats, out.rows, out.started)
    exported = datetime.now().isoformat(timespec="seconds")
    with open(out.hash_path, "w", encoding="utf-8") as h:
        h.write(f"SHA-256 integrity record - Dork Runner v{__version__} - run {out.stamp}, saved {exported}\n")
        for path in (out.list_path, out.csv_path, out.summary_path, out.report_path):
            h.write(f"{sha256(path)}  {os.path.basename(path)}\n")
    return [out.list_path, out.csv_path, out.summary_path, out.report_path, out.hash_path]


def _settings_lines(cfg: RunConfig) -> list[str]:
    return [
        f"Tool: Dork Runner v{__version__} (search library: ddgs {ddgs_version()})",
        f"Host: {platform.system()} {platform.release()} | Python {platform.python_version()}",
        f"Backend: {cfg.backend} ({backend_value(cfg.backend)}, one engine per search; non-links and off-site results discarded) | Retries: {cfg.retries} | Timeout: {SEARCH_TIMEOUT}s | Region: {cfg.region} | Time limit: {cfg.timelimit or 'any'} | DNS: {cfg.dns}",
        f"Max results/search: {cfg.max_results} | Delay: {cfg.delay}s + up to {cfg.jitter}s random | "
        f"Cool-down: {f'{cfg.cooldown_minutes:g} min every {cfg.cooldown_every} searches' if cfg.cooldown_every else 'off'}",
    ]


def _write_summary(out, cfg, case, stats, started, finished, total):
    with open(out.summary_path, "w", encoding="utf-8") as s:
        s.write("DORK RUNNER - RUN SUMMARY\n" + "=" * 60 + "\n")
        s.write(f"Case: {case or '(none)'}\n")
        if cfg.investigator:
            s.write(f"Run by: {cfg.investigator}\n")
        s.write(f"Started: {started.isoformat(timespec='seconds')}\n")
        s.write(f"Finished: {finished.isoformat(timespec='seconds')}"
                f"{'  (STOPPED EARLY by user)' if out.stopped_early else ''}\n")
        s.write(f"Source list: {cfg.source_name}\n")
        s.write(f"Searches in list: {total}\n")
        for line in _settings_lines(cfg):
            s.write(line + "\n")
        s.write(f"Files: {os.path.basename(out.list_path)}, {os.path.basename(out.csv_path)}, "
                f"{os.path.basename(out.report_path)}\n\n")
        for subj, st in stats.items():
            dropped = f", {st['dropped']} unusable discarded" if st.get("dropped") else ""
            s.write(f"{subj}: {st['searches']} searches, {st['results']} results, "
                    f"{st['empty']} empty, {st['errors']} errors, {st['flagged']} flagged{dropped}\n")
        s.write("\nFLAGGED HITS (review these first; verify identity before use):\n")
        for r in out.flagged:
            s.write(f"- [{r['subject']}] ({r['flag_hits']}) {r['title']}\n  {r['url']}\n")
        if not out.flagged:
            s.write("(none)\n")
        s.write("\nCSV note: web text starting with = + - or @ is prefixed with an apostrophe so Excel\n"
                "shows it as text instead of running it as a formula. The HTML report shows it unaltered.\n")
        s.write("\nEvery result is a lead, not evidence. Open it, confirm identity, and capture\n"
                "the page with URL and date visible before relying on it.\n")


def _write_report(out, cfg, case, stats, rows, started):
    e = html.escape
    def link(u):
        # Only http(s) becomes a clickable link; javascript:, data:, file: etc. are shown as plain text.
        if not u:
            return ""
        if not is_web_url(u):
            return f"<span title='not linked: not an http(s) URL'>{e(u)}</span>"
        return f'<a href="{e(u.strip(), quote=True)}" target="_blank" rel="noopener noreferrer">{e(u)}</a>'
    flagged_rows = "".join(
        f"<tr><td>{e(r['subject'])}</td><td class='flag'>{e(r['flag_hits'])}</td>"
        f"<td>{e(r['title'])}<div class='snip'>{e(r['snippet'])}</div></td><td>{link(r['url'])}</td></tr>"
        for r in out.flagged) or "<tr><td colspan='4'>No flagged hits.</td></tr>"
    stat_rows = "".join(
        f"<tr><td>{e(s)}</td><td>{v['searches']}</td><td>{v['results']}</td><td>{v['empty']}</td>"
        f"<td>{v['errors']}</td><td>{v['flagged']}</td></tr>" for s, v in stats.items())
    all_rows = "".join(
        f"<tr class='{'dup' if r.get('first_seen_row') else ''}'><td>{e(r['subject'])}</td>"
        f"<td><code>{e(r['query'])}</code></td><td>{e(str(r.get('rank', '')))}</td>"
        f"<td>{e(r.get('title', '') or r['status'])}</td><td>{link(r.get('url', ''))}</td>"
        f"<td class='flag'>{e(r.get('flag_hits', ''))}</td></tr>" for r in rows)
    settings = "<br>".join(e(x) for x in _settings_lines(cfg))
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">
<meta name="referrer" content="no-referrer">
<title>Dork Runner report - {e(case)} - {out.stamp}</title>
<style>
body{{font:14px/1.45 Segoe UI,Arial,sans-serif;margin:0;color:#1a2326;background:#f6f5f2}}
header{{background:#0c2a2d;color:#ece9e2;padding:18px 28px;border-bottom:4px solid #1f8a85}} header h1{{margin:0;font-size:20px}}
header p{{margin:4px 0 0;color:#9fc9c5;font-size:13px}} main{{padding:20px 28px}}
h2{{font-size:16px;color:#0c3b3e;border-bottom:2px solid #1f8a85;padding-bottom:4px;margin-top:28px}}
table{{border-collapse:collapse;width:100%;background:#fffdf9}} th,td{{border:1px solid #e1dbd0;padding:6px 8px;vertical-align:top;text-align:left}}
th{{background:#e3efee;color:#0c3b3e}} .flag{{color:#6a4fb0;font-weight:600}} .snip{{color:#6b6a63;font-size:12px;margin-top:3px}}
tr.dup td{{color:#a8a59d}} code{{font-size:12px}} .note{{background:#f0ecfa;border-left:4px solid #8f78d6;padding:8px 12px}}
a{{color:#13736e;word-break:break-all}}
</style></head><body>
<header><h1>Dork Runner report &mdash; {e(case or 'no case label')}</h1>
<p>Run {out.stamp} &middot; started {started.isoformat(timespec='seconds')}{' &middot; run by ' + e(cfg.investigator) if cfg.investigator else ''}{' &middot; STOPPED EARLY' if out.stopped_early else ''}</p></header>
<main><p class="note">Every result is a lead, not evidence. Open it, confirm identity, and capture the page with URL and date visible before relying on it.</p>
<p style="font-size:12px;color:#6b6a63">{settings}</p>
<h2>Flagged hits (review first)</h2><table><tr><th>Subject</th><th>Flags</th><th>Title / snippet</th><th>URL</th></tr>{flagged_rows}</table>
<h2>Per-subject counts</h2><table><tr><th>Subject</th><th>Searches</th><th>Results</th><th>Empty</th><th>Errors</th><th>Flagged</th></tr>{stat_rows}</table>
<h2>All results</h2><p style="font-size:12px;color:#6b6a63">Greyed rows are repeats of a URL already listed.</p>
<table><tr><th>Subject</th><th>Query</th><th>#</th><th>Title / status</th><th>URL</th><th>Flags</th></tr>{all_rows}</table>
</main></body></html>"""
    with open(out.report_path, "w", encoding="utf-8") as f:
        f.write(doc)


def load_results_csv(path: str) -> Iterable[dict]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            yield csv_unsafe(row)
