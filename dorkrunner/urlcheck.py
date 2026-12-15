"""URL safety checks for search results.

Two layers:
  1. local_checks()  - instant, offline red flags. Nothing leaves the computer.
  2. webrisk_lookup() - Google Web Risk Lookup API (uris.search). Sends each URL to Google.
     Web Risk is Google's commercial-use service (the free Safe Browsing API is
     non-commercial only). Free up to 100,000 lookups a month at the time of writing.

A "no match" is NOT proof a page is safe. Lists lag behind new threats.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from . import __version__
from .core import is_web_url, sha256

WEBRISK_ENDPOINT = "https://webrisk.googleapis.com/v1/uris:search"
THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")
THREAT_LABELS = {"MALWARE": "possible malware", "SOCIAL_ENGINEERING": "possible phishing/deception",
                 "UNWANTED_SOFTWARE": "possible unwanted software"}
ENV_KEY = "DORKRUNNER_WEBRISK_KEY"

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
              "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id", "lnkd.in", "t.ly", "bl.ink"}
RISKY_EXT = (".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".apk", ".dmg",
             ".iso", ".img", ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm", ".hta", ".lnk")


def local_checks(url: str) -> list[str]:
    """Offline red flags for one URL (empty list = nothing noticed)."""
    notes: list[str] = []
    if not url:
        return notes
    if not is_web_url(url):
        return ["not an http(s) link"]
    p = urllib.parse.urlparse(url.strip())
    host = (p.hostname or "").lower()
    if p.scheme.lower() == "http":
        notes.append("not encrypted (http)")
    if "@" in p.netloc:
        notes.append("user@ in address (can disguise the real site)")
    try:
        ipaddress.ip_address(host)
        notes.append("raw IP address, no domain")
    except ValueError:
        pass
    if any(label.startswith("xn--") for label in host.split(".")):
        notes.append("punycode domain (possible look-alike)")
    if host in SHORTENERS or host.removeprefix("www.") in SHORTENERS:
        notes.append("link shortener (real destination hidden)")
    if p.port and p.port not in (80, 443):
        notes.append(f"unusual port {p.port}")
    if p.path.lower().endswith(RISKY_EXT):
        notes.append("direct file download")
    return notes


class WebRiskError(Exception):
    pass


def webrisk_lookup(url: str, api_key: str, timeout: float = 15.0) -> list[str]:
    """Return the Web Risk threat types matching `url` ([] when there is no match)."""
    params = [("uri", url.strip())] + [("threatTypes", t) for t in THREAT_TYPES] + [("key", api_key)]
    req = urllib.request.Request(WEBRISK_ENDPOINT + "?" + urllib.parse.urlencode(params),
                                 headers={"User-Agent": f"DorkRunner/{__version__}"})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # nosec B310 - fixed https endpoint
            data = json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = json.loads(e.read().decode("utf-8")).get("error", {}).get("message", "")
        except (ValueError, OSError, AttributeError):
            detail = ""
        raise WebRiskError(_scrub(f"HTTP {e.code}: {detail or e.reason}", api_key)) from None
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise WebRiskError(_scrub(f"{type(e).__name__}: {e}", api_key)) from None
    return list((data.get("threat") or {}).get("threatTypes") or [])


def _scrub(msg: str, key: str) -> str:
    """Never let the API key end up in an error message, log, or screenshot."""
    return msg.replace(key, "***KEY***") if key else msg


def check_urls(urls, api_key: str, on_progress=None, stop: threading.Event | None = None,
               lookup=webrisk_lookup, pause: float = 0.1) -> dict[str, dict]:
    """Check unique http(s) URLs with Web Risk. Returns url -> {threats, error, checked_at}."""
    stop = stop or threading.Event()
    todo = [u for u in dict.fromkeys(u.strip() for u in urls if is_web_url(u))]
    results: dict[str, dict] = {}
    consecutive_errors = 0
    for i, u in enumerate(todo, 1):
        if stop.is_set():
            break
        rec = {"threats": [], "error": "", "checked_at": datetime.now().isoformat(timespec="seconds")}
        try:
            rec["threats"] = lookup(u, api_key)
            consecutive_errors = 0
        except WebRiskError as e:
            rec["error"] = str(e)
            consecutive_errors += 1
        results[u] = rec
        if on_progress:
            on_progress(i, len(todo), u, rec)
        if consecutive_errors >= 3:  # bad key, no billing, offline: stop instead of hammering
            break
        time.sleep(pause)
    return results


def write_check_log(out_dir: str, case: str, results: dict[str, dict], investigator: str = "") -> tuple[str, str]:
    """Write url_check_<stamp>.csv and a matching .sha256 file. Returns both paths."""
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    path = os.path.join(out_dir, f"url_check_{stamp}.csv")
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["checked_at", "case", "url", "webrisk_result", "threat_types", "local_notes", "error"])
        for u, r in results.items():
            verdict = "error" if r["error"] else ("MATCH" if r["threats"] else "no match")
            safe_url = "'" + u if u.startswith(("=", "+", "-", "@")) else u
            w.writerow([r["checked_at"], case, safe_url, verdict, "; ".join(r["threats"]),
                        "; ".join(local_checks(u)), r["error"]])
        w.writerow([])
        w.writerow([f"Dork Runner v{__version__} URL check via Google Web Risk Lookup API "
                    f"({', '.join(THREAT_TYPES)}). Run by: {investigator or '(not recorded)'}. "
                    "'no match' means not on Google's lists at check time - it is not proof a page is safe."])
    hash_path = path[:-4] + ".sha256"
    with open(hash_path, "w", encoding="utf-8") as h:
        h.write(f"{sha256(path)}  {os.path.basename(path)}\n")
    return path, hash_path


# --------------------------------------------------------------------------- free domain checks (no key)
# Only the domain name is sent (never the full URL), each over HTTPS:
#   Quad9 (9.9.9.9) - nonprofit malicious-domain blocking. Blocked = NXDOMAIN with no AUTHORITY records.
#   Cloudflare security resolver (1.1.1.2) - returns 0.0.0.0 for domains it classifies as malicious.
#   RDAP (rdap.org) - public registration data; used for the domain's registration date (age).
import base64
import struct

QUAD9_DOH = "https://dns.quad9.net/dns-query"
CLOUDFLARE_SEC_DOH = "https://security.cloudflare-dns.com/dns-query"
RDAP_URL = "https://rdap.org/domain/"
NEW_DOMAIN_DAYS = 90
_MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
                   "com.br", "com.mx", "co.in", "co.za", "com.cn", "com.tr", "co.kr", "com.sg", "com.ar"}


def hostname(url: str) -> str:
    return (urllib.parse.urlparse(url.strip()).hostname or "").lower().rstrip(".")


def registrable_domain(host: str) -> str:
    """Best-effort 'example.com' from 'www.sub.example.com' (handles common two-part suffixes)."""
    parts = [p for p in host.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _https_get(url: str, headers: dict | None = None, timeout: float = 10.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"DorkRunner/{__version__}", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:  # nosec B310 - fixed https endpoints
        return r.read()


def dns_query_packet(name: str, qtype: int = 1) -> bytes:
    header = struct.pack(">HHHHHH", 0, 0x0100, 1, 0, 0, 0)  # id 0 (RFC 8484), RD flag, one question
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("idna") for lbl in name.strip(".").split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def parse_dns_header(resp: bytes) -> tuple[int, int, int]:
    """Return (rcode, answer_count, authority_count) from a DNS wire-format response."""
    if len(resp) < 12:
        raise ValueError("short DNS response")
    _id, flags, _qd, an, ns, _ar = struct.unpack(">HHHHHH", resp[:12])
    return flags & 0x000F, an, ns


def quad9_check(host: str, get=_https_get) -> str:
    """'blocked', 'ok', or 'nonexistent' according to Quad9."""
    q = base64.urlsafe_b64encode(dns_query_packet(host)).rstrip(b"=").decode()
    rcode, _an, ns = parse_dns_header(get(f"{QUAD9_DOH}?dns={q}", {"Accept": "application/dns-message"}))
    if rcode == 3:
        return "blocked" if ns == 0 else "nonexistent"
    return "ok"


def cloudflare_check(host: str, get=_https_get) -> str:
    """'blocked', 'ok', or 'nonexistent' according to Cloudflare's malware-blocking resolver."""
    q = urllib.parse.urlencode({"name": host, "type": "A"})
    data = json.loads(get(f"{CLOUDFLARE_SEC_DOH}?{q}", {"Accept": "application/dns-json"}).decode("utf-8"))
    if data.get("Status") == 3:
        return "nonexistent"
    answers = [a.get("data") for a in data.get("Answer", []) if a.get("type") in (1, 28)]
    return "blocked" if any(a in ("0.0.0.0", "::") for a in answers) else "ok"  # nosec B104 - compares an answer, never binds


def rdap_registered(domain: str, get=_https_get) -> str:
    """Registration date (YYYY-MM-DD) from RDAP, or '' if unavailable."""
    data = json.loads(get(RDAP_URL + urllib.parse.quote(domain), {"Accept": "application/rdap+json"}).decode("utf-8"))
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            return ev["eventDate"][:10]
    return ""


def check_domains(urls, on_progress=None, stop: threading.Event | None = None, *, get=_https_get,
                  pause: float = 0.1) -> dict[str, dict]:
    """Free checks for each unique host in `urls`. Returns host -> result dict."""
    stop = stop or threading.Event()
    hosts = list(dict.fromkeys(hostname(u) for u in urls if is_web_url(u)))
    hosts = [h for h in hosts if h]
    ages: dict[str, tuple[str, int | None]] = {}
    results: dict[str, dict] = {}
    for i, host in enumerate(hosts, 1):
        if stop.is_set():
            break
        rec = {"quad9": "", "cloudflare": "", "registered": "", "age_days": None, "errors": [],
               "checked_at": datetime.now().isoformat(timespec="seconds")}
        for key, fn in (("quad9", quad9_check), ("cloudflare", cloudflare_check)):
            try:
                rec[key] = fn(host, get)
            except Exception as e:  # network or parse problem: record it, keep going
                rec[key] = "error"
                rec["errors"].append(f"{key}: {type(e).__name__}: {e}"[:200])
        dom = registrable_domain(host)
        if dom not in ages:
            try:
                reg = rdap_registered(dom, get)
                days = (datetime.now() - datetime.strptime(reg, "%Y-%m-%d")).days if reg else None
                ages[dom] = (reg, days)
            except Exception as e:
                ages[dom] = ("", None)
                rec["errors"].append(f"rdap: {type(e).__name__}: {e}"[:200])
        rec["registered"], rec["age_days"] = ages[dom]
        rec["blocked"] = "blocked" in (rec["quad9"], rec["cloudflare"])
        results[host] = rec
        if on_progress:
            on_progress(i, len(hosts), host, rec)
        time.sleep(pause)
    return results


def domain_summary(rec: dict) -> tuple[str, bool]:
    """(short text for the Safety column, is_dangerous)."""
    if rec.get("blocked"):
        who = [n for n, k in (("Quad9", "quad9"), ("Cloudflare", "cloudflare")) if rec.get(k) == "blocked"]
        return "⚠ blocked as malicious by " + " & ".join(who), True
    parts = []
    if rec.get("quad9") == "ok" or rec.get("cloudflare") == "ok":
        parts.append("✓ not on blocklists")
    elif rec.get("quad9") == "error" and rec.get("cloudflare") == "error":
        parts.append("domain check failed")
    if rec.get("age_days") is not None and rec["age_days"] < NEW_DOMAIN_DAYS:
        parts.append(f"• new domain ({rec['age_days']} days old)")
    return "  ".join(parts), False


def write_domain_log(out_dir: str, case: str, results: dict[str, dict], investigator: str = "") -> tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    path = os.path.join(out_dir, f"domain_check_{stamp}.csv")
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["checked_at", "case", "host", "quad9", "cloudflare_security", "registered", "age_days",
                    "verdict", "errors"])
        for host, r in results.items():
            w.writerow([r["checked_at"], case, host, r["quad9"], r["cloudflare"], r["registered"],
                        "" if r["age_days"] is None else r["age_days"], domain_summary(r)[0], "; ".join(r["errors"])])
        w.writerow([])
        w.writerow([f"Dork Runner v{__version__} free domain check: Quad9 and Cloudflare security DNS blocklists "
                    f"(domain only, over HTTPS) and RDAP registration dates. Run by: {investigator or '(not recorded)'}. "
                    "'not on blocklists' is not proof a site is safe."])
    hash_path = path[:-4] + ".sha256"
    with open(hash_path, "w", encoding="utf-8") as h:
        h.write(f"{sha256(path)}  {os.path.basename(path)}\n")
    return path, hash_path
