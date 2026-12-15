"""Run with:  python -m pytest tests   (or: python tests/test_urlcheck.py)"""

import io
import json
import os
import sys
import tempfile
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dorkrunner import urlcheck
from dorkrunner.urlcheck import WebRiskError, check_urls, local_checks, webrisk_lookup, write_check_log


def test_local_checks():
    assert local_checks("https://www.facebook.com/someone") == []
    assert "not encrypted (http)" in local_checks("http://example.test/")
    assert any("raw IP" in n for n in local_checks("https://203.0.113.9/login"))
    assert any("punycode" in n for n in local_checks("https://xn--fcebook-8va.com/"))
    assert any("shortener" in n for n in local_checks("https://bit.ly/abc"))
    assert any("download" in n for n in local_checks("https://example.test/file.EXE"))
    assert any("port" in n for n in local_checks("https://example.test:8443/"))
    assert any("user@" in n for n in local_checks("https://facebook.com@evil.test/"))
    assert local_checks("javascript:alert(1)") == ["not an http(s) link"]


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_lookup_parses_and_hides_key():
    seen = {}

    def ok(req, timeout, context):
        seen["url"] = req.full_url
        return FakeResp(json.dumps({"threat": {"threatTypes": ["MALWARE"]}}).encode())
    orig = urlcheck.urllib.request.urlopen
    try:
        urlcheck.urllib.request.urlopen = ok
        assert webrisk_lookup("http://bad.test/x", "SECRETKEY123") == ["MALWARE"]
        assert seen["url"].startswith("https://webrisk.googleapis.com/v1/uris:search?")
        assert "threatTypes=SOCIAL_ENGINEERING" in seen["url"]
        urlcheck.urllib.request.urlopen = lambda req, timeout, context: FakeResp(b"{}")
        assert webrisk_lookup("https://fine.test/", "SECRETKEY123") == []

        def denied(req, timeout, context):
            raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {},
                                         io.BytesIO(b'{"error":{"message":"key SECRETKEY123 invalid"}}'))
        urlcheck.urllib.request.urlopen = denied
        try:
            webrisk_lookup("https://fine.test/", "SECRETKEY123")
            raise AssertionError("expected WebRiskError")
        except WebRiskError as e:
            assert "SECRETKEY123" not in str(e) and "403" in str(e)
    finally:
        urlcheck.urllib.request.urlopen = orig


def test_check_urls_dedupes_and_stops_on_repeated_errors():
    calls = []

    def fake(u, k):
        calls.append(u)
        return ["SOCIAL_ENGINEERING"] if "bad" in u else []
    res = check_urls(["https://a.test", "https://a.test", "javascript:x", "https://bad.test"], "k",
                     lookup=fake, pause=0)
    assert calls == ["https://a.test", "https://bad.test"]
    assert res["https://bad.test"]["threats"] == ["SOCIAL_ENGINEERING"]

    def broken(u, k):
        raise WebRiskError("HTTP 403: denied")
    res = check_urls([f"https://{i}.test" for i in range(10)], "k", lookup=broken, pause=0)
    assert len(res) == 3


def test_check_log_written_and_hashed():
    import hashlib
    with tempfile.TemporaryDirectory() as d:
        res = {"https://bad.test": {"threats": ["MALWARE"], "error": "", "checked_at": "2026-12-14T13:00:00"}}
        path, hpath = write_check_log(d, "00-0000 TEST", res, "Tester")
        body = open(path, encoding="utf-8-sig").read()
        assert "MATCH" in body and "MALWARE" in body and "Tester" in body
        digest = open(hpath).read().split()[0]
        assert hashlib.sha256(open(path, "rb").read()).hexdigest() == digest


def test_dns_over_https_reaches_search_client():
    import primp
    import ddgs.http_client as hc
    from dorkrunner import core
    seen, real = [], primp.Client

    def rec(*a, **kw):
        seen.append(kw.get("dns_resolver"))
        return real(*a, **kw)
    primp.Client = rec
    try:
        for choice in core.DNS_CHOICES:
            core.set_dns(choice)
            core._install_dns()
            hc.HttpClient()
    finally:
        primp.Client = real
        core.set_dns(core.DNS_DEFAULT)
    assert seen == ["system", "doh://cloudflare-dns.com/dns-query", "doh://dns.google/dns-query"]
    for value in seen:  # primp must accept every value we hand it
        real(dns_resolver=value)


def test_free_domain_checks():
    import struct
    from datetime import date, timedelta
    from dorkrunner.urlcheck import (check_domains, domain_summary, parse_dns_header, dns_query_packet,
                                     registrable_domain, write_domain_log)
    assert registrable_domain("www.news.bbc.co.uk") == "bbc.co.uk" and registrable_domain("m.facebook.com") == "facebook.com"
    assert parse_dns_header(dns_query_packet("example.com"))[0] == 0

    def dns_resp(rcode, ns):
        return struct.pack(">HHHHHH", 0, 0x8180 | rcode, 1, 0, ns, 0)
    recent = (date.today() - timedelta(days=5)).isoformat()

    def fake_get(url, headers=None, timeout=10):
        if "quad9" in url:
            if "bad" in url or "YmFk" in url:
                return dns_resp(3, 0)                 # blocked: NXDOMAIN, no authority
            return dns_resp(3, 1) if "gone" in url else dns_resp(0, 0)
        if "cloudflare" in url:
            ip = "0.0.0.0" if "bad" in url else "93.184.216.34"
            return json.dumps({"Status": 0, "Answer": [{"type": 1, "data": ip}]}).encode()
        if "rdap" in url:
            reg = recent if "fresh" in url else "2001-01-01"
            return json.dumps({"events": [{"eventAction": "registration", "eventDate": reg + "T00:00:00Z"}]}).encode()
        raise AssertionError(url)
    res = check_domains(["https://bad.test/x", "https://fresh.test/a", "https://ok.test/", "https://ok.test/2",
                         "javascript:x"], get=fake_get, pause=0)
    assert list(res) == ["bad.test", "fresh.test", "ok.test"]
    assert res["bad.test"]["blocked"] and domain_summary(res["bad.test"])[1]
    assert "new domain (5 days old)" in domain_summary(res["fresh.test"])[0]
    assert domain_summary(res["ok.test"]) == ("✓ not on blocklists", False)
    with tempfile.TemporaryDirectory() as d:
        path, hp = write_domain_log(d, "X", res, "Tester")
        assert "blocked as malicious" in open(path, encoding="utf-8-sig").read()


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
