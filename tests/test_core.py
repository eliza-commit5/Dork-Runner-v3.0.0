"""Run with:  python -m pytest tests   (or just: python tests/test_core.py)"""

import csv
import hashlib
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dorkrunner.builder import Case, Subject, build_case, phone_formats, state_clause, vin_problem
from dorkrunner.core import RunConfig, load_results_csv, parse_dork_text, run_dorks

SAMPLE = """﻿# test list
@case: 00-000 TEST
@subject: Jane Example
@flag: example, springfield
"Jane Example" Springfield
"Jane Example" profile
@subject: John Other
"John Other"
"""


def fake_search(query, max_results, backend, timelimit, region):
    if "Other" in query:
        return []
    return [{"title": "Jane Example - Springfield", "href": "https://example.com/jane", "body": "profile"},
            {"title": "Unrelated", "href": "https://other.test/x", "body": "nothing"}]


def test_parse():
    case, jobs = parse_dork_text(SAMPLE)
    assert case == "00-000 TEST"
    assert [j.subject for j in jobs] == ["Jane Example", "Jane Example", "John Other"]
    assert jobs[0].flags == ["example", "springfield"] and jobs[2].flags == []


def test_run_outputs_and_hashes():
    with tempfile.TemporaryDirectory() as d:
        out = run_dorks(SAMPLE, RunConfig(out_dir=d, delay=0, jitter=0, investigator="Tester"),
                        search_fn=fake_search)
        rows = list(csv.DictReader(open(out.csv_path, encoding="utf-8-sig")))
        assert len(rows) == 5                      # 2 + 2 + 1 zero-result row
        assert rows[2]["first_seen_row"] == "2"     # repeat URL points back to its first row
        assert rows[-1]["status"] == "no results"
        assert len(out.flagged) == 1
        assert open(out.list_path, encoding="utf-8").read() == SAMPLE.lstrip("﻿")
        summary = open(out.summary_path, encoding="utf-8").read()
        assert "Run by: Tester" in summary and "1 flagged" in summary
        for line in open(out.hash_path, encoding="utf-8").read().splitlines()[1:]:
            digest, name = line.split("  ", 1)
            assert hashlib.sha256(open(os.path.join(d, name), "rb").read()).hexdigest() == digest


def test_errors_are_logged_not_fatal():
    def boom(*a):
        raise RuntimeError("rate limited")
    with tempfile.TemporaryDirectory() as d:
        out = run_dorks(SAMPLE, RunConfig(out_dir=d, delay=0, jitter=0, retries=0), search_fn=boom)
        rows = list(csv.DictReader(open(out.csv_path, encoding="utf-8-sig")))
        assert all(r["status"].startswith("error") for r in rows)


def test_builder():
    assert state_clause("tn") == "(Tennessee OR TN)"
    assert state_clause("Georgia") == "(Georgia OR GA)"
    assert phone_formats("(423) 555-0142")[:2] == ["423-555-0142", "4235550142"]
    assert vin_problem("1HGCM82633A004352") is None
    assert "placeholder" in vin_problem("99999999999999999")
    assert "check digit" in vin_problem("1HGCM82643A004352")
    case = Case("00-000", "Example", "TN", [
        Subject(full_name="Jonathan Quincy Example Jr.", nicknames=["Jon"], cities=["Springfield"],
                handles=["@jqexample"], phones=["423-555-0142"], vins=["1HGCM82633A004352", "UNKNOWN"],
                plates=["UNKNOWN"], exclude=["obituary"]),
        Subject(full_name="Mary Sample"),
    ])
    text, warnings, n = build_case(case)
    assert '"Jonathan Quincy Example Jr."' in text
    assert 'site:facebook.com "Jon Example" Springfield (Tennessee OR TN) -obituary' in text
    assert '"jqexample"' in text and '"4235550142"' in text
    assert '"1HGCM82633A004352" (auction OR salvage OR sale OR listing)' in text
    assert '("Jonathan Example" OR "Jon Example") "Mary Sample" (Tennessee OR TN)' in text
    assert any("placeholder plate" in w for w in warnings)
    assert "@flag: example, springfield, jqexample" in text
    _, jobs = parse_dork_text(text)
    assert len(jobs) == n


def test_csv_formula_injection_and_unsafe_links():
    def evil(*a):
        return [{"title": "=HYPERLINK(\"http://bad\",\"click\")", "href": "https://ok.test/f",
                 "body": "@SUM(1+1)"},
                {"title": "js link", "href": "javascript:alert(1)", "body": "dropped"},
                {"title": "<script>alert(1)</script>", "href": "https://ok.test/a", "body": "fine"}]
    with tempfile.TemporaryDirectory() as d:
        out = run_dorks(SAMPLE, RunConfig(out_dir=d, delay=0, jitter=0), search_fn=evil)
        rows = list(csv.DictReader(open(out.csv_path, encoding="utf-8-sig")))
        assert rows[0]["title"].startswith("'=") and rows[0]["snippet"].startswith("'@")
        reloaded = list(load_results_csv(out.csv_path))
        assert reloaded[0]["title"].startswith("=HYPERLINK")       # app shows the original text
        report = open(out.report_path, encoding="utf-8").read()
        assert 'href="javascript' not in report and "<script>alert" not in report
        assert "Content-Security-Policy" in report
        assert not any("javascript" in r["url"] for r in rows)  # non-web links never reach the record


def test_bad_profile_rejected():
    for bad in ({"subjects": "x"}, {"subjects": [{"cities": "Springfield"}]}, ["not", "a", "dict"]):
        try:
            Case.from_dict(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted bad profile {bad}")


def test_platform_plan():
    from dorkrunner.platforms import CATEGORIES, site_clauses
    subj = Subject(full_name="Jordan Sample", nicknames=["Jordy"], cities=["Springfield"],
                   handles=["jsample_77"], phones=["423-555-0142"], addresses=["123 Elm St"],
                   vins=["1HGCM82633A004352"], businesses=["Sample Towing LLC"])
    core_only = Case("1", "T", "TN", [subj], platforms=[])
    t0, _, n0 = build_case(core_only)
    assert "site:" not in t0 and n0 > 0
    rec = Case("1", "T", "TN", [subj])
    t1, _, n1 = build_case(rec)
    every = Case("1", "T", "TN", [subj], platforms=[c.key for c in CATEGORIES])
    t2, _, n2 = build_case(every)
    single = Case("1", "T", "TN", [subj], platforms=[c.key for c in CATEGORIES], group_size=1)
    t3, _, n3 = build_case(single)
    assert n0 < n1 < n2 < n3
    assert '(site:venmo.com OR site:cash.app OR site:paypal.me) ("jsample_77" OR "$jsample_77")' in t1
    assert "site:legacy.com" in t1 and "-obituary" not in t1.split("site:legacy.com")[1].splitlines()[0]
    assert all(" OR site:" not in line for line in t3.splitlines())  # group_size 1 = one site each
    assert "site:whitepages.com" in t2 and "site:whitepages.com" not in t1  # leads-only group is opt-in
    nick = Case("1", "T", "TN", [subj], nick_all=True)
    assert '("Jordan Sample" OR "Jordy Sample")' in build_case(nick)[0]
    assert site_clauses(["a.com", "b.com", "c.com"], 2) == ["(site:a.com OR site:b.com)", "site:c.com"]
    back = Case.from_dict(every.to_dict())
    assert back.platforms == every.platforms and back.group_size == 3
    assert Case.from_dict({"subjects": [], "platforms": ["facebook", "bogus"]}).platforms == ["facebook"]


def test_cooldown_pauses_and_logs():
    import time as _t
    text = "@case: X\n" + "\n".join(f'"q{i}"' for i in range(5))
    events = []
    with tempfile.TemporaryDirectory() as d:
        t0 = _t.monotonic()
        out = run_dorks(text, RunConfig(out_dir=d, delay=0, jitter=0, cooldown_every=2, cooldown_minutes=0.005),
                        lambda k, e: events.append(k), search_fn=lambda *a: [])
        assert events.count("cooldown") == 2 and _t.monotonic() - t0 >= 0.6
        assert "Cool-down: 0.005 min every 2 searches" in open(out.summary_path, encoding="utf-8").read()


def test_export_csv_and_html():
    from dorkrunner.export import export_rows
    rows = [{"subject": "A", "query": "q", "title": "=cmd()", "url": "javascript:alert(1)", "flag_hits": "a",
             "safety": "no Web Risk match", "status": "ok"},
            {"subject": "A", "query": "q", "title": "<b>ok</b>", "url": "https://ok.test/x", "status": "ok"}]
    with tempfile.TemporaryDirectory() as d:
        c, ch = export_rows(rows, os.path.join(d, "out.csv"), case="X", scope="all results", investigator="T")
        got = list(csv.DictReader(open(c, encoding="utf-8-sig")))
        assert got[0]["title"] == "'=cmd()" and got[0]["safety"] == "no Web Risk match" and len(got) == 2
        assert open(ch).read().split()[0] == hashlib.sha256(open(c, "rb").read()).hexdigest()
        (h,) = export_rows(rows, os.path.join(d, "out.html"), with_hash=False)
        page = open(h, encoding="utf-8").read()
        assert 'href="javascript' not in page and "<b>ok</b>" not in page and 'href="https://ok.test/x"' in page


def test_retries_then_success_and_web_backend():
    from dorkrunner.core import backend_value, WEB_ENGINES
    import dorkrunner.core as core
    assert backend_value("web") == ",".join(WEB_ENGINES) and backend_value("auto") == ",".join(WEB_ENGINES)
    assert "duckduckgo" not in WEB_ENGINES
    assert "wikipedia" not in WEB_ENGINES and "yandex" not in WEB_ENGINES and backend_value("bing") == "bing"
    calls, events = {"n": 0}, []

    def flaky(q, n, b, t, r):
        calls["n"] += 1
        if calls["n"] < 3:
            raise RuntimeError("operation timed out")
        return [{"title": "t", "href": "https://x.test/", "body": ""}]
    old = core.RETRY_WAITS
    core.RETRY_WAITS = (0, 0)
    try:
        with tempfile.TemporaryDirectory() as d:
            out = run_dorks("@case: X\n\"q\"", RunConfig(out_dir=d, delay=0, jitter=0),
                            lambda k, e: events.append(k), search_fn=flaky)
            rows = list(csv.DictReader(open(out.csv_path, encoding="utf-8-sig")))
            assert rows[0]["status"] == "ok" and rows[0]["attempts"] == "3" and events.count("retry") == 2
    finally:
        core.RETRY_WAITS = old


def test_run_saves_nothing_until_exported():
    from dorkrunner.core import write_package
    with tempfile.TemporaryDirectory() as d:
        before = set(os.listdir(d))
        cwd = os.getcwd()
        os.chdir(d)
        try:
            out = run_dorks(SAMPLE, RunConfig(out_dir="", delay=0, jitter=0), search_fn=fake_search)
        finally:
            os.chdir(cwd)
        assert set(os.listdir(d)) == before and not out.saved and len(out.rows) == 5
        dest = os.path.join(d, "Case 00-000", "Dorking")
        written = write_package(out, dest)
        assert len(written) == 5 and out.saved
        for line in open(out.hash_path, encoding="utf-8").read().splitlines()[1:]:
            digest, name = line.split("  ", 1)
            assert hashlib.sha256(open(os.path.join(dest, name), "rb").read()).hexdigest() == digest
        assert open(out.list_path, encoding="utf-8").read() == SAMPLE.lstrip("\ufeff")


def test_unusable_links_discarded():
    from dorkrunner.core import clean_results
    q = 'site:facebook.com "Zi\'yun Gilbert" Chattanooga'
    res = [{"href": "/go/v1/ASWp5v1FJkpxay", "title": "Hamilton County Board of Education"},
           {"href": "https://www.hamiltontn.gov/", "title": "Hamilton County"},
           {"href": "https://www.facebook.com/ziyun.gilbert", "title": "Zi'yun Gilbert"},
           {"href": "https://m.facebook.com/people/x", "title": "x"},
           {"href": "javascript:alert(1)", "title": "bad"}]
    kept, dropped = clean_results(q, res)
    assert [r["href"] for r in kept] == ["https://www.facebook.com/ziyun.gilbert", "https://m.facebook.com/people/x"]
    assert dropped == 3
    kept, _ = clean_results('(site:x.com OR site:twitter.com) "a b"', [{"href": "https://twitter.com/ab"}, {"href": "https://x.com/ab"}, {"href": "https://y.com"}])
    assert len(kept) == 2
    kept, _ = clean_results('site:linkedin.com/in "a b"', [{"href": "https://www.linkedin.com/in/ab"}, {"href": "https://www.linkedin.com/company/q"}])
    assert len(kept) == 1
    kept, _ = clean_results('"a b" -site:facebook.com', [{"href": "https://example.com/p"}])
    assert len(kept) == 1


def test_engine_rotation_skips_failures_and_junk():
    import dorkrunner.core as core
    calls = []
    def fake_engine(engine, query, mx, tl, region):
        calls.append(engine)
        if engine == "bing":
            raise TimeoutError("operation timed out")
        if engine == "brave":
            return [{"href": "/go/v1/abc", "title": "junk"}]
        return [{"href": f"https://{engine}.example/r", "title": engine}]
    real = core._engine_search
    core._engine_search = fake_engine
    try:
        rot = core.EngineRotation(["bing", "brave", "mojeek", "yahoo"])
        r1 = core.default_search('"x"', 10, "web", None, "us-en", rotation=rot)
        assert calls == ["bing", "brave", "mojeek"] and r1[0]["engine"] == "mojeek"
        notes = rot.take_notes()
        assert any("bing failed" in n for n in notes) and any("brave returned 1 unusable" in n for n in notes)
        calls.clear()
        r2 = core.default_search('"x"', 10, "web", None, "us-en", rotation=rot)  # bing resting -> not tried
        assert "bing" not in calls and r2[0]["engine"] in ("mojeek", "yahoo")
        core.default_search('"x"', 10, "web", None, "us-en", rotation=rot)
        calls.clear()
        for _ in range(4):
            core.default_search('"x"', 10, "web", None, "us-en", rotation=rot)
        assert "brave" not in calls  # two junk strikes -> out for the run
        def all_fail(engine, *a):
            raise TimeoutError("timed out")
        core._engine_search = all_fail
        try:
            core.default_search('"x"', 10, "web", None, "us-en", rotation=core.EngineRotation(["bing", "mojeek"]))
            raise AssertionError("should raise")
        except RuntimeError as e:
            assert "all engines failed" in str(e)
    finally:
        core._engine_search = real


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
