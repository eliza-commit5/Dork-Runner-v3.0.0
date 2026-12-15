# Security

## Reporting a problem
Please open a GitHub issue that describes the problem **without** exploit details or any case data,
and ask for a private channel. Don't post real subject information in issues.

## Threat model
Dork Runner sends search queries to public search engines and saves what comes back. The text that
comes back (titles, snippets, URLs) is **untrusted**: anyone can put anything in a web page title.

| Risk | How it's handled |
|---|---|
| CSV/formula injection: a result title like `=HYPERLINK(...)` runs as a formula when the CSV opens in Excel | Web-sourced CSV cells starting with `=` `+` `-` `@` (and tab/CR, full-width forms) get a leading `'` so Excel shows them as text. The summary notes this; the app and HTML report show the original text. |
| HTML/script injection in the report | All text is HTML-escaped. Only `http`/`https` URLs become links (`javascript:`, `data:`, `file:` are shown as plain text). The report carries a Content-Security-Policy that blocks all scripts, plus `noopener`/`no-referrer` on links. |
| Opening malicious links | The app opens only `http`/`https` URLs, only when you double-click or press Open. Nothing is fetched automatically. |
| Malformed case profiles | Profiles are plain JSON (no code execution); fields are type-checked and length-capped on load. |
| Dependency vulnerabilities | One dependency, `ddgs`, pinned to an exact version in `requirements.txt`. Checked with `pip-audit` (no known vulnerabilities in ddgs 9.16.1 or its dependencies at release). |
| URL checks | Offline red flags never leave the computer. Web Risk lookups send each checked URL (and only that) to Google over HTTPS. The API key lives in memory or an environment variable, is never written to settings or logs, and is masked in error messages. Checks stop after 3 failures in a row so a bad key isn't hammered. Restrict the key to the Web Risk API in Google Cloud. |
| Free domain check | Sends only hostnames (no paths or query strings) over HTTPS to Quad9, Cloudflare's security resolver, and rdap.org. Responses are parsed as data only; failures are recorded, never fatal. |
| Opening listed pages | A page Google Web Risk lists, or a direct file download, asks for confirmation before opening. |
| Windows Firewall prompts / listening sockets | The search library's HTTP engine (primp) has a built-in DNS resolver that sends UDP lookups from a randomly bound port, which makes Windows Firewall ask to allow inbound access. Dork Runner never uses that built-in resolver: by default it hands lookups to the operating system's own DNS (on Windows, the DNS Client service), so the Python process opens no socket of its own. Cloudflare or Google DNS over HTTPS (`doh://`) can be chosen instead; both are outgoing HTTPS only. The DNS choice is recorded in each run summary. |
| Protected identifiers sent to search engines | The Case Builder refuses SSN-shaped values; the editor highlights them in red. |

## What it does not protect against
- **Your search queries go to third parties.** Subject names, phones, and emails in your dork list are
  sent to the search engines you pick (`auto` may use several). Run from a network you're allowed to use
  for case work, not an employer's network.
- **If you pick DNS over HTTPS, the search engines' hostnames (not your queries) go to Cloudflare or Google.**
  The default, System DNS, uses whatever DNS your computer already uses.
- **URL checks reveal case-related URLs to Google.** Check only what you need (flagged hits by default).
- **A Web Risk "no match" isn't proof a page is safe.** New or targeted malicious pages often aren't listed yet.
- **The hash file proves files haven't changed since the run, not who made them.** Anyone with the folder
  could edit a file and re-hash it. For stronger integrity, also record the hashes somewhere separate at
  run time (case log, email to yourself, evidence system).
- Search results themselves can be wrong, stale, or planted. Verify before relying on anything.

## Checking it yourself
With the venv active:
```powershell
python -m pip install --no-cache-dir pip-audit bandit
```
```powershell
pip-audit -r requirements.txt
```
```powershell
bandit -r dorkrunner
```
Bandit lines marked `# nosec` were reviewed: the random delay is pacing, not security, and the
"open folder" calls pass a checked local path as a list argument (no shell).
