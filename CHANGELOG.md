# Changelog

## 3.0.0 - 2026-12-14
Dork Runner becomes a desktop app.

- **Desktop GUI** (Tkinter, no extra installs): Case Builder, Dork List editor, Run, and Results tabs.
- **Forest header**: the app's header matches the README banner - teal forest skyline, logo, feature chips,
  lavender case badge, and an inline run-progress bar.
- **Teal theme** (60-30-10): cool charcoal neutrals, teal for structure, soft lavender for flagged hits and headings,
  sea-foam for success, cream text, and red only for the Stop button and Google Web Risk malware matches.
  Opens maximized on Windows so display scaling can't push controls off-screen. The HTML report uses a
  light version of the palette so it prints cleanly.
- **Keyboard**: Tab / Shift+Tab move between the Case Builder boxes.
- **Step-by-step flow**: each tab's next step sits bottom-right - Next: Platforms → Generate dork list →
  Next: Run → Start run / Next: Results.
- **Case Builder** turns subject profiles (names, nicknames, cities, handles, phones, emails,
  businesses, addresses, relatives, VINs, plates, case numbers) into a dork list using the
  standard templates. Saves and reopens case profiles as JSON.
- **Platforms tab**: 17 platform groups / 100+ sites with per-case checkboxes, adjustable sites-per-search
  OR grouping, optional nickname variants everywhere, and a live search count and time estimate.
  Choices are saved in the case profile.
- **Run progress**: % done, searches done/total, flagged hits so far, elapsed and estimated time left,
  live countdowns for the next search and cool-down breaks, a header progress bar visible from every
  tab, and the % in the window title / taskbar.
- **Fewer search errors**: default backend `web` queries the general web engines only (skips Wikipedia,
  Grokipedia and Russia-run Yandex, which ddgs's `auto` includes), 20 s timeout per engine, and automatic
  retries (2 by default, 8 s then 20 s apart) logged in the run log and a new `attempts` CSV column.
- **Cool-down breaks**: long runs pause (default 5 min every 40 searches) to avoid rate limits; recorded
  in the summary. CLI: `--cooldown-every`, `--cooldown-min`.
- **Safety checks**: refuses SSN-shaped values, skips placeholder VINs/plates, validates VIN
  check digits, warns past ~40 searches.
- **Editor** with syntax highlighting and a live search count.
- **Live run view**: progress bar, color-coded log, Stop button that still writes every output.
- **Export results…** (Results tab): only when you click it; choose rows shown or all results, CSV or HTML,
  the save location, and an optional `.sha256` hash file. Includes the Safety column.
- **Results browser**: Domain and URL columns, zero-result searches hidden by default (still logged in the CSV and report; toggle
  remembered) (scroll sideways for more), filter, subject picker, flagged-only, hide repeats, double-click to open,
  reload any past `dork_results_*.csv`.
- **Faster, fewer errors**: the `web` backend now uses one engine per search, rotating through Bing, Brave,
  Mojeek, Yahoo, Google and Startpage. An engine that errors sits out for 3 minutes and the search moves to the next
  engine straight away. DuckDuckGo is no longer used. Each result records which engine found it (`engine` column).
- **Only usable links**: results that aren't real http(s) links, and results off the site named in a `site:`
  search, are discarded (counted in the summary). An engine that keeps returning broken links is dropped for the run.
- **Taskbar icon**: Windows shows the Dork Runner logo instead of Python's.
- **Nothing saved automatically**: runs stay in memory; **Export run package…** writes the list, results CSV,
  summary, HTML report and SHA-256 hashes to a folder you choose (new: `dork_list_<stamp>.txt` and
  `dork_report_<stamp>.html`). Unexported results trigger a warning before closing or starting a new run.
  The command line still writes the package to `--out-dir`.
- Summary now records tool + library versions, host, backend, region, time limit, delay, and
  who ran it.
- **Free domain check** (no key): Quad9 and Cloudflare malicious-domain blocklists plus RDAP domain age;
  only domain names are sent; shown in the Safety column (not written to disk - export to keep).
- **URL safety checks**: offline red flags on every result (http, raw IP, punycode, shorteners,
  unusual ports, user@ tricks, direct downloads) plus a one-click Google Web Risk lookup for flagged
  hits or all shown rows (all rows by default). Results stay in the app unless exported. Listed pages turn red and
  ask before opening. The API key is kept in memory or an env var only.
- **Security hardening**: CSV formula-injection protection, HTML report escaping plus a
  script-blocking Content-Security-Policy, only http(s) links opened or linked, case profiles
  type-checked on load, `ddgs` pinned to an audited version. Bandit and pip-audit clean. See SECURITY.md.
- **No Windows Firewall prompt / no listening ports**: the search library's built-in DNS resolver opened a
  UDP socket in-process that made Windows Firewall ask to allow inbound access. Lookups now go through the
  operating system's DNS by default (Cloudflare or Google DNS over HTTPS selectable on the Run tab /
  `--dns`); the built-in resolver is never used. The DNS method is recorded in each run summary.
- **One-click setup**: `Setup.bat` builds the venv, installs requirements, checks Tk, adds Desktop and
  Start Menu shortcuts, and opens the app; `Dork Runner.bat` runs setup automatically on first use.
- **One-click uninstall**: `Uninstall.bat` removes shortcuts, settings, the saved key variable, and the venv,
  then offers to delete the folder (refuses if case files are inside it).
- Command line kept: `python dork_runner.py dorks_<case>.txt` (new `--timelimit`, `--investigator`).

## 2.0
- Single-file command-line script: dork file in, CSV + summary + SHA-256 hashes out.
