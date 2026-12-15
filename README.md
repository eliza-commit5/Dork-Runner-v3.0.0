<p align="center">
  <img src="assets/banner.png" alt="Dork Runner - open-source search sweeps for investigators" width="100%">
</p>

<p align="center">
  <img alt="Version 3.0.0" src="https://img.shields.io/badge/version-3.0.0-1f8a85?style=for-the-badge">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-0c2a2d?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Windows | macOS | Linux" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-14555a?style=for-the-badge">
  <img alt="GUI: Tkinter" src="https://img.shields.io/badge/GUI-Tkinter-14555a?style=for-the-badge">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-8f78d6?style=for-the-badge">
  <img alt="Bandit: no issues" src="https://img.shields.io/badge/bandit-no%20issues-1f8a85?style=for-the-badge">
  <img alt="pip-audit: no known vulnerabilities" src="https://img.shields.io/badge/pip--audit-clean-1f8a85?style=for-the-badge">
</p>

<p align="center">
  <b>Build a case's search list, run it, and walk away with a timestamped, hashed record of every result.</b><br>
  Made by a licensed private investigator for OSINT sweeps on case subjects.
</p>

<p align="center">
  <a href="#-features">Features</a> •
  <a href="#-screenshots">Screenshots</a> •
  <a href="#-quick-start-windows">Quick start</a> •
  <a href="#-how-it-works">How it works</a> •
  <a href="#-dork-file-format">Dork file format</a> •
  <a href="#-outputs">Outputs</a> •
  <a href="#%EF%B8%8F-responsible-use">Responsible use</a> •
  <a href="#-security">Security</a>
</p>

---

## ✨ Features

| | |
|---|---|
| 🧩 **Case Builder** | Enter each subject once (names, nicknames, cities, handles, phones, emails, businesses, addresses, relatives, VINs, plates, case numbers) and get a ready-to-run dork list built from proven templates, plus connection searches between subjects. |
| 🌲 **Platforms** | 17 platform groups and 100+ sites: major and minor social, link-in-bio pages, payment apps, fundraisers, obituaries and weddings, genealogy, courts and news, business registries and reviews, documents, people-search (leads only), marketplaces, property, vehicles, tech and gaming. Tick what you want and see the search count and run time live. |
| 📝 **Dork List editor** | Syntax-highlighted editor with a live search count. Open, tweak, and save `dorks_<case>.txt` files. |
| ▶️ **Live runs** | Progress bar with % done, searches done/total, flagged-so-far, elapsed time and time left, countdowns for the next search and cool-down breaks, a mini progress bar in the header on every tab, and % in the taskbar title. Color-coded log, randomized delay between searches, automatic cool-down breaks on long runs, and a Stop button that still saves everything. |
| 🔎 **Results browser** | Filter, pick a subject, show flagged hits only, hide repeat URLs and zero-result searches, double-click to open, reload any past run, and **Export results…** (rows shown or all, CSV or HTML, saved where you choose, with an optional SHA-256 hash file). |
| 🔐 **Evidence-grade export** | Nothing is saved automatically. When you export, the **run package** holds the exact list that ran, a CSV of every result (zero-result and error rows included), a summary with tool versions and settings, an HTML report, and SHA-256 hashes of all of it - saved to the folder you choose. |
| 🧪 **URL safety checks** | Every result gets offline red flags (http, raw IPs, look-alike punycode domains, link shorteners, direct downloads). **Free domain check** (no key) tests domains against Quad9 and Cloudflare malicious-domain blocklists and flags newly registered domains; optional **Google Web Risk** checks full URLs. Listed sites turn red and ask before opening; export them with your results when you want a record. |
| 🛡️ **Guard rails** | Refuses SSN-shaped values, skips placeholder VINs and plates, checks VIN check digits, and warns before a run gets big enough to be rate-limited. |
| ⌨️ **Command line too** | `python dork_runner.py dorks_<case>.txt` still works for scripted runs. |

## 📸 Screenshots

<table>
  <tr>
    <td width="50%"><img src="assets/screenshot-builder.png" alt="Case Builder"><p align="center"><b>Case Builder</b> - subject profiles in, dork list out</p></td>
    <td width="50%"><img src="assets/screenshot-platforms.png" alt="Platforms"><p align="center"><b>Platforms</b> - pick the sites, see the count</p></td>
  </tr>
  <tr>
    <td colspan="2"><img src="assets/screenshot-dorklist.png" alt="Dork List editor"><p align="center"><b>Dork List</b> - highlighted, counted, editable</p></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/screenshot-run.png" alt="Run tab"><p align="center"><b>Run</b> - live progress, time left, and log</p></td>
    <td width="50%"><img src="assets/screenshot-results.png" alt="Results browser"><p align="center"><b>Results</b> - flagged hits highlighted</p></td>
  </tr>
  <tr>
    <td colspan="2"><img src="assets/screenshot-report.png" alt="HTML report"><p align="center"><b>HTML report</b> - flagged hits first, every URL clickable</p></td>
  </tr>
</table>

<sub>All names and results in the screenshots are fictional demo data.</sub>

## 🚀 Quick start (Windows)

You need **Python 3.11** from [python.org](https://www.python.org/downloads/windows/). In the installer, leave
**"tcl/tk and IDLE"** and **"py launcher"** checked (they're on by default).

1. Download this repo (**Code → Download ZIP**, or the zip on the **Releases** page) and unzip it anywhere you like.
2. Double-click **`Setup.bat`**. It creates a private Python environment in the folder, installs the one
   dependency, checks everything, adds **Dork Runner** shortcuts to your Desktop and Start Menu, and opens the app.
3. From then on, open it from the shortcut (or double-click **`Dork Runner.bat`** in the folder).
   If you move the folder, run `Setup.bat` again to fix the shortcuts.

**No firewall prompt, no listening ports:** hostname lookups go through your computer's own DNS (or DNS over
HTTPS if you choose it on the Run tab), so Windows Firewall never asks to "allow public and private networks."
If it ever does, click **Cancel** - the tool only makes outgoing connections.

If Windows shows *"Windows protected your PC"* the first time, click **More info → Run anyway**, or right-click
the downloaded zip → **Properties → Unblock** before unzipping.

<details>
<summary><b>Manual setup (PowerShell)</b></summary>

Run these one at a time from inside the unzipped folder:

```powershell
py -3.11 -m venv venv
```
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```
```powershell
.\venv\Scripts\Activate.ps1
```
```powershell
python -m pip install --no-cache-dir -r requirements.txt
```
```powershell
python -m dorkrunner
```
</details>

<details>
<summary><b>Uninstall</b></summary>

Double-click **`Uninstall.bat`**. It removes the Desktop and Start Menu shortcuts, the saved settings
(`%USERPROFILE%\.dorkrunner.json`), the `DORKRUNNER_WEBRISK_KEY` variable if you set one, and the `venv` folder,
then offers to delete the Dork Runner folder itself.

- Nothing is written to the registry, Program Files, or AppData, so that's everything.
- Your **Cases folders and run outputs are never touched**. If case files are found inside the tool folder,
  it lists them and won't delete the folder until you move them.
- Python stays installed (other tools may use it).

To do it by hand: delete the two shortcuts, the folder, and `%USERPROFILE%\.dorkrunner.json`.
</details>

<details>
<summary><b>macOS / Linux</b></summary>

```bash
python3 -m venv venv && source venv/bin/activate
python -m pip install -r requirements.txt
python -m dorkrunner
```
On Linux you may need your distro's Tk package (e.g. `sudo apt install python3-tk`).
</details>

## 🧭 How it works

```
 1 Case Builder ─► 2 Platforms ─► 3 Dork List ─► 4 Run ─► 5 Results
 who you're         which sites    review, trim,   live log,   filter, check URLs,
 looking for        to sweep       save            progress    open, export
```

1. **Case Builder** - add each subject. One entry per line in every box. Nicknames, cities, and
   relatives multiply the Facebook searches; unusual relative names make the best pivots.
   **Notes** are saved with the profile but never searched. Save the profile as JSON into the case folder.
2. **Platforms** - tick the platform groups for this case. "Sites per search" sets how many sites are
   OR-ed into one search (1 = most reliable, 3-4 = far fewer searches). The count and run time update live.
   Your choices are saved with the case profile.
3. **Generate** - review the warnings (bad VINs, placeholder plates, list too long), then trim the list.
   Big plans are fine: the Run tab takes a cool-down break every 40 searches (adjustable) to avoid rate limits.
4. **Run** - enter your name for the "Run by" line and start. Results stay in the app; nothing is written to
   disk. If searches start erroring, raise the delay or try another backend.
5. **Results** - start with the flagged hits. A hit is only a lead until you open it, confirm identity
   against hard facts (age, location, relatives), and capture the page with the URL and date visible.
6. **Export** - nothing is saved until you do: the full run package (Run tab or *Export results…*) or just the
   rows you filtered, to wherever you choose. Closing or starting a new run with unexported results warns you first.

## 📄 Dork file format

Plain UTF-8 text, one search per line:

```text
# comment                              ignored
@case: 00-0000 SAMPLE                  case label written on every row
@subject: Jordan Avery Sample          tags the searches below it (resets flags)
@flag: sample, springfield, jsample_77 lowercase keywords that mark a hit for review
site:facebook.com "Jordan Sample" Springfield (Tennessee OR TN)
"jsample_77"
```

See [`examples/dorks_example.txt`](examples/dorks_example.txt) and
[`examples/case_profile_example.json`](examples/case_profile_example.json).

<details>
<summary><b>Platform groups and sites</b></summary>

| Group | Default | Sites | Searched with |
|---|:---:|---|---|
| Facebook | ✅ | facebook.com | every name/nickname × city, relatives |
| Major social | ✅ | instagram, tiktok, x, twitter, threads, linkedin/in, youtube, snapchat, pinterest | name, handles |
| More social & forums | | reddit, tumblr, bsky.app, truthsocial, mastodon.social, quora, medium, substack, flickr, vimeo, twitch, soundcloud, myspace, t.me, patreon | name, handles |
| Link-in-bio pages | ✅ | linktr.ee, beacons.ai, about.me, carrd.co, bio.link, lnk.bio | name, handles |
| Payment apps | ✅ | venmo.com, cash.app, paypal.me | name, handles (and `$cashtags`) |
| Fundraisers | ✅ | gofundme, givesendgo, fundly, givebutter | name |
| Obituaries & weddings | ✅ | legacy, echovita, tributearchive, dignitymemorial, theknot, zola, weddingwire | name (no exclude words) |
| Genealogy | | findagrave, familysearch, ancestry, myheritage, geni, wikitree, billiongraves | name |
| Community & activity | | nextdoor, meetup, eventbrite, strava, alltrails, goodreads, untappd, classmates | name, handles |
| Courts & news | ✅ | courtlistener, justia, trellis.law, unicourt, pacermonitor, leagle + arrest/lawsuit and crash/injury keyword searches | name |
| Business & reviews | ✅ | opencorporates, bizapedia, bbb, yelp, manta, buzzfile, zoominfo, crunchbase, angi, thumbtack, houzz, linkedin/company + owner/LLC keyword search | businesses, name |
| Documents | ✅ | pdf, doc(x), xls(x) file types | name, businesses |
| People-search (leads only) | | whitepages, truepeoplesearch, fastpeoplesearch, spokeo, radaris, nuwber, thatsthem, clustrmaps, usphonebook, cyberbackgroundchecks, peoplefinders, mylife | name, phones, addresses |
| Marketplaces | | craigslist, ebay, etsy, offerup, mercari, poshmark, facebook/marketplace | handles, phones |
| Property | ✅ | zillow, realtor, redfin, trulia, homes.com | addresses |
| Vehicles | ✅ | copart, iaai, carfax, cars.com, autotrader, cargurus, ebay/motors | VINs |
| Tech & gaming | | github, gitlab, steamcommunity, chess.com, keybase, replit | handles, name |

Always on: exact-match searches for the full name, every handle, email, phone (two formats), business,
address, VIN, plate, and case number.
</details>

<details>
<summary><b>Templates the Case Builder uses</b></summary>

| Input | Searches generated |
|---|---|
| Full legal name | `"First Middle Last"` |
| Name × nickname × city | `site:facebook.com "Nick Last" City (State OR ST)` |
| Primary name | Instagram, TikTok, X/Twitter, LinkedIn `site:` searches with the state |
| Handles / email usernames | `"handle"` |
| Emails | `"name@domain.com"` |
| Phones | `"423-555-0100"` and `"4235550100"` |
| Businesses | `"Business" City` and `"First Last" "Business"` |
| Addresses | `"123 Main St" City` |
| Relatives | `site:facebook.com "Relative Name"` |
| VINs (check digit validated) | `"VIN"` and `"VIN" (auction OR salvage OR sale OR listing)` |
| Plates | `"PLATE"` and `"PLATE" (State OR ST)` |
| Case numbers | `"2026-CR-0000"` |
| Exclude words | `-obituary`, `-"Famous Namesake"` added to name searches |
| 2+ subjects | `("A" OR "A nick") "B" (State OR ST)` connection searches |

Flag keywords are built from last names, cities, relative surnames, handles, businesses, and anything you add.
</details>

## 📦 Outputs

Nothing is saved automatically. **Export run package…** (Run tab, or *Export results… → Full run package*) writes
five files with one shared timestamp into the folder you choose:

| File | What it is |
|---|---|
| `dork_list_<stamp>.txt` | The exact searches that ran |
| `dork_results_<stamp>.csv` | Every query and result: rank, title, URL, domain, snippet, flag hits, first-seen row, status |
| `dork_summary_<stamp>.txt` | Case, who ran it, start/finish, tool + library versions, host, settings, per-subject counts, flagged hits |
| `dork_report_<stamp>.html` | Clickable report, flagged hits first |
| `dork_hashes_<stamp>.txt` | SHA-256 of the four files above |

Keep all five together and unaltered in the case folder. (The command line writes the same package to
`--out-dir` when the run ends.) To check integrity later:
```powershell
Get-FileHash .\dork_results_<stamp>.csv -Algorithm SHA256
```

## 🧪 URL safety checks

**Offline red flags** show in the Safety column automatically. Nothing is sent anywhere.

**Free domain check** (Results tab, no key or account) checks each result's *domain* against two free
malicious-domain blocklists - [Quad9](https://quad9.net/faq/) (nonprofit) and Cloudflare's malware-blocking
resolver - and looks up the domain's registration date over public RDAP so brand-new domains stand out.
Only domain names are sent (never full links), over HTTPS. Results go in the Safety column only - nothing is
written to disk; use **Export results…** to keep them (the export includes the Safety column).

Both checks run on **all rows shown** by default (switch the scope to *Flagged hits* to check fewer).

**Google Web Risk** (optional, *Google Web Risk…*, needs a free Google Cloud API key) checks full URLs
against Google's lists of malware, phishing, and unwanted-software pages.

- Why Web Risk: Google's free Safe Browsing API is licensed for [non-commercial use only](https://developers.google.com/safe-browsing/v4/usage-limits),
  and the VirusTotal public API [can't be used in commercial products or business workflows](https://docs.virustotal.com/reference/public-vs-premium-api).
  Web Risk is Google's commercial service, and its Lookup API is [free up to 100,000 calls a month](https://cloud.google.com/web-risk/pricing).
- Setup: in Google Cloud, create a project, enable the **Web Risk API**, and create an **API key**.
  Restrict the key to the Web Risk API only. Google Cloud may ask for a billing account even inside the free tier.
- The key is asked for once per session and kept in memory only. To skip the prompt, set the
  `DORKRUNNER_WEBRISK_KEY` environment variable.
- Results appear in the Safety column only; nothing is written to disk unless you export.
- **Google receives every URL you check.** Nothing else from the case is sent.
- **"No match" isn't a clean bill of health.** Lists lag behind new threats. Open unknown pages in an isolated VM either way.

## ⌨️ Command line

```powershell
python dork_runner.py dorks_00-0000.txt --out-dir "..\Cases\00-0000\Dorking" --investigator "Your Name"
```

| Option | Default | Meaning |
|---|---|---|
| `--max` | 15 | Max results per search |
| `--delay` | 6 | Base seconds between searches (plus up to 3 s random) |
| `--backend` | web | `web` (rotates Bing, Brave, Mojeek, Yahoo, Google, Startpage - one per search, failing engines skipped), or one of those by name |
| `--retries` | 2 | Extra attempts after a search errors (timeouts, temporary blocks), with a pause between |
| `--timelimit` | none | `d`, `w`, `m`, `y` - past day/week/month/year |
| `--out-dir` | current folder | Where the five output files go |
| `--investigator` | blank | Name recorded as "Run by" |
| `--cooldown-every` | 40 | Take a break after this many searches (0 = never) |
| `--cooldown-min` | 5 | Length of that break, in minutes |
| `--dns` | system | `system` (your computer's DNS), or `cloudflare` / `google` (DNS over HTTPS) |

Ctrl+C stops after the current search and still writes the summary, report, and hashes.

## ⚖️ Responsible use

- **Every result is a lead, not evidence.** Search-engine snippets change and people-search aggregators are not sources. Verify and capture before anything goes in a report.
- **Look, don't touch.** No follows, friend requests, likes, or messages from the tool's results, and no contact with represented parties.
- **Never search protected identifiers.** SSNs, driver's license numbers, and account numbers are not on the public web, and sending them to search engines exposes protected data. The Case Builder blocks SSN-shaped values.
- **Follow the law where you work** - licensing rules, privacy laws, and each site's terms. This tool only runs public web searches; it does not log in anywhere or scrape behind a login.
- **Your queries go to third-party search engines**, and URL checks go to Google. Run from a network you're allowed to use for case work.
- Keep case material out of this repo. The `.gitignore` already excludes run outputs, case profiles, and `dorks_*.txt` files.

## 🔒 Security

Search results are treated as untrusted input: the CSV is protected against Excel formula injection,
the HTML report is escaped and script-blocked, only `http(s)` links are ever opened, the Web Risk key
is never written to disk or shown in errors, and the single dependency is pinned and audited. Details and how to re-check it yourself: [SECURITY.md](SECURITY.md).

## 🗂️ Project layout

```
dork-runner/
├── Setup.bat                one-click install + shortcuts (Windows)
├── Uninstall.bat            one-click uninstall (Windows)
├── Dork Runner.bat          double-click launcher (Windows)
├── dork_runner.py           command-line entry point
├── dorkrunner/
│   ├── gui.py               desktop app
│   ├── core.py              search engine, CSV/summary/report/hash writers
│   ├── builder.py           subject profiles → dork list
│   ├── platforms.py         platform groups and their sites
│   ├── urlcheck.py          offline red flags + Google Web Risk lookups
│   ├── cli.py               command-line mode
│   └── assets/              app icon
├── SECURITY.md              threat model and how to re-check it
├── examples/                fictional dork list + case profile
├── tests/                   python -m pytest tests
└── assets/                  README banner and screenshots
```

## 🛣️ Roadmap

- [ ] Per-result "verified / ruled out" marking saved alongside the CSV
- [ ] Export flagged hits straight into a findings table
- [ ] Optional Maigret hand-off for usernames
- [ ] Web Risk results in the HTML report

## 🙏 Credits

Search is powered by [ddgs](https://pypi.org/project/ddgs/) (MIT), a metasearch library. Results differ from a manual Google search, and not every backend honors `OR` and parentheses, so spot-check key searches by hand.

## 📜 License

[MIT](LICENSE). Provided as-is, without warranty. You are responsible for how you use it.
