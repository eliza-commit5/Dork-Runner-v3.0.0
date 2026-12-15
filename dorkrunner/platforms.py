"""Platform catalog: which sites get searched, grouped so the investigator can switch groups on or off.

Each category says which subject details it uses:
  name     - the subject's name (plus nicknames when "nicknames everywhere" is on)
  handle   - usernames and email usernames
  phone    - phone numbers
  business - business / employer names
  address  - addresses of interest
  vin      - VINs

Site entries are what goes after `site:` - a domain, or a domain + path to narrow it.
People-search and aggregator sites are LEADS ONLY - never cite them as a source.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    key: str
    label: str
    blurb: str
    sites: tuple[str, ...]
    uses: tuple[str, ...]
    default: bool = True
    exclude_ok: bool = True        # append the subject's exclude words (off for obituaries etc.)
    keywords: tuple[str, ...] = field(default_factory=tuple)  # extra keyword searches (no site:)


CATEGORIES: tuple[Category, ...] = (
    Category("facebook", "Facebook", "Every name and nickname x every city, plus relative pivots.",
             ("facebook.com",), ("name",)),
    Category("social_major", "Major social", "The big profile platforms.",
             ("instagram.com", "tiktok.com", "x.com", "twitter.com", "threads.net", "threads.com",
              "linkedin.com/in", "youtube.com", "snapchat.com", "pinterest.com"),
             ("name", "handle")),
    Category("social_more", "More social & forums", "Smaller networks, forums, blogs, video and audio.",
             ("reddit.com", "tumblr.com", "bsky.app", "truthsocial.com", "mastodon.social", "quora.com",
              "medium.com", "substack.com", "flickr.com", "vimeo.com", "twitch.tv", "soundcloud.com",
              "myspace.com", "t.me", "patreon.com"),
             ("name", "handle"), default=False),
    Category("link_bio", "Link-in-bio pages", "Pages that list all of a person's accounts in one place.",
             ("linktr.ee", "beacons.ai", "about.me", "carrd.co", "bio.link", "lnk.bio"),
             ("name", "handle")),
    Category("payments", "Payment apps", "Public Venmo / Cash App / PayPal.me profiles - strong for associations.",
             ("venmo.com", "cash.app", "paypal.me"), ("name", "handle")),
    Category("fundraising", "Fundraisers", "GoFundMe-type pages - often posted after crashes and injuries.",
             ("gofundme.com", "givesendgo.com", "fundly.com", "givebutter.com"), ("name",)),
    Category("life_events", "Obituaries & weddings", "Obituaries and registries name relatives, dates, and towns.",
             ("legacy.com", "echovita.com", "tributearchive.com", "dignitymemorial.com", "theknot.com",
              "zola.com", "weddingwire.com"), ("name",), exclude_ok=False),
    Category("genealogy", "Genealogy", "Family trees and grave records - relatives and maiden names.",
             ("findagrave.com", "familysearch.org", "ancestry.com", "myheritage.com", "geni.com",
              "wikitree.com", "billiongraves.com"), ("name",), default=False, exclude_ok=False),
    Category("community", "Community & activity", "Neighborhood, hobby, fitness, and event sites.",
             ("nextdoor.com", "meetup.com", "eventbrite.com", "strava.com", "alltrails.com", "goodreads.com",
              "untappd.com", "classmates.com"), ("name", "handle"), default=False),
    Category("courts_news", "Courts & news", "Case-law and docket sites, plus arrest/lawsuit and crash/injury news.",
             ("courtlistener.com", "justia.com", "trellis.law", "unicourt.com", "pacermonitor.com",
              "leagle.com"), ("name",),
             keywords=("(arrested OR charged OR indicted OR lawsuit OR sued OR court)",
                       "(crash OR accident OR wreck OR injured OR collision)")),
    Category("business", "Business & reviews", "Company registries, directories, and review sites.",
             ("opencorporates.com", "bizapedia.com", "bbb.org", "yelp.com", "manta.com", "buzzfile.com",
              "zoominfo.com", "crunchbase.com", "angi.com", "thumbtack.com", "houzz.com", "linkedin.com/company"),
             ("business", "name"),
             keywords=("(owner OR founder OR president OR LLC OR manager OR registered agent)",)),
    Category("documents", "Documents", "PDFs, Word, and Excel files (rosters, minutes, filings).",
             (), ("name", "business"),
             keywords=("(filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx)",)),
    Category("people_search", "People-search (leads only)", "Aggregators. Leads only - never a source.",
             ("whitepages.com", "truepeoplesearch.com", "fastpeoplesearch.com", "spokeo.com", "radaris.com",
              "nuwber.com", "thatsthem.com", "clustrmaps.com", "usphonebook.com", "cyberbackgroundchecks.com",
              "peoplefinders.com", "mylife.com"), ("name", "phone", "address"), default=False),
    Category("marketplaces", "Marketplaces", "Listings often carry phone numbers and usernames.",
             ("craigslist.org", "ebay.com", "etsy.com", "offerup.com", "mercari.com", "poshmark.com",
              "facebook.com/marketplace"), ("handle", "phone"), default=False),
    Category("property", "Property", "Real-estate listings and history for addresses.",
             ("zillow.com", "realtor.com", "redfin.com", "trulia.com", "homes.com"), ("address",)),
    Category("vehicles", "Vehicles", "Auction, salvage, and sale listings for VINs (photos, damage, locations).",
             ("copart.com", "iaai.com", "carfax.com", "cars.com", "autotrader.com", "cargurus.com",
              "ebay.com/motors"), ("vin",)),
    Category("tech_gaming", "Tech & gaming", "Code, gaming, and chess profiles - handles reuse across these.",
             ("github.com", "gitlab.com", "steamcommunity.com", "chess.com", "keybase.io", "replit.com"),
             ("handle", "name"), default=False),
)

BY_KEY = {c.key: c for c in CATEGORIES}
DEFAULT_KEYS = [c.key for c in CATEGORIES if c.default]


def site_clauses(sites, group_size: int) -> list[str]:
    """Split sites into `site:` clauses, OR-joined `group_size` at a time."""
    g = max(1, int(group_size))
    out = []
    for i in range(0, len(sites), g):
        chunk = sites[i:i + g]
        out.append(f"site:{chunk[0]}" if len(chunk) == 1 else "(" + " OR ".join(f"site:{s}" for s in chunk) + ")")
    return out
