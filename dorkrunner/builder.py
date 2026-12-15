"""Turn subject profiles into a dork list (the same templates used by hand on cases)."""

from __future__ import annotations

import itertools
import re
from dataclasses import asdict, dataclass, field
from datetime import date

from .platforms import BY_KEY, CATEGORIES, DEFAULT_KEYS, site_clauses

KNOWN_KEYS = set(BY_KEY)

US_STATES = {
    "AL": "Alabama", "AK": "Alaska", "AZ": "Arizona", "AR": "Arkansas", "CA": "California",
    "CO": "Colorado", "CT": "Connecticut", "DE": "Delaware", "DC": "District of Columbia",
    "FL": "Florida", "GA": "Georgia", "HI": "Hawaii", "ID": "Idaho", "IL": "Illinois",
    "IN": "Indiana", "IA": "Iowa", "KS": "Kansas", "KY": "Kentucky", "LA": "Louisiana",
    "ME": "Maine", "MD": "Maryland", "MA": "Massachusetts", "MI": "Michigan", "MN": "Minnesota",
    "MS": "Mississippi", "MO": "Missouri", "MT": "Montana", "NE": "Nebraska", "NV": "Nevada",
    "NH": "New Hampshire", "NJ": "New Jersey", "NM": "New Mexico", "NY": "New York",
    "NC": "North Carolina", "ND": "North Dakota", "OH": "Ohio", "OK": "Oklahoma", "OR": "Oregon",
    "PA": "Pennsylvania", "RI": "Rhode Island", "SC": "South Carolina", "SD": "South Dakota",
    "TN": "Tennessee", "TX": "Texas", "UT": "Utah", "VT": "Vermont", "VA": "Virginia",
    "WA": "Washington", "WV": "West Virginia", "WI": "Wisconsin", "WY": "Wyoming",
}
SUFFIXES = {"jr", "jr.", "sr", "sr.", "ii", "iii", "iv"}
PLACEHOLDER_PLATES = {"UNKNOWN", "UNK", "NONE", "NA", "N/A", "TEMP"}


@dataclass
class Subject:
    full_name: str = ""
    nicknames: list[str] = field(default_factory=list)
    cities: list[str] = field(default_factory=list)
    handles: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    businesses: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    relatives: list[str] = field(default_factory=list)
    vins: list[str] = field(default_factory=list)
    plates: list[str] = field(default_factory=list)
    case_numbers: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)   # e.g. obituary, a famous namesake
    extra_flags: list[str] = field(default_factory=list)
    notes: str = ""                                     # never used in queries

    @classmethod
    def from_dict(cls, d: dict) -> "Subject":
        """Build from a saved profile, keeping only known fields with the right types."""
        if not isinstance(d, dict):
            raise ValueError("each subject must be an object")
        out = cls()
        for k in cls.__dataclass_fields__:
            v = d.get(k)
            if v is None:
                continue
            if k in ("full_name", "notes"):
                setattr(out, k, str(v)[:2000])
            elif isinstance(v, list):
                setattr(out, k, [str(x)[:500] for x in v if isinstance(x, (str, int, float))][:200])
            else:
                raise ValueError(f"'{k}' must be a list")
        return out

    def to_dict(self) -> dict:
        return asdict(self)

    # name parts -------------------------------------------------------------
    def _parts(self):
        toks = [t for t in self.full_name.split() if t.lower() not in SUFFIXES]
        return toks

    @property
    def first(self) -> str:
        p = self._parts()
        return p[0] if p else ""

    @property
    def last(self) -> str:
        p = self._parts()
        return p[-1] if len(p) > 1 else ""

    @property
    def first_last(self) -> str:
        return f"{self.first} {self.last}".strip()


@dataclass
class Case:
    case_number: str = ""
    caption: str = ""
    state: str = "TN"
    subjects: list[Subject] = field(default_factory=list)
    connection_dorks: bool = True
    platforms: list[str] = field(default_factory=lambda: list(DEFAULT_KEYS))
    group_size: int = 3          # sites OR-ed together per search (1 = one site per search)
    nick_all: bool = False       # use every nickname (OR-ed) on all platforms, not just Facebook

    def to_dict(self) -> dict:
        return {"case_number": self.case_number, "caption": self.caption, "state": self.state,
                "connection_dorks": self.connection_dorks, "platforms": list(self.platforms),
                "group_size": self.group_size, "nick_all": self.nick_all,
                "subjects": [s.to_dict() for s in self.subjects]}

    @classmethod
    def from_dict(cls, d: dict) -> "Case":
        if not isinstance(d, dict) or not isinstance(d.get("subjects", []), list):
            raise ValueError("not a Dork Runner case profile")
        plats = d.get("platforms", DEFAULT_KEYS)
        if not isinstance(plats, list):
            raise ValueError("'platforms' must be a list")
        try:
            group = min(6, max(1, int(d.get("group_size", 3))))
        except (TypeError, ValueError):
            raise ValueError("'group_size' must be a number") from None
        return cls(str(d.get("case_number", ""))[:200], str(d.get("caption", ""))[:200],
                   str(d.get("state", "TN"))[:40], [Subject.from_dict(s) for s in d.get("subjects", [])],
                   bool(d.get("connection_dorks", True)),
                   [p for p in plats if isinstance(p, str) and p in KNOWN_KEYS], group, bool(d.get("nick_all", False)))


# --------------------------------------------------------------------------- helpers
def state_clause(state: str) -> str:
    s = state.strip()
    if not s:
        return ""
    if s.upper() in US_STATES:
        return f"({US_STATES[s.upper()]} OR {s.upper()})"
    for abbr, name in US_STATES.items():
        if name.lower() == s.lower():
            return f"({name} OR {abbr})"
    return s


def phone_formats(raw: str) -> list[str]:
    d = re.sub(r"\D", "", raw)
    if len(d) == 11 and d.startswith("1"):
        d = d[1:]
    if len(d) != 10:
        return [raw.strip()] if raw.strip() else []
    return [f"{d[:3]}-{d[3:6]}-{d[6:]}", d, f"({d[:3]}) {d[3:6]}-{d[6:]}"]


_VIN_MAP = {**{str(i): i for i in range(10)},
            **dict(zip("ABCDEFGH", range(1, 9))), **dict(zip("JKLMN", range(1, 6))), "P": 7, "R": 9,
            **dict(zip("STUVWXYZ", range(2, 10)))}
_VIN_WEIGHTS = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]


def vin_problem(vin: str) -> str | None:
    """Return why a VIN should not be searched, or None if it passes the check digit."""
    v = vin.strip().upper()
    if len(v) != 17:
        return f"{v}: VIN must be 17 characters (has {len(v)})"
    if set(v) <= {"9"} or set(v) <= {"0"}:
        return f"{v}: placeholder VIN"
    if any(c not in _VIN_MAP for c in v):
        return f"{v}: VINs cannot contain I, O, or Q"
    total = sum(_VIN_MAP[c] * w for c, w in zip(v, _VIN_WEIGHTS))
    check = "X" if total % 11 == 10 else str(total % 11)
    if v[8] != check:
        return f"{v}: check digit is {v[8]}, expected {check} (North American VINs) - verify the VIN"
    return None


def q(s: str) -> str:
    return f'"{s.strip()}"'


def _dedupe(seq):
    seen, out = set(), []
    for x in seq:
        k = x.strip()
        if k and k.lower() not in seen:
            seen.add(k.lower())
            out.append(k)
    return out


# --------------------------------------------------------------------------- build
def build_subject(s: Subject, state: str, platforms=None, group_size: int = 3,
                  nick_all: bool = False) -> tuple[list[str], list[str], list[str]]:
    """Return (flags, queries, warnings) for one subject.

    platforms: category keys to include (default: the recommended set). The core searches
    (exact name, handles, emails, phones, addresses, VINs, plates, case numbers) always run.
    """
    on = set(DEFAULT_KEYS if platforms is None else platforms)
    st = state_clause(state)
    tail = (" " + st) if st else ""
    excl = "".join(f' -"{x}"' if " " in x else f" -{x}" for x in _dedupe(s.exclude))
    warn: list[str] = []
    qs: list[str] = []

    names = [n for n in _dedupe([s.first_last] + [f"{n} {s.last}".strip() for n in s.nicknames]) if n]
    cities = _dedupe(s.cities) or [""]
    city0 = cities[0]
    if nick_all and len(names) > 1:
        name_term = "(" + " OR ".join(q(n) for n in names) + ")"
    else:
        name_term = q(s.first_last) if s.first_last else ""
    handles = [h.lstrip("@") for h in _dedupe(s.handles + [e.split("@")[0] for e in s.emails if "@" in e])]
    handles = [h for h in handles if h]
    phones = [f for p in _dedupe(s.phones) for f in phone_formats(p)[:1]]

    # ---- core searches (always) ----
    if s.full_name.strip() and s.full_name.strip().lower() != s.first_last.lower():
        qs.append(q(s.full_name) + excl)
    for h in handles:
        qs.append(q(h))
    for e in _dedupe(s.emails):
        qs.append(q(e))
    for p in _dedupe(s.phones):
        qs += [q(f) for f in phone_formats(p)[:2]]
    for b in _dedupe(s.businesses):
        qs.append(f"{q(b)}{' ' + city0 if city0 else ''}")
        if s.first_last:
            qs.append(f"{q(s.first_last)} {q(b)}")
    for a in _dedupe(s.addresses):
        qs.append(f"{q(a)}{' ' + city0 if city0 else ''}")
    good_vins = []
    for v in _dedupe(s.vins):
        problem = vin_problem(v)
        if problem and "check digit" not in problem:
            warn.append(f"{s.full_name}: skipped VIN {problem}")
            continue
        if problem:  # could be a non-North-American VIN, so search it but say so
            warn.append(f"{s.full_name}: VIN {problem}")
        vv = v.strip().upper()
        good_vins.append(vv)
        qs += [q(vv), f"{q(vv)} (auction OR salvage OR sale OR listing)"]
    for pl in _dedupe(s.plates):
        pp = pl.strip().upper()
        if pp in PLACEHOLDER_PLATES:
            warn.append(f"{s.full_name}: skipped placeholder plate {pp}")
            continue
        qs += [q(pp)] + ([f"{q(pp)} {st}"] if st else [])
    for cn in _dedupe(s.case_numbers):
        qs.append(q(cn))

    # ---- platform categories ----
    for cat in CATEGORIES:
        if cat.key not in on:
            continue
        x = excl if cat.exclude_ok else ""
        if cat.key == "facebook":
            for n in names:
                for c in cities:
                    qs.append(f"site:facebook.com {q(n)}{' ' + c if c else ''}{tail}{excl}")
            for r in _dedupe(s.relatives):
                qs.append(f"site:facebook.com {q(r)}")
            continue
        clauses = site_clauses(cat.sites, group_size)
        if "name" in cat.uses and name_term:
            if cat.key != "business":  # business directories get business names, not the person
                for c in clauses:
                    qs.append(f"{c} {name_term}{tail}{x}")
            for kw in cat.keywords:
                qs.append(f"{name_term} {kw}{tail}{x if cat.key != 'business' else ''}")
        if "handle" in cat.uses and handles:
            terms = [q(h) for h in handles]
            if cat.key == "payments":
                terms += [q("$" + h) for h in handles]
            term = terms[0] if len(terms) == 1 else "(" + " OR ".join(terms) + ")"
            for c in clauses:
                qs.append(f"{c} {term}")
        if "phone" in cat.uses and phones:
            term = q(phones[0]) if len(phones) == 1 else "(" + " OR ".join(q(p) for p in phones) + ")"
            for c in clauses:
                qs.append(f"{c} {term}")
        if "business" in cat.uses:
            for b in _dedupe(s.businesses):
                if cat.key == "documents":
                    qs.append(f"{q(b)} {cat.keywords[0]}")
                else:
                    for c in clauses:
                        qs.append(f"{c} {q(b)}")
        if "address" in cat.uses:
            for a in _dedupe(s.addresses):
                for c in clauses:
                    qs.append(f"{c} {q(a)}")
        if "vin" in cat.uses:
            for vv in good_vins:
                for c in clauses:
                    qs.append(f"{c} {q(vv)}")

    flags = _dedupe([s.last.lower()] + [c.lower() for c in s.cities] +
                    [r.split()[-1].lower() for r in s.relatives if r.split()] +
                    [h.lower() for h in handles] +
                    [b.lower() for b in s.businesses] + [f.lower() for f in s.extra_flags])
    return flags, _dedupe(qs), warn


def connection_queries(subjects: list[Subject], state: str) -> list[str]:
    st = state_clause(state)
    out = []
    for a, b in itertools.combinations([s for s in subjects if s.first_last], 2):
        a_names = _dedupe([a.first_last] + [f"{n} {a.last}" for n in a.nicknames])
        left = q(a_names[0]) if len(a_names) == 1 else "(" + " OR ".join(q(n) for n in a_names) + ")"
        out.append(f"{left} {q(b.first_last)}{' ' + st if st else ''}")
    return out


def build_case(case: Case) -> tuple[str, list[str], int]:
    """Return (dork-file text, warnings, query count)."""
    label = " ".join(x for x in (case.case_number, case.caption.upper()) if x)
    lines = [f"# {case.caption or 'Case'} - built {date.today().isoformat()} with Dork Runner",
             f"@case: {label}", ""]
    warnings, count = [], 0
    for s in case.subjects:
        if not s.full_name.strip():
            continue
        flags, qs, w = build_subject(s, case.state, case.platforms, case.group_size, case.nick_all)
        warnings += w
        lines += [f"@subject: {s.full_name.strip()}", f"@flag: {', '.join(flags)}"] + qs + [""]
        count += len(qs)
    named = [s for s in case.subjects if s.full_name.strip()]
    if case.connection_dorks and len(named) > 1:
        conn = connection_queries(named, case.state)
        all_flags = _dedupe([s.last.lower() for s in named])
        lines += ["# Connections between subjects", "@subject: (connections)",
                  f"@flag: {', '.join(all_flags)}"] + conn + [""]
        count += len(conn)
    if count > 40:
        warnings.append(f"{count} searches. Runs over ~40 searches can get rate-limited: keep the "
                        "Run tab's cool-down on (default: 5-minute break every 40 searches), or trim the list.")
    return "\n".join(lines).rstrip() + "\n", warnings, count
