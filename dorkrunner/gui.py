"""Dork Runner desktop app (Tkinter - ships with Python, nothing extra to install)."""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess  # nosec B404
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, font as tkfont, messagebox, simpledialog, ttk

from . import APP_NAME, __version__
from .builder import Case, Subject, build_case
from .platforms import CATEGORIES, DEFAULT_KEYS
from .export import export_rows
from .core import package_names, write_package
from .core import BACKENDS, DNS_CHOICES, DNS_DEFAULT, TIMELIMITS, RunConfig, is_web_url, load_results_csv, parse_dork_text, run_dorks
from .urlcheck import ENV_KEY, THREAT_LABELS, check_domains, check_urls, domain_summary, hostname, local_checks

ASSETS = Path(__file__).resolve().parent / "assets"
SETTINGS_PATH = Path.home() / ".dorkrunner.json"

# Teal theme, 60-30-10: cool charcoal neutrals (60%), teal structure (30%), soft lavender accent for
# flagged hits (10%), sea-foam for success, cream text. Red only for Stop and Web Risk malware matches.
DEEP, BADGE = "#0c2a2d", "#14555a"                       # header / status bar, case badge
BG, PANEL, FIELD = "#13171a", "#1a1f23", "#0f1316"
RAISED, RAISED_HI, LINE = "#242b30", "#2e373d", "#2b3338"
INK, MUTED, HEAD = "#ece9e2", "#9aa5ab", "#7fd6cf"       # cream text, cool grey, light-teal headings
ACCENT, ACCENT_HI, ACCENT_DK = "#1f8a85", "#26a29b", "#166b67"
SEL = "#1d5f5c"
HILITE, FLAG_BG, FLAG_FG = "#b9a6e8", "#1c1a25", "#cbbcf2"   # lavender: flagged hits
SEAFOAM, STEEL, STEEL_HI = "#8fe3d0", "#3d6787", "#4a7a9e"
RUST, DANGER_BG, DANGER_FG = "#b44646", "#6a1c20", "#ffd6d6"  # Stop button + Web Risk malware matches
SLATE, DUP_FG = "#9fc0ea", "#6c767c"
NAVY = HEAD  # (old name kept for headings)

# label, Subject attribute (one entry per line in the form)
LIST_FIELDS = [
    ("Nicknames / alt first names", "nicknames"), ("Cities / counties", "cities"),
    ("Usernames / handles", "handles"), ("Phone numbers", "phones"),
    ("Email addresses", "emails"), ("Businesses / employers", "businesses"),
    ("Addresses of interest", "addresses"), ("Relatives / associates", "relatives"),
    ("VINs (17 characters)", "vins"), ("License plates", "plates"),
    ("Court case numbers", "case_numbers"), ("Exclude words (noise)", "exclude"),
    ("Extra flag keywords", "extra_flags"),
]
SSN_RE = re.compile(r"(?<!\d)\d{3}-?\d{2}-?\d{4}(?!\d)")


def open_path(path: str):
    """Open a local file or folder that already exists (never a URL or a command)."""
    if not path or not os.path.exists(path):
        messagebox.showwarning(APP_NAME, f"Not found:\n{path}")
        return
    path = os.path.abspath(path)
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]  # nosec B606
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])  # nosec B603 B607
        else:
            subprocess.Popen(["xdg-open", path])  # nosec B603 B607
    except Exception as e:
        messagebox.showerror(APP_NAME, f"Could not open:\n{path}\n\n{e}")


LAVENDER, LAVENDER_SOFT = "#b9a6e8", "#cbbcf2"


def _round_rect(cv, x1, y1, x2, y2, r, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2,
           x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return cv.create_polygon(pts, smooth=True, **kw)


class ForestHeader(tk.Canvas):
    """Banner-style header: teal forest background, logo, title, chips, case badge, run progress."""

    CHIPS = (("Case Builder", "#1f8a85", "#7fd6cf", "#0f3a3c"),
             ("URL safety checks", "#8f9da0", "#ece9e2", "#16292c"),
             ("Evidence hashing", "#9d88d6", "#cbbcf2", "#221f37"))

    def __init__(self, master, ui_font):
        f_title = tkfont.Font(family=ui_font, size=18, weight="bold")
        self.f_title = f_title
        self.f_sub = tkfont.Font(family=ui_font, size=10)
        self.f_chip = tkfont.Font(family=ui_font, size=9, weight="bold")
        self.f_small = tkfont.Font(family=ui_font, size=9, weight="bold")
        h = max(78, int(f_title.metrics("linespace") * 2.9))
        super().__init__(master, height=h, highlightthickness=0, bd=0, bg=DEEP)
        self.h = h
        self.items = {}
        try:
            self._bg = tk.PhotoImage(file=str(ASSETS / "header_bg.png"))
            self.create_image(0, h, anchor="sw", image=self._bg)
        except tk.TclError:
            self._bg = None
        x = 18
        try:
            icon = tk.PhotoImage(file=str(ASSETS / "icon.png"))
            self._logo = icon.subsample(max(1, icon.width() // int(h * 0.66)))
            self.create_image(x, h // 2, anchor="w", image=self._logo)
            x += self._logo.width() + 14
        except tk.TclError:
            self._logo = None
        ty = int(h * 0.38)
        t = self.create_text(x, ty, anchor="w", text=APP_NAME, fill=INK, font=f_title)
        tx2 = self.bbox(t)[2]
        self.create_text(tx2 + 10, ty + 2, anchor="w", text=f"v{__version__}", fill=LAVENDER, font=self.f_small)
        cx = tx2 + 10 + self.f_small.measure(f"v{__version__}") + 18
        for label, edge, fg, fill in self.CHIPS:
            w = self.f_chip.measure(label) + 22
            ch = self.f_chip.metrics("linespace") + 8
            _round_rect(self, cx, ty - ch // 2, cx + w, ty + ch // 2, ch // 2, fill=fill, outline=edge, width=1)
            self.create_text(cx + w // 2, ty, text=label, fill=fg, font=self.f_chip)
            cx += w + 8
        self.create_text(x, int(h * 0.72), anchor="w", fill="#a9bfc0", font=self.f_sub,
                         text="Open-source search sweeps for investigators  ·  timestamped, SHA-256-hashed run log")
        # right side: case badge + (while running) progress
        self.badge = _Badge(self)
        self.run = _RunToggle(self)
        self.run_label = _RunLabel(self)
        self.run_bar = _RunBar(self)
        self._badge_text = "No case loaded"
        self._run_visible = False
        self._run_text = ""
        self._run_max, self._run_val = 1, 0
        self.bind("<Configure>", lambda _e: self._draw_right())

    def _draw_right(self):
        for tag in ("badge", "run"):
            self.delete(tag)
        w = self.winfo_width()
        if w <= 1:
            return
        cy = self.h // 2
        tw = self.f_small.measure(self._badge_text) + 28
        bh = self.f_small.metrics("linespace") + 12
        x2 = w - 18
        _round_rect(self, x2 - tw, cy - bh // 2, x2, cy + bh // 2, 9, fill="#1c1a2b", outline=LAVENDER,
                    width=1, tags="badge")
        self.create_text(x2 - tw // 2, cy, text=self._badge_text, fill=LAVENDER_SOFT, font=self.f_small, tags="badge")
        if self._run_visible:
            rx2 = x2 - tw - 22
            bw = 230
            self.create_text(rx2, cy - 9, anchor="e", text=self._run_text, fill=LAVENDER_SOFT, font=self.f_small,
                             tags="run")
            self.create_rectangle(rx2 - bw, cy + 4, rx2, cy + 11, fill="#221f37", outline="#3a3358", tags="run")
            frac = min(1.0, self._run_val / self._run_max) if self._run_max else 0
            if frac > 0:
                self.create_rectangle(rx2 - bw, cy + 4, rx2 - bw + int(bw * frac), cy + 11, fill=LAVENDER,
                                      outline="", tags="run")


class _Badge:
    def __init__(self, hdr):
        self.hdr = hdr

    def config(self, text=None, **_):
        if text is not None:
            self.hdr._badge_text = text
            self.hdr._draw_right()
    configure = config

    def cget(self, key):
        return self.hdr._badge_text if key == "text" else ""


class _RunToggle:
    def __init__(self, hdr):
        self.hdr = hdr

    def pack(self, **_):
        self.hdr._run_visible = True
        self.hdr._draw_right()

    def pack_forget(self):
        self.hdr._run_visible = False
        self.hdr._draw_right()


class _RunLabel:
    def __init__(self, hdr):
        self.hdr = hdr

    def config(self, text=None, **_):
        if text is not None:
            self.hdr._run_text = text
            self.hdr._draw_right()
    configure = config


class _RunBar:
    def __init__(self, hdr):
        self.hdr = hdr

    def configure(self, maximum=None, value=None, **_):
        if maximum is not None:
            self.hdr._run_max = maximum
        if value is not None:
            self.hdr._run_val = value
        self.hdr._draw_right()
    config = configure


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} v{__version__}")
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"{min(1240, sw - 40)}x{min(840, sh - 80)}")
        self.minsize(min(1000, sw - 40), min(640, sh - 80))
        if sys.platform.startswith("win"):
            try:
                self.state("zoomed")  # open maximized so display scaling can't push controls off-screen
            except tk.TclError:
                pass
        self.configure(bg=BG)
        self.settings = self._load_settings()
        self.case = Case(subjects=[Subject()])
        self.cur = 0
        self.dork_path: str | None = None
        self.dirty = False
        self.events: queue.Queue = queue.Queue()
        self.stop_flag = threading.Event()
        self.worker: threading.Thread | None = None
        self.last_outputs = None
        self.unsaved = False                    # a finished run that hasn't been exported yet
        self.rows: dict[str, dict] = {}
        self.all_rows: list[dict] = []
        self._hl_job = None
        self.safety: dict[str, dict] = {}       # url -> Web Risk result (this session)
        self._wr_key: str | None = None         # kept in memory only, never written to disk
        self.wr_stop = threading.Event()
        self.domain_safety: dict[str, dict] = {}   # host -> free domain check result (this session)
        self.wr_worker: threading.Thread | None = None

        self._fonts()
        self._style()
        self._icon()
        self._header()
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(10, 0))
        self._tab_builder()
        self._tab_platforms()
        self._tab_editor()
        self._tab_run()
        self._tab_results()
        self.status = tk.StringVar(value="Ready. Build a list in Case Builder or open an existing dork file.")
        ttk.Label(self, textvariable=self.status, style="Status.TLabel").pack(fill="x", side="bottom")
        self._load_subject_form(0)
        self._refresh_subject_list()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._poll)

    # ------------------------------------------------------------------ look and feel
    def _fonts(self):
        fams = set(tkfont.families())
        self.ui = next((f for f in ("Segoe UI", "Inter", "Helvetica Neue", "DejaVu Sans") if f in fams), "TkDefaultFont")
        self.mono = next((f for f in ("Cascadia Mono", "Consolas", "DejaVu Sans Mono") if f in fams), "TkFixedFont")
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            try:
                tkfont.nametofont(name).configure(family=self.ui, size=10)
            except tk.TclError:
                pass

    def _style(self):
        # plain Tk widgets (Text, Listbox, combobox dropdowns) take colors from the option database
        for pat, val in (("*Text.background", FIELD), ("*Text.foreground", INK), ("*Text.insertBackground", INK),
                         ("*Text.selectBackground", SEL), ("*Text.selectForeground", INK),
                         ("*Text.highlightBackground", LINE), ("*Text.highlightColor", ACCENT),
                         ("*Listbox.background", FIELD), ("*Listbox.foreground", INK),
                         ("*TCombobox*Listbox.background", FIELD), ("*TCombobox*Listbox.foreground", INK),
                         ("*TCombobox*Listbox.selectBackground", SEL), ("*TCombobox*Listbox.selectForeground", INK)):
            self.option_add(pat, val)
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=INK, font=(self.ui, 10), bordercolor=LINE,
                    lightcolor=LINE, darkcolor=LINE, troughcolor=FIELD, focuscolor=ACCENT,
                    selectbackground=SEL, selectforeground=INK, insertcolor=INK, fieldbackground=FIELD)
        for w in ("TEntry", "TCombobox", "TSpinbox"):
            s.configure(w, fieldbackground=FIELD, foreground=INK, insertcolor=INK, arrowcolor=MUTED,
                        background=RAISED, bordercolor=LINE, lightcolor=FIELD, darkcolor=FIELD)
            s.map(w, fieldbackground=[("readonly", FIELD), ("disabled", BG)],
                  foreground=[("disabled", DUP_FG)], bordercolor=[("focus", ACCENT)],
                  lightcolor=[("focus", ACCENT)], arrowcolor=[("active", INK)])
        s.configure("TScrollbar", background=RAISED, troughcolor=FIELD, arrowcolor=MUTED, bordercolor=FIELD)
        s.map("TScrollbar", background=[("active", RAISED_HI)])
        s.configure("Sash", sashthickness=6, gripcount=0, background=BG)
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=PANEL, relief="solid", borderwidth=1)
        s.configure("Inner.TFrame", background=PANEL, relief="flat", borderwidth=0)
        s.configure("TLabel", background=BG)
        s.configure("Card.TLabel", background=PANEL)
        s.configure("Field.TLabel", background=PANEL, foreground=MUTED, font=(self.ui, 9, "bold"))
        s.configure("Hint.TLabel", background=BG, foreground=MUTED, font=(self.ui, 9))
        s.configure("CardHint.TLabel", background=PANEL, foreground=MUTED, font=(self.ui, 9))
        s.configure("H.TLabel", background=BG, foreground=LAVENDER, font=(self.ui, 12, "bold"))
        s.configure("CardH.TLabel", background=PANEL, foreground=LAVENDER, font=(self.ui, 11, "bold"))
        s.configure("Status.TLabel", background=DEEP, foreground="#b4d2cf", padding=(14, 5), font=(self.ui, 9))
        s.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
        s.configure("TNotebook.Tab", padding=(18, 8), font=(self.ui, 10, "bold"), background=RAISED,
                    foreground=MUTED, bordercolor=LINE, lightcolor=RAISED, darkcolor=RAISED)
        s.map("TNotebook.Tab", background=[("selected", PANEL), ("active", RAISED_HI)],
              foreground=[("selected", HEAD), ("active", INK)], lightcolor=[("selected", ACCENT)])
        s.configure("TButton", padding=(12, 6), background=RAISED, foreground=INK, relief="flat",
                    bordercolor=LINE, lightcolor=RAISED, darkcolor=RAISED, focuscolor=RAISED)
        s.map("TButton", background=[("active", RAISED_HI), ("disabled", BG)], foreground=[("disabled", DUP_FG)])
        s.configure("Accent.TButton", background=ACCENT, foreground=INK, font=(self.ui, 10, "bold"),
                    lightcolor=ACCENT, darkcolor=ACCENT, bordercolor=ACCENT_DK, focuscolor=ACCENT)
        s.map("Accent.TButton", background=[("active", ACCENT_HI), ("disabled", BADGE)],
              foreground=[("disabled", DUP_FG)])
        s.configure("Danger.TButton", background=RUST, foreground=INK, font=(self.ui, 10, "bold"),
                    lightcolor=RUST, darkcolor=RUST, bordercolor=RUST, focuscolor=RUST)
        s.map("Danger.TButton", background=[("active", "#c75656"), ("disabled", "#2e2020")],
              foreground=[("disabled", DUP_FG)])
        s.configure("TCheckbutton", background=BG, foreground=INK, indicatorbackground=FIELD,
                    indicatorforeground=ACCENT_HI, indicatorcolor=FIELD)
        s.map("TCheckbutton", background=[("active", BG)], indicatorcolor=[("selected", FIELD)])
        s.configure("Card.TCheckbutton", background=PANEL)
        s.configure("Card.TRadiobutton", background=PANEL, foreground=INK, indicatorbackground=FIELD,
                    indicatorforeground=ACCENT_HI, indicatorcolor=FIELD)
        s.map("Card.TRadiobutton", background=[("active", PANEL)], indicatorcolor=[("selected", ACCENT_HI)])
        s.configure("Plat.TCheckbutton", background=PANEL, foreground=INK, font=(self.ui, 10, "bold"),
                    indicatorbackground=FIELD, indicatorforeground=ACCENT_HI, indicatorcolor=FIELD)
        s.map("Plat.TCheckbutton", background=[("active", PANEL)], indicatorcolor=[("selected", FIELD)])
        s.configure("Sites.TLabel", background=PANEL, foreground=DUP_FG, font=(self.ui, 8))
        s.configure("Treeview", rowheight=26, fieldbackground=FIELD, background=FIELD, foreground=INK,
                    font=(self.ui, 9), bordercolor=LINE)
        s.configure("Treeview.Heading", font=(self.ui, 9, "bold"), background=RAISED, foreground=HEAD,
                    bordercolor=LINE, lightcolor=RAISED, darkcolor=RAISED, relief="flat")
        s.map("Treeview.Heading", background=[("active", RAISED_HI)])
        s.map("Treeview", background=[("selected", SEL)], foreground=[("selected", INK)])
        s.configure("Hdr.Horizontal.TProgressbar", troughcolor="#14454a", background=HEAD, thickness=6,
                    bordercolor=DEEP, lightcolor=HEAD, darkcolor=HEAD)
        s.configure("Big.TLabel", background=BG, foreground=LAVENDER, font=(self.ui, 13, "bold"))
        s.configure("Horizontal.TProgressbar", troughcolor=FIELD, background=LAVENDER, thickness=16,
                    bordercolor=LINE, lightcolor=LAVENDER_SOFT, darkcolor="#9d88d6")

    def _icon(self):
        try:
            self._icon_img = tk.PhotoImage(file=str(ASSETS / "icon.png"))
            self.iconphoto(True, self._icon_img)
            if sys.platform == "win32":
                self.iconbitmap(default=str(ASSETS / "icon.ico"))
            self._logo = self._icon_img.subsample(max(1, self._icon_img.width() // 36))
        except Exception:
            self._logo = None

    def _header(self):
        self.header = ForestHeader(self, self.ui)
        self.header.pack(fill="x")
        # Small adapters so the rest of the app can keep treating these like widgets.
        self.case_badge = self.header.badge
        self.hdr_run = self.header.run
        self.hdr_lbl = self.header.run_label
        self.hdr_bar = self.header.run_bar

    # ------------------------------------------------------------------ tab 1: case builder
    def _tab_builder(self):
        tab = ttk.Frame(self.nb, padding=12)
        self.nb.add(tab, text="  1  Case Builder  ")
        self.t_builder = tab

        top = ttk.Frame(tab)
        top.pack(fill="x")
        self.v_case = tk.StringVar()
        self.v_caption = tk.StringVar()
        self.v_state = tk.StringVar(value="TN")
        self.v_conn = tk.BooleanVar(value=True)
        for lbl, var, w in (("Case #", self.v_case, 16), ("Caption / short name", self.v_caption, 28),
                            ("State", self.v_state, 6)):
            ttk.Label(top, text=lbl).pack(side="left", padx=(0, 4))
            ttk.Entry(top, textvariable=var, width=w).pack(side="left", padx=(0, 14))
        self.v_case.trace_add("write", lambda *_: self._update_badge())
        self.v_caption.trace_add("write", lambda *_: self._update_badge())
        ttk.Checkbutton(top, text="Add connection searches between subjects", variable=self.v_conn).pack(side="left")

        foot = ttk.Frame(tab)
        foot.pack(fill="x", side="bottom", pady=(10, 0))
        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True, pady=(12, 0))

        left = ttk.Frame(body, style="Card.TFrame", padding=10)
        left.pack(side="left", fill="y")
        ttk.Label(left, text="Subjects", style="CardH.TLabel").pack(anchor="w")
        self.lb = tk.Listbox(left, width=28, height=18, activestyle="none", relief="flat",
                             highlightthickness=1, highlightcolor=LINE, highlightbackground=LINE,
                             selectbackground=SEL, selectforeground=INK, font=(self.ui, 10),
                             exportselection=False)
        self.lb.pack(fill="y", expand=True, pady=6)
        self.lb.bind("<<ListboxSelect>>", self._on_pick_subject)
        bb = ttk.Frame(left, style="Inner.TFrame")
        bb.pack(fill="x")
        ttk.Button(bb, text="+ Add", command=self._add_subject).pack(side="left", expand=True, fill="x")
        ttk.Button(bb, text="Remove", command=self._remove_subject).pack(side="left", expand=True, fill="x", padx=(6, 0))

        right = ttk.Frame(body, style="Card.TFrame", padding=(14, 10))
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))
        r0 = ttk.Frame(right, style="Inner.TFrame")
        r0.pack(fill="x")
        ttk.Label(r0, text="Full legal name (with middle name and suffix)", style="Field.TLabel").pack(anchor="w")
        self.v_name = tk.StringVar()
        e = ttk.Entry(r0, textvariable=self.v_name, font=(self.ui, 11))
        e.pack(fill="x", pady=(2, 4))
        e.bind("<FocusOut>", lambda _e: self._save_subject_form())
        ttk.Label(r0, text="One entry per line in each box. Never enter SSNs, driver's license numbers, "
                           "or account numbers - they aren't on the public web and searching them exposes protected data.",
                  style="CardHint.TLabel", wraplength=820).pack(anchor="w", pady=(0, 6))

        grid = ttk.Frame(right, style="Inner.TFrame")
        grid.pack(fill="both", expand=True)
        self.fields: dict[str, tk.Text] = {}
        items = LIST_FIELDS + [("Notes (never searched)", "notes")]
        for idx, (label, attr) in enumerate(items):
            r, c = divmod(idx, 2)
            cell = ttk.Frame(grid, style="Inner.TFrame")
            cell.grid(row=r, column=c, sticky="nsew", padx=(0 if c == 0 else 10, 0), pady=3)
            ttk.Label(cell, text=label, style="Field.TLabel").pack(anchor="w")
            t = tk.Text(cell, height=2, wrap="none", relief="flat", font=(self.ui, 10),
                        highlightthickness=1, highlightbackground=LINE, highlightcolor=ACCENT, undo=True)
            t.pack(fill="both", expand=True)
            t.bind("<FocusOut>", lambda _e: self._save_subject_form())
            # Tab / Shift+Tab move between boxes instead of typing a tab character.
            t.bind("<Tab>", self._focus_next)
            for seq in ("<Shift-Tab>", "<ISO_Left_Tab>"):
                try:
                    t.bind(seq, self._focus_prev)
                except tk.TclError:
                    pass
            self.fields[attr] = t
        for c in (0, 1):
            grid.columnconfigure(c, weight=1)
        for r in range((len(items) + 1) // 2):
            grid.rowconfigure(r, weight=1)

        ttk.Button(foot, text="New case", command=self._new_case).pack(side="left")
        ttk.Button(foot, text="Open profile…", command=self._open_profile).pack(side="left", padx=6)
        ttk.Button(foot, text="Save profile…", command=self._save_profile).pack(side="left")
        ttk.Label(foot, text="   Tip: unusual relative names make the best pivots.",
                  style="Hint.TLabel").pack(side="left")
        ttk.Button(foot, text="Next: Platforms  ▶", style="Accent.TButton",
                   command=self._to_platforms).pack(side="right")

    def _to_platforms(self):
        self._save_subject_form()
        self.nb.select(self.t_plat)

    @staticmethod
    def _focus_next(event):
        nxt = event.widget.tk_focusNext()
        if nxt is not None:
            nxt.focus_set()
            if isinstance(nxt, tk.Text):
                nxt.mark_set("insert", "end-1c")
        return "break"

    @staticmethod
    def _focus_prev(event):
        prv = event.widget.tk_focusPrev()
        if prv is not None:
            prv.focus_set()
            if isinstance(prv, tk.Text):
                prv.mark_set("insert", "end-1c")
        return "break"

    def _update_badge(self):
        label = " ".join(x for x in (self.v_case.get().strip(), self.v_caption.get().strip().upper()) if x)
        self.case_badge.config(text=label or "No case loaded")

    def _save_subject_form(self):
        if not (0 <= self.cur < len(self.case.subjects)):
            return
        s = self.case.subjects[self.cur]
        s.full_name = self.v_name.get().strip()
        for attr, t in self.fields.items():
            raw = t.get("1.0", "end").strip()
            if attr == "notes":
                s.notes = raw
            else:
                setattr(s, attr, [x.strip() for x in raw.splitlines() if x.strip()])
        self._refresh_subject_list(keep=True)

    def _load_subject_form(self, i: int):
        self.cur = i
        s = self.case.subjects[i]
        self.v_name.set(s.full_name)
        for attr, t in self.fields.items():
            t.delete("1.0", "end")
            val = s.notes if attr == "notes" else "\n".join(getattr(s, attr))
            t.insert("1.0", val)

    def _refresh_subject_list(self, keep=False):
        self.lb.delete(0, "end")
        for i, s in enumerate(self.case.subjects, 1):
            self.lb.insert("end", f"  {i}.  {s.full_name or '(new subject)'}")
        self.lb.selection_clear(0, "end")
        self.lb.selection_set(self.cur)

    def _on_pick_subject(self, _e=None):
        sel = self.lb.curselection()
        if not sel or sel[0] == self.cur:
            return
        self._save_subject_form()
        self._load_subject_form(sel[0])
        self._refresh_subject_list()

    def _add_subject(self):
        self._save_subject_form()
        self.case.subjects.append(Subject())
        self._load_subject_form(len(self.case.subjects) - 1)
        self._refresh_subject_list()

    def _remove_subject(self):
        if len(self.case.subjects) == 1:
            self.case.subjects = [Subject()]
            self._load_subject_form(0)
        else:
            name = self.case.subjects[self.cur].full_name or "this subject"
            if not messagebox.askyesno(APP_NAME, f"Remove {name}?"):
                return
            del self.case.subjects[self.cur]
            self._load_subject_form(max(0, self.cur - 1))
        self._refresh_subject_list()

    def _sync_case(self):
        self._save_subject_form()
        self.case.case_number = self.v_case.get().strip()
        self.case.caption = self.v_caption.get().strip()
        self.case.state = self.v_state.get().strip()
        self.case.connection_dorks = self.v_conn.get()
        self.case.platforms = [k for k, v in self.v_plat.items() if v.get()]
        try:
            self.case.group_size = min(6, max(1, int(self.v_group.get())))
        except (tk.TclError, ValueError):
            self.case.group_size = 3
        self.case.nick_all = self.v_nick.get()

    def _new_case(self):
        if not messagebox.askyesno(APP_NAME, "Clear the case builder and start a new case?"):
            return
        self.case = Case(subjects=[Subject()])
        self.cur = -1
        for v in (self.v_case, self.v_caption):
            v.set("")
        self.v_state.set("TN")
        self._load_subject_form(0)
        self._refresh_subject_list()

    def _save_profile(self):
        self._sync_case()
        name = f"case_profile_{self.case.case_number or 'new'}.json"
        path = filedialog.asksaveasfilename(title="Save case profile", defaultextension=".json",
                                            initialfile=name, initialdir=self.settings.get("out_dir") or None,
                                            filetypes=[("Case profile", "*.json")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.case.to_dict(), f, indent=2)
            self.status.set(f"Saved case profile: {path}")

    def _open_profile(self):
        path = filedialog.askopenfilename(title="Open case profile", filetypes=[("Case profile", "*.json")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8-sig") as f:
                self.case = Case.from_dict(json.load(f))
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not read that profile.\n\n{e}")
            return
        if not self.case.subjects:
            self.case.subjects = [Subject()]
        self.cur = -1  # don't let the old form overwrite the loaded subjects while fields update
        self.v_case.set(self.case.case_number)
        self.v_caption.set(self.case.caption)
        self.v_state.set(self.case.state)
        self.v_conn.set(self.case.connection_dorks)
        for k, v in self.v_plat.items():
            v.set(k in self.case.platforms)
        self.v_group.set(self.case.group_size)
        self.v_nick.set(self.case.nick_all)
        self._load_subject_form(0)
        self._refresh_subject_list()
        self._plan_changed()
        self.status.set(f"Loaded case profile: {path}")

    def _generate(self):
        self._sync_case()
        if not any(s.full_name for s in self.case.subjects):
            messagebox.showwarning(APP_NAME, "Add at least one subject with a full name.")
            return
        for s in self.case.subjects:
            searchable = [s.full_name] + [x for _, a in LIST_FIELDS for x in getattr(s, a)]
            hits = [x for x in searchable if SSN_RE.search(x) and len(re.sub(r"\D", "", x)) == 9]
            if hits:
                messagebox.showerror(APP_NAME, f"{s.full_name or 'A subject'} has what looks like an SSN:\n\n"
                                     f"{hits[0]}\n\nRemove it before generating. SSNs never go into searches.")
                return
        if self.dirty and self.editor.get("1.0", "end").strip():
            if not messagebox.askyesno(APP_NAME, "Replace the unsaved list in the Dork List tab?"):
                return
        self.settings.update(platforms=self.case.platforms, group_size=self.case.group_size,
                             nick_all=self.case.nick_all)
        self._save_settings()
        text, warnings, count = build_case(self.case)
        self.editor.delete("1.0", "end")
        self.editor.insert("1.0", text)
        self.dork_path = None
        self.dirty = True
        self._after_edit()
        self.nb.select(self.t_editor)
        self.status.set(f"Generated {count} searches. Review and trim them, then save into the case's Dorking folder.")
        if warnings:
            messagebox.showwarning(APP_NAME, "Check these before running:\n\n• " + "\n• ".join(warnings))

    # ------------------------------------------------------------------ tab 2: platforms
    def _tab_platforms(self):
        tab = ttk.Frame(self.nb, padding=12)
        self.nb.add(tab, text="  2  Platforms  ")
        self.t_plat = tab
        saved = self.settings.get("platforms")
        chosen = set(saved if isinstance(saved, list) else DEFAULT_KEYS)
        self.v_plat = {c.key: tk.BooleanVar(value=c.key in chosen) for c in CATEGORIES}
        self.v_group = tk.IntVar(value=int(self.settings.get("group_size", 3) or 3))
        self.v_nick = tk.BooleanVar(value=bool(self.settings.get("nick_all", False)))

        top = ttk.Frame(tab, style="Card.TFrame", padding=(14, 10))
        top.pack(fill="x")
        ttk.Label(top, text="Search plan", style="CardH.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(top, text="Pick which platforms to sweep. Exact-match searches for names, handles, emails, phones, "
                            "addresses, VINs, plates, and case numbers always run.", style="CardHint.TLabel"
                  ).grid(row=1, column=0, columnspan=6, sticky="w", pady=(2, 8))
        ttk.Label(top, text="Sites per search", style="Field.TLabel").grid(row=2, column=0, sticky="w")
        ttk.Spinbox(top, from_=1, to=6, textvariable=self.v_group, width=5,
                    command=self._plan_changed).grid(row=3, column=0, sticky="w")
        ttk.Label(top, text="1 = one site per search (most reliable, most searches). 3-4 = sites OR-ed together\n"
                            "(far fewer searches; some engines apply OR loosely, so spot-check key hits).",
                  style="CardHint.TLabel").grid(row=3, column=1, sticky="w", padx=(8, 24))
        cb = ttk.Checkbutton(top, text="Use nicknames on every platform (OR-ed into one search)", variable=self.v_nick,
                             command=self._plan_changed, style="Card.TCheckbutton")
        cb.grid(row=4, column=0, columnspan=3, sticky="w", pady=(8, 0))
        btns = ttk.Frame(top, style="Inner.TFrame")
        btns.grid(row=3, column=3, rowspan=2, sticky="se", padx=(24, 0))
        for label, keys in (("Recommended", DEFAULT_KEYS), ("All", [c.key for c in CATEGORIES]), ("None", [])):
            ttk.Button(btns, text=label, command=lambda k=keys: self._set_plan(k)).pack(side="left", padx=(0, 6))
        top.columnconfigure(3, weight=1)
        self.v_group.trace_add("write", lambda *_: self._plan_changed())

        foot = ttk.Frame(tab)
        foot.pack(fill="x", side="bottom", pady=(10, 0))

        card = ttk.Frame(tab, style="Card.TFrame", padding=(14, 10, 4, 10))
        card.pack(fill="both", expand=True, pady=(10, 0))
        canvas = tk.Canvas(card, bg=PANEL, highlightthickness=0, bd=0)
        vsb = ttk.Scrollbar(card, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        grid = ttk.Frame(canvas, style="Inner.TFrame")
        win = canvas.create_window((0, 0), window=grid, anchor="nw")
        grid.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        self._wrap_labels: list[ttk.Label] = []

        def on_resize(e):
            canvas.itemconfigure(win, width=e.width - 8)
            for lbl in self._wrap_labels:
                lbl.configure(wraplength=max(200, (e.width - 8) // 3 - 40))
        canvas.bind("<Configure>", on_resize)

        def wheel(e):
            delta = -1 if (getattr(e, "delta", 0) > 0 or getattr(e, "num", 0) == 4) else 1
            canvas.yview_scroll(delta * 3, "units")
        for w in (canvas, grid):
            w.bind("<Enter>", lambda _e: (canvas.bind_all("<MouseWheel>", wheel), canvas.bind_all("<Button-4>", wheel),
                                          canvas.bind_all("<Button-5>", wheel)))
            w.bind("<Leave>", lambda _e: (canvas.unbind_all("<MouseWheel>"), canvas.unbind_all("<Button-4>"),
                                          canvas.unbind_all("<Button-5>")))
        cols = 3
        for i, c in enumerate(CATEGORIES):
            r, col = divmod(i, cols)
            cell = ttk.Frame(grid, style="Inner.TFrame")
            cell.grid(row=r, column=col, sticky="nsew", padx=(0 if col == 0 else 14, 0), pady=5)
            ttk.Checkbutton(cell, text=c.label, variable=self.v_plat[c.key], style="Plat.TCheckbutton",
                            command=self._plan_changed).pack(anchor="w")
            uses = ", ".join({"name": "name", "handle": "handles", "phone": "phones", "business": "businesses",
                              "address": "addresses", "vin": "VINs"}[u] for u in c.uses)
            sites = " · ".join(c.sites) if c.sites else "file-type searches (no site filter)"
            a = ttk.Label(cell, text=f"{c.blurb}  Uses: {uses}.", style="CardHint.TLabel", wraplength=330)
            a.pack(anchor="w", padx=(22, 0))
            b = ttk.Label(cell, text=sites, style="Sites.TLabel", wraplength=330)
            b.pack(anchor="w", padx=(22, 0))
            self._wrap_labels += [a, b]
        for col in range(cols):
            grid.columnconfigure(col, weight=1, uniform="plat")

        self.plan_lbl = ttk.Label(foot, text="", style="H.TLabel")
        self.plan_lbl.pack(side="left")
        self.plan_hint = ttk.Label(foot, text="", style="Hint.TLabel")
        self.plan_hint.pack(side="left", padx=12)
        ttk.Button(foot, text="Generate dork list  ▶", style="Accent.TButton",
                   command=self._generate).pack(side="right")
        self.nb.bind("<<NotebookTabChanged>>", lambda _e: self._plan_changed()
                     if self.nb.select() == str(self.t_plat) else None)

    def _set_plan(self, keys):
        for k, v in self.v_plat.items():
            v.set(k in keys)
        self._plan_changed()

    def _plan_changed(self):
        if not hasattr(self, "plan_lbl"):
            return
        try:
            self._sync_case()
            _, _, n = build_case(self.case)
        except Exception:
            return
        named = sum(1 for s in self.case.subjects if s.full_name.strip())
        on = sum(v.get() for v in self.v_plat.values())
        self.plan_lbl.config(text=f"≈ {n} searches · {named} subject{'s' if named != 1 else ''} · "
                                  f"{on} of {len(CATEGORIES)} platform groups",
                             foreground=HILITE if n > 40 else LAVENDER)
        self.plan_hint.config(text=self._estimate_text(n) if n else "Add a subject's name in Case Builder first.")

    def _estimate_text(self, n: int) -> str:
        try:
            delay = float(self.v_delay.get())
            every, cool = int(self.v_cool_every.get()), float(self.v_cool_min.get())
        except (tk.TclError, ValueError, AttributeError):
            delay, every, cool = 6.0, 40, 5.0
        mins = n * (delay + 1.5 + 2.0) / 60
        breaks = (n - 1) // every if every > 0 and n > 0 else 0
        mins += breaks * cool
        lo, hi = max(1, round(mins)), max(1, round(mins * 1.3))
        span = f"{lo}" if lo == hi else f"{lo}-{hi}"
        return f"about {span} min" + (f" incl. {breaks} cool-down break{'s' if breaks != 1 else ''}" if breaks else "")

    # ------------------------------------------------------------------ tab 3: dork list editor
    def _tab_editor(self):
        tab = ttk.Frame(self.nb, padding=12)
        self.nb.add(tab, text="  3  Dork List  ")
        self.t_editor = tab
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        ttk.Button(bar, text="Open…", command=self._open_dorks).pack(side="left")
        ttk.Button(bar, text="Save", command=self._save_dorks).pack(side="left", padx=6)
        ttk.Button(bar, text="Save as…", command=lambda: self._save_dorks(as_new=True)).pack(side="left")
        self.file_lbl = ttk.Label(bar, text="(unsaved list)", style="Hint.TLabel")
        self.file_lbl.pack(side="left", padx=14)
        foot = ttk.Frame(tab)
        foot.pack(fill="x", side="bottom", pady=(10, 0))
        ttk.Button(foot, text="Next: Run  ▶", style="Accent.TButton",
                   command=lambda: self.nb.select(self.t_run)).pack(side="right")
        self.count_lbl = ttk.Label(foot, text="0 searches", style="H.TLabel")
        self.count_lbl.pack(side="right", padx=14)

        legend = ttk.Frame(tab)
        legend.pack(fill="x", pady=(8, 6))
        ttk.Label(legend, text="@case: label    @subject: name (tags searches below)    "
                               "@flag: keywords that mark a hit    # comment    anything else = one search",
                  style="Hint.TLabel").pack(side="left")

        wrap = ttk.Frame(tab, style="Card.TFrame")
        wrap.pack(fill="both", expand=True)
        self.editor = tk.Text(wrap, wrap="none", undo=True, font=(self.mono, 10), relief="flat",
                              padx=10, pady=8, insertbackground=INK, selectbackground=SEL, bg=FIELD, fg=INK)
        ys = ttk.Scrollbar(wrap, orient="vertical", command=self.editor.yview)
        xs = ttk.Scrollbar(wrap, orient="horizontal", command=self.editor.xview)
        self.editor.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        self.editor.pack(fill="both", expand=True)
        self.editor.tag_configure("comment", foreground=DUP_FG, font=(self.mono, 10, "italic"))
        self.editor.tag_configure("case", foreground=SLATE, font=(self.mono, 10, "bold"))
        self.editor.tag_configure("subject", foreground=HEAD, font=(self.mono, 10, "bold"),
                                  background="#14302f", spacing1=6)
        self.editor.tag_configure("flag", foreground=HILITE)
        self.editor.tag_configure("danger", background=DANGER_BG, foreground=DANGER_FG)
        self.editor.bind("<<Modified>>", self._on_modified)
        self.bind_all("<Control-s>", lambda _e: self._save_dorks())
        self.bind_all("<Control-o>", lambda _e: self._open_dorks())

    def _on_modified(self, _e=None):
        if self.editor.edit_modified():
            self.dirty = True
            self.editor.edit_modified(False)
            if self._hl_job:
                self.after_cancel(self._hl_job)
            self._hl_job = self.after(250, self._after_edit)

    def _after_edit(self):
        self._hl_job = None
        ed = self.editor
        for tag in ("comment", "case", "subject", "flag", "danger"):
            ed.tag_remove(tag, "1.0", "end")
        text = ed.get("1.0", "end-1c")
        for n, line in enumerate(text.splitlines(), 1):
            s = line.strip().lower()
            tag = ("comment" if s.startswith("#") else "case" if s.startswith("@case:") else
                   "subject" if s.startswith("@subject:") else "flag" if s.startswith("@flag:") else None)
            if tag:
                ed.tag_add(tag, f"{n}.0", f"{n}.end")
            elif SSN_RE.search(line) and not re.search(r"\d{10}", line):
                ed.tag_add("danger", f"{n}.0", f"{n}.end")
        case, jobs = parse_dork_text(text)
        subjects = len({j.subject for j in jobs})
        self.count_lbl.config(text=f"{len(jobs)} searches · {subjects} subject{'s' if subjects != 1 else ''}",
                              foreground=HILITE if len(jobs) > 40 else LAVENDER)
        name = os.path.basename(self.dork_path) if self.dork_path else "(unsaved list)"
        self.file_lbl.config(text=name + ("  •  edited" if self.dirty else ""))
        if case:
            self.case_badge.config(text=case)
        self._update_estimate()

    def _open_dorks(self):
        path = filedialog.askopenfilename(title="Open dork list", initialdir=self.settings.get("out_dir") or None,
                                          filetypes=[("Dork list", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
        self.editor.delete("1.0", "end")
        self.editor.insert("1.0", text)
        self.editor.edit_reset()
        self.dork_path, self.dirty = path, False
        self.settings["out_dir"] = os.path.dirname(path)
        self.v_out.set(os.path.dirname(path))
        self._after_edit()
        self.nb.select(self.t_editor)
        self.status.set(f"Opened {path}.")

    def _save_dorks(self, as_new=False):
        path = self.dork_path
        if as_new or not path:
            case, _ = parse_dork_text(self.editor.get("1.0", "end-1c"))
            num = (case.split() or ["case"])[0]
            path = filedialog.asksaveasfilename(title="Save dork list", defaultextension=".txt",
                                                initialfile=f"dorks_{num}.txt",
                                                initialdir=self.v_out.get() or None,
                                                filetypes=[("Dork list", "*.txt")])
            if not path:
                return False
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(self.editor.get("1.0", "end-1c").rstrip() + "\n")
        self.dork_path, self.dirty = path, False
        self._after_edit()
        self.status.set(f"Saved {path}")
        return True

    # ------------------------------------------------------------------ tab 3: run
    def _tab_run(self):
        tab = ttk.Frame(self.nb, padding=12)
        self.nb.add(tab, text="  4  Run  ")
        self.t_run = tab
        card = ttk.Frame(tab, style="Card.TFrame", padding=14)
        card.pack(fill="x")
        ttk.Label(card, text="Run settings", style="CardH.TLabel").grid(row=0, column=0, columnspan=6, sticky="w")

        self.v_out = tk.StringVar(value=self.settings.get("out_dir", ""))
        self.v_inv = tk.StringVar(value=self.settings.get("investigator", ""))
        saved_backend = self.settings.get("backend", "web")
        self.v_backend = tk.StringVar(value="web" if saved_backend in ("auto", "") or saved_backend not in BACKENDS
                                      else saved_backend)
        self.v_max = tk.IntVar(value=self.settings.get("max_results", 15))
        self.v_delay = tk.DoubleVar(value=self.settings.get("delay", 6.0))
        self.v_time = tk.StringVar(value="Any time")
        self.v_cool_every = tk.IntVar(value=int(self.settings.get("cooldown_every", 40)))
        self.v_cool_min = tk.DoubleVar(value=float(self.settings.get("cooldown_minutes", 5.0)))
        saved_dns = self.settings.get("dns", DNS_DEFAULT)
        self.v_dns = tk.StringVar(value=saved_dns if saved_dns in DNS_CHOICES else DNS_DEFAULT)

        ttk.Label(card, text="Results stay in the app until you export them - nothing is saved automatically.",
                  style="CardHint.TLabel").grid(row=1, column=0, columnspan=6, sticky="w", pady=(4, 0))
        ttk.Label(card, text="Investigator (recorded as 'Run by')", style="Field.TLabel").grid(row=3, column=0, sticky="w", pady=(10, 2))
        ttk.Entry(card, textvariable=self.v_inv, width=34).grid(row=4, column=0, sticky="w")

        opts = ttk.Frame(card, style="Inner.TFrame")
        opts.grid(row=5, column=0, columnspan=6, sticky="w", pady=(12, 0))
        def opt(col, label, widget):
            ttk.Label(opts, text=label, style="Field.TLabel").grid(row=0, column=col, sticky="w", padx=(0, 18))
            widget.grid(row=1, column=col, sticky="w", padx=(0, 18))
        opt(0, "Search backend", ttk.Combobox(opts, textvariable=self.v_backend, values=BACKENDS, width=14, state="readonly"))
        opt(1, "Max results / search", ttk.Spinbox(opts, from_=5, to=50, textvariable=self.v_max, width=8,
                                                   command=self._update_estimate))
        opt(2, "Delay between searches (s)", ttk.Spinbox(opts, from_=2, to=60, increment=1, textvariable=self.v_delay,
                                                         width=8, command=self._update_estimate))
        opt(3, "Time limit", ttk.Combobox(opts, textvariable=self.v_time, values=list(TIMELIMITS), width=12, state="readonly"))
        opt(4, "Cool-down every (searches, 0 = off)", ttk.Spinbox(opts, from_=0, to=200, increment=5,
                                                                textvariable=self.v_cool_every, width=8,
                                                                command=self._update_estimate))
        opt(5, "Cool-down length (min)", ttk.Spinbox(opts, from_=1, to=30, increment=1, textvariable=self.v_cool_min,
                                                     width=8, command=self._update_estimate))
        dns_row = ttk.Frame(card, style="Inner.TFrame")
        dns_row.grid(row=7, column=0, columnspan=6, sticky="w", pady=(10, 0))
        ttk.Label(dns_row, text="DNS lookups", style="Field.TLabel").pack(side="left", padx=(0, 8))
        ttk.Combobox(dns_row, textvariable=self.v_dns, values=list(DNS_CHOICES), width=44,
                     state="readonly").pack(side="left")
        ttk.Label(dns_row, text="  None of these open a listening port. DNS over HTTPS also encrypts lookups.",
                  style="CardHint.TLabel").pack(side="left")
        card.columnconfigure(0, weight=1)
        self.est_lbl = ttk.Label(card, text="", style="CardHint.TLabel")
        self.est_lbl.grid(row=6, column=0, columnspan=6, sticky="w", pady=(10, 0))

        ctl = ttk.Frame(tab)
        ctl.pack(fill="x", side="bottom", pady=(10, 0))
        self.btn_report = ttk.Button(ctl, text="Export run package…", state="disabled",
                                     command=self._export_package)
        self.btn_report.pack(side="left")
        ttk.Button(ctl, text="Next: Results  ▶", style="Accent.TButton",
                   command=lambda: self.nb.select(self.t_results)).pack(side="right")
        self.btn_start = ttk.Button(ctl, text="▶  Start run", style="Accent.TButton", command=self._start)
        self.btn_start.pack(side="right", padx=(0, 8))
        self.btn_stop = ttk.Button(ctl, text="■  Stop", style="Danger.TButton", command=self._stop, state="disabled")
        self.btn_stop.pack(side="right", padx=8)
        ttk.Frame(tab, height=12).pack(fill="x")

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(0, 4))
        self.prog_big = ttk.Label(row, text="Ready", style="Big.TLabel")
        self.prog_big.pack(side="left")
        self.prog_time = ttk.Label(row, text="", style="Hint.TLabel")
        self.prog_time.pack(side="right")
        self.prog = ttk.Progressbar(tab, mode="determinate")
        self.prog.pack(fill="x")
        self.prog_lbl = ttk.Label(tab, text="Idle", style="Hint.TLabel")
        self.prog_lbl.pack(anchor="w", pady=(4, 2))
        self.prog_wait = ttk.Label(tab, text="", style="Hint.TLabel")
        self.prog_wait.pack(anchor="w", pady=(0, 8))

        logwrap = ttk.Frame(tab, style="Card.TFrame")
        logwrap.pack(fill="both", expand=True)
        self.log = tk.Text(logwrap, height=12, font=(self.mono, 9), relief="flat", bg="#0b0f11", fg="#d8dbd6",
                           padx=10, pady=8, state="disabled", insertbackground=INK, highlightthickness=0)
        ls = ttk.Scrollbar(logwrap, command=self.log.yview)
        self.log.configure(yscrollcommand=ls.set)
        ls.pack(side="right", fill="y")
        self.log.pack(fill="both", expand=True)
        self.log.tag_configure("ok", foreground=SEAFOAM)
        self.log.tag_configure("zero", foreground=DUP_FG)
        self.log.tag_configure("err", foreground="#ff9c9c")
        self.log.tag_configure("flag", foreground=HILITE)
        self.log.tag_configure("head", foreground=LAVENDER_SOFT)
        self.log.tag_configure("count", foreground=LAVENDER)
        self.log.tag_configure("q", foreground="#d8dbd6")
        self.log.tag_configure("retry", foreground=LAVENDER_SOFT)

    def _pick_out(self):
        d = filedialog.askdirectory(title="Choose the case's Dorking folder", initialdir=self.v_out.get() or None)
        if d:
            self.v_out.set(d)

    def _update_estimate(self):
        if not hasattr(self, "est_lbl"):
            return
        try:
            n = len(parse_dork_text(self.editor.get("1.0", "end-1c"))[1])
        except (tk.TclError, AttributeError):
            return
        self.est_lbl.config(text=f"{n} searches queued · {self._estimate_text(n)}. "
                                 "\"web\" rotates engines and skips any that fail. Raise the delay if most searches error.")

    def _log_parts(self, parts):
        """Write one log line made of (text, tag) pieces."""
        self.log.configure(state="normal")
        for text, tag in parts:
            self.log.insert("end", text, tag)
        self.log.insert("end", "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _log(self, msg, tag=None):
        self.log.configure(state="normal")
        self.log.insert("end", msg + "\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _start(self):
        text = self.editor.get("1.0", "end-1c")
        _, jobs = parse_dork_text(text)
        if not jobs:
            messagebox.showwarning(APP_NAME, "The dork list is empty. Build one in Case Builder or open a file.")
            self.nb.select(self.t_builder)
            return
        if self.unsaved and not messagebox.askyesno(
                APP_NAME, "The last run's results haven't been exported. Starting a new run replaces them.\n\n"
                          "Start anyway?", icon="warning", default="no"):
            return
        try:
            import ddgs  # noqa: F401
        except ImportError:
            messagebox.showerror(APP_NAME, "The search library isn't installed in this environment.\n\n"
                                           "In the tool folder, with the venv active, run:\n"
                                           "python -m pip install --no-cache-dir ddgs")
            return
        try:
            delay, mx = float(self.v_delay.get()), int(self.v_max.get())
        except (tk.TclError, ValueError):
            messagebox.showwarning(APP_NAME, "Delay and max results must be numbers.")
            return
        if self.dirty and self.dork_path:
            if messagebox.askyesno(APP_NAME, "Save your edits to the dork file before running?\n"
                                             "(The exact list that runs is always saved with the results either way.)"):
                self._save_dorks()
        try:
            cool_every, cool_min = max(0, int(self.v_cool_every.get())), max(0.0, float(self.v_cool_min.get()))
        except (tk.TclError, ValueError):
            messagebox.showwarning(APP_NAME, "Cool-down settings must be numbers.")
            return
        cfg = RunConfig(out_dir="", max_results=mx, delay=delay, backend=self.v_backend.get(),
                        cooldown_every=cool_every, cooldown_minutes=cool_min, dns=self.v_dns.get(),
                        timelimit=TIMELIMITS.get(self.v_time.get()), investigator=self.v_inv.get().strip(),
                        source_name=self.dork_path or "(unsaved list - exact copy saved as dork_list_<stamp>.txt)")
        self.settings.update(cooldown_every=cool_every, cooldown_minutes=cool_min, dns=cfg.dns)
        self.settings.update(investigator=cfg.investigator, backend=cfg.backend,
                             max_results=mx, delay=delay)
        self._save_settings()

        self.tree.delete(*self.tree.get_children())
        self.rows.clear()
        self.all_rows.clear()
        self.stop_flag.clear()
        self.prog.configure(maximum=len(jobs), value=0)
        self.hdr_bar.configure(maximum=len(jobs), value=0)
        self.run = {"t0": time.monotonic(), "total": len(jobs), "done": 0, "flagged": 0, "search_secs": 0.0,
                    "q_t0": None, "wait_until": None, "wait_kind": "", "cfg": cfg, "stopping": False}
        self.hdr_run.pack(side="right", padx=(0, 4), after=self.case_badge)
        self._tick()
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.btn_report.configure(state="disabled")
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

        def work():
            try:
                run_dorks(text, cfg, lambda k, d: self.events.put((k, d)), self.stop_flag)
            except Exception as e:
                self.events.put(("crash", {"error": f"{type(e).__name__}: {e}"}))
        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def _stop(self):
        self.stop_flag.set()
        self.btn_stop.configure(state="disabled")
        self.prog_lbl.config(text="Stopping after the current search… results so far stay in the app.")
        if getattr(self, "run", None):
            self.run["stopping"] = True

    def _poll(self):
        try:
            while True:
                kind, d = self.events.get_nowait()
                self._handle(kind, d)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _handle(self, kind, d):
        if kind == "start":
            self._log(f"Dork Runner v{__version__} | case: {d['case'] or '(none)'} | {d['total']} searches", "head")
            self._log("Results are kept in the app - nothing is saved until you export.\n", "head")
            self.status.set("Running…")
        elif kind == "query_start":
            self.prog_lbl.config(text=f"Searching:  [{d['subject']}]  {d['query']}")
            if getattr(self, "run", None):
                self.run.update(q_t0=time.monotonic(), wait_until=None, wait_kind="")
        elif kind == "result":
            self._add_row(d)
            if getattr(self, "run", None) and d.get("flag_hits") and not d.get("first_seen_row"):
                self.run["flagged"] += 1
        elif kind == "query_done":
            self.prog.configure(value=d["i"])
            self.hdr_bar.configure(value=d["i"])
            if getattr(self, "run", None):
                if self.run["q_t0"]:
                    self.run["search_secs"] += time.monotonic() - self.run["q_t0"]
                self.run.update(done=d["i"], q_t0=None)
                self._update_progress()
            st = d["status"]
            tag = "err" if st.startswith("error") else "zero" if d["count"] == 0 else "ok"
            label = "ERROR" if tag == "err" else f"{d['count']:>3} results"
            tries = f" (after {d['attempts']} tries)" if d.get("attempts", 1) > 1 else ""
            self._log_parts([(f"[{d['i']:>3}/{d['total']}] ", "count"), (f"{label:<11} ", tag),
                             (d["query"], "q" if tag != "zero" else "zero"), (tries, "retry")])
            if tag == "err":
                self._log(f"           {st}", "err")
            if d["count"] == 0:
                self._add_row({"subject": d.get("subject", ""), "query": d["query"], "status": st, "title": "", "url": ""})
        elif kind == "note":
            self._log_parts([("          ↪ ", "retry"), (d["text"], "zero")])
        elif kind == "retry":
            self._log_parts([("          ↻ ", "retry"), (f"retry {d['attempt']}/{d['of']} in {d['seconds']}s", "retry"),
                             (f"  ({d['error'][:90]})", "zero")])
            if getattr(self, "run", None):
                self.run["wait_until"] = time.monotonic() + d["seconds"]
                self.run["wait_kind"] = "retry"
        elif kind == "cooldown":
            mins = d["seconds"] / 60
            self._log(f"\n-- cool-down: pausing {mins:.0f} min after {d['after']} searches to avoid rate limits --\n", "flag")
            self.prog_lbl.config(text=f"Cool-down break after {d['after']} of {d['total']} searches "
                                      "to avoid rate limits. Stop still works.")
            if getattr(self, "run", None):
                self.run["wait_kind"] = "cooldown"
        elif kind == "wait":
            if getattr(self, "run", None):
                self.run["wait_until"] = time.monotonic() + d["seconds"]
                if self.run["wait_kind"] != "cooldown":
                    self.run["wait_kind"] = "delay"
        elif kind == "finished":
            o = d["outputs"]
            self.last_outputs = o
            self._log("")
            self._log(f"{'Stopped early' if o.stopped_early else 'Done'}. {len(o.flagged)} flagged hit(s).", "flag")
            self._log("Not saved yet. Use Export run package… (Run tab) or Export results… (Results tab).", "head")
            self._log("Every hit is a lead: open it, confirm identity, capture URL + date.", "flag")
            self.unsaved = True
            self._finish_ui()
            self.status.set(f"Finished. {len(o.flagged)} flagged hits. Not saved yet - export to keep these results.")
            self.btn_report.configure(state="normal")
            self.v_flagged.set(bool(o.flagged))
            self._apply_filter()
            self.nb.select(self.t_results)
        elif kind == "wr_progress":
            i, n, url, rec = d["i"], d["n"], d["url"], d["rec"]
            self.safety[url] = rec
            self.wr_lbl.config(text=f"Checking {i}/{n}…")
            for iid, row in self.rows.items():
                if row.get("url", "").strip() == url:
                    safety, danger = self._safety(url)
                    self.tree.set(iid, "safety", safety)
                    if danger:
                        self.tree.item(iid, tags=("danger",))
        elif kind == "dc_progress":
            self.domain_safety[d["host"]] = d["rec"]
            self.wr_lbl.config(text=f"Checking domain {d['i']}/{d['n']}…")
            for iid, row in self.rows.items():
                if row.get("url") and hostname(row["url"]) == d["host"]:
                    safety, danger = self._safety(row["url"])
                    self.tree.set(iid, "safety", safety)
                    if danger:
                        self.tree.item(iid, tags=("danger",))
        elif kind == "dc_done":
            self._dc_finished(d)
        elif kind == "wr_done":
            self._wr_finished(d)
        elif kind == "crash":
            self._log("Run failed: " + d["error"], "err")
            self._finish_ui()
            messagebox.showerror(APP_NAME, "The run stopped with an error:\n\n" + d["error"])

    def _finish_ui(self):
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        run = getattr(self, "run", None)
        if run:
            self._update_progress()
            done, total = run["done"], run["total"]
            word = "Stopped" if done < total else "Complete"
            self.prog_big.config(text=f"{word} · {done} / {total} searches · {self._pct(done, total)}%")
            self.prog_time.config(text=f"Took {self._fmt(time.monotonic() - run['t0'])}")
            self.prog_wait.config(text="")
            self.run = None
        self.prog_lbl.config(text="Idle")
        self.hdr_run.pack_forget()
        self.title(f"{APP_NAME} v{__version__}")

    # ------------------------------------------------------------------ progress display
    @staticmethod
    def _pct(done, total):
        return int(round(100 * done / total)) if total else 0

    @staticmethod
    def _fmt(secs: float) -> str:
        secs = max(0, int(secs))
        h, rem = divmod(secs, 3600)
        m, s = divmod(rem, 60)
        return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"

    def _eta(self) -> float | None:
        run = self.run
        done, total, cfg = run["done"], run["total"], run["cfg"]
        left = total - done
        if left <= 0:
            return 0.0
        avg_search = run["search_secs"] / done if done else 2.0
        per = avg_search + cfg.delay + cfg.jitter / 2
        eta = left * per - (cfg.delay + cfg.jitter / 2)  # no wait after the last search
        if cfg.cooldown_every:
            breaks = (total - 1) // cfg.cooldown_every - done // cfg.cooldown_every
            eta += max(0, breaks) * max(0.0, cfg.cooldown_minutes * 60 - cfg.delay)
        if run["wait_until"]:  # we're mid-wait: count the real time left on it instead of a full delay
            eta += max(0.0, run["wait_until"] - time.monotonic()) - (cfg.delay + cfg.jitter / 2)
        return max(0.0, eta)

    def _update_progress(self):
        run = self.run
        if not run:
            return
        done, total = run["done"], run["total"]
        pct = self._pct(done, total)
        self.prog_big.config(text=f"{done} / {total} searches · {pct}%   ·   {run['flagged']} flagged so far")
        eta = self._eta()
        elapsed = time.monotonic() - run["t0"]
        self.prog_time.config(text=f"Elapsed {self._fmt(elapsed)}   ·   About {self._fmt(eta)} left")
        self.hdr_lbl.config(text=f"Running {done}/{total} · {pct}% · ~{self._fmt(eta)} left")
        self.title(f"{pct}% · {APP_NAME} v{__version__}")
        if run["wait_until"]:
            left = max(0.0, run["wait_until"] - time.monotonic())
            if run["wait_kind"] == "cooldown":
                self.prog_wait.config(text=f"⏸  Cool-down break: {self._fmt(left)} left")
            elif run["wait_kind"] == "retry":
                self.prog_wait.config(text=f"↻  Search hit an error - retrying in {left:.0f}s")
            else:
                self.prog_wait.config(text=f"Next search in {left:.0f}s")
        else:
            self.prog_wait.config(text="Stopping…" if run["stopping"] else "")

    def _tick(self):
        if getattr(self, "run", None):
            self._update_progress()
            self.after(500, self._tick)

    # ------------------------------------------------------------------ tab 4: results
    def _tab_results(self):
        tab = ttk.Frame(self.nb, padding=12)
        self.nb.add(tab, text="  5  Results  ")
        self.t_results = tab
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        ttk.Label(bar, text="Filter").pack(side="left")
        self.v_filter = tk.StringVar()
        ttk.Entry(bar, textvariable=self.v_filter, width=30).pack(side="left", padx=(6, 12))
        self.v_subj = tk.StringVar(value="All subjects")
        self.cb_subj = ttk.Combobox(bar, textvariable=self.v_subj, values=["All subjects"], width=26, state="readonly")
        self.cb_subj.pack(side="left")
        self.v_flagged = tk.BooleanVar(value=False)
        self.v_hide_dup = tk.BooleanVar(value=True)
        self.v_hide_empty = tk.BooleanVar(value=bool(self.settings.get("hide_empty", True)))
        ttk.Checkbutton(bar, text="Flagged only", variable=self.v_flagged, command=self._apply_filter).pack(side="left", padx=(12, 0))
        ttk.Checkbutton(bar, text="Hide repeats", variable=self.v_hide_dup, command=self._apply_filter).pack(side="left", padx=(10, 0))
        ttk.Checkbutton(bar, text="Hide zero-result rows", variable=self.v_hide_empty,
                        command=self._toggle_hide_empty).pack(side="left", padx=(10, 0))
        ttk.Button(bar, text="Load past results (CSV)…", command=self._load_csv).pack(side="right")
        self.v_filter.trace_add("write", lambda *_: self._apply_filter())
        self.cb_subj.bind("<<ComboboxSelected>>", lambda _e: self._apply_filter())
        bar2 = ttk.Frame(tab)
        bar2.pack(fill="x", pady=(8, 0))
        ttk.Label(bar2, text="URL safety:").pack(side="left")
        self.v_wr_scope = tk.StringVar(value="All rows shown")
        ttk.Combobox(bar2, textvariable=self.v_wr_scope, values=["All rows shown", "Flagged hits"],
                     width=15, state="readonly").pack(side="left", padx=6)
        self.btn_dc = ttk.Button(bar2, text="🛡  Free domain check", style="Accent.TButton",
                                 command=self._check_domains)
        self.btn_dc.pack(side="left")
        self.btn_wr = ttk.Button(bar2, text="Google Web Risk…", command=self._check_urls)
        self.btn_wr.pack(side="left", padx=(6, 0))
        self.btn_wr_stop = ttk.Button(bar2, text="Stop check", command=self.wr_stop.set, state="disabled")
        self.btn_wr_stop.pack(side="left", padx=6)
        ttk.Button(bar2, text="Export results…", style="Accent.TButton",
                   command=self._export_dialog).pack(side="right")

        self.wr_lbl = ttk.Label(bar2, text="Offline red flags show automatically in the Safety column.",
                                style="Hint.TLabel")
        self.wr_lbl.pack(side="left", padx=8)
        self.res_lbl = ttk.Label(tab, text="No results yet.", style="Hint.TLabel")
        self.res_lbl.pack(anchor="w", pady=(8, 4))

        pane = ttk.PanedWindow(tab, orient="vertical")
        pane.pack(fill="both", expand=True)
        tw = ttk.Frame(pane, style="Card.TFrame")
        cols = ("subject", "rank", "title", "domain", "url", "flags", "safety", "query")
        self.tree = ttk.Treeview(tw, columns=cols, show="headings", selectmode="browse")
        for c, label, w, st in (("subject", "Subject", 140, False), ("rank", "#", 36, False),
                                ("title", "Title", 270, False), ("domain", "Domain", 160, False),
                                ("url", "URL", 320, False),
                                ("flags", "Flags", 110, False), ("safety", "Safety", 250, False),
                                ("query", "Query", 280, False)):
            self.tree.heading(c, text=label, command=lambda c=c: self._sort(c))
            self.tree.column(c, width=w, stretch=st, anchor="center" if c == "rank" else "w")
        ys = ttk.Scrollbar(tw, orient="vertical", command=self.tree.yview)
        xs = ttk.Scrollbar(tw, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)
        self.tree.tag_configure("flagged", background=FLAG_BG, foreground=FLAG_FG)
        self.tree.tag_configure("dup", foreground=DUP_FG)
        self.tree.tag_configure("empty", foreground=DUP_FG)
        self.tree.tag_configure("danger", background=DANGER_BG, foreground=DANGER_FG)
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)
        self.tree.bind("<Double-1>", lambda _e: self._open_selected())
        pane.add(tw, weight=4)

        dw = ttk.Frame(pane, style="Card.TFrame", padding=10)
        self.detail = tk.Text(dw, height=6, wrap="word", relief="flat", font=(self.ui, 10), state="disabled")
        self.detail.tag_configure("t", font=(self.ui, 11, "bold"), foreground=LAVENDER_SOFT)
        self.detail.tag_configure("u", foreground=SEAFOAM)
        self.detail.tag_configure("m", foreground=MUTED, font=(self.ui, 9))
        self.detail.tag_configure("bad", foreground="#ff9c9c", font=(self.ui, 10, "bold"))
        db = ttk.Frame(dw, style="Inner.TFrame")
        db.pack(side="right", fill="y", padx=(10, 0))
        ttk.Button(db, text="Open in browser", style="Accent.TButton", command=self._open_selected).pack(fill="x")
        ttk.Button(db, text="Copy URL", command=self._copy_url).pack(fill="x", pady=6)
        ttk.Label(db, text="Look, don't touch:\nno follows, likes,\nor messages.", style="CardHint.TLabel").pack(anchor="w", pady=(6, 0))
        self.detail.pack(side="left", fill="both", expand=True)
        pane.add(dw, weight=1)

    def _add_row(self, r: dict):
        self.all_rows.append(r)
        if r.get("subject") and r["subject"] not in self.cb_subj["values"]:
            self.cb_subj["values"] = list(self.cb_subj["values"]) + [r["subject"]]
        if self._passes(r):
            self._insert(r)
        self._update_count()

    def _export_package(self, parent=None):
        """Save the full run package (list, CSV, summary, HTML report, hashes) to a folder the user picks."""
        o = self.last_outputs
        if not o:
            messagebox.showinfo(APP_NAME, "Run a search first - the run package is the record of a run.", parent=parent)
            return False
        folder = filedialog.askdirectory(parent=parent or self, title="Choose a folder for the run package",
                                         initialdir=self.settings.get("export_dir") or None, mustexist=False)
        if not folder:
            return False
        clash = [n for n in package_names(o) if os.path.exists(os.path.join(folder, n))]
        if clash and not messagebox.askyesno(APP_NAME, "This run was already saved in that folder:\n\n"
                                             + "\n".join(clash) + "\n\nReplace those files?", parent=parent,
                                             icon="warning", default="no"):
            return False
        try:
            written = write_package(o, folder)
        except OSError as e:
            messagebox.showerror(APP_NAME, f"Could not save the run package.\n\n{e}", parent=parent)
            return False
        self.settings["export_dir"] = folder
        self._save_settings()
        self.unsaved = False
        self.status.set(f"Saved the run package to {folder}")
        self._log(f"Saved run package to {folder}", "head")
        if messagebox.askyesno(APP_NAME, "Saved:\n\n" + "\n".join(os.path.basename(p) for p in written)
                               + f"\n\nin {folder}\n\nOpen the folder?", parent=parent):
            open_path(folder)
        return True

    def _export_dialog(self):
        shown = [self.rows[i] for i in self.tree.get_children() if i in self.rows]
        if not self.all_rows:
            messagebox.showinfo(APP_NAME, "There are no results to export yet.")
            return
        dlg = tk.Toplevel(self)
        dlg.title("Export results")
        dlg.configure(bg=PANEL, padx=20, pady=16)
        dlg.transient(self)
        dlg.resizable(False, False)
        v_scope = tk.StringVar(value="shown")
        v_fmt = tk.StringVar(value="csv")
        v_hash = tk.BooleanVar(value=True)
        ttk.Label(dlg, text="Export results", style="CardH.TLabel").pack(anchor="w")
        ttk.Label(dlg, text="Nothing is saved until you choose a location.", style="CardHint.TLabel").pack(anchor="w", pady=(0, 10))
        ttk.Label(dlg, text="What to export", style="Field.TLabel").pack(anchor="w")
        for val, label in (("shown", f"Rows currently shown ({len(shown)}) - uses your filters"),
                           ("all", f"All results from this run ({len(self.all_rows)}) - includes zero-result searches")):
            ttk.Radiobutton(dlg, text=label, value=val, variable=v_scope, style="Card.TRadiobutton").pack(anchor="w")
        pkg = ttk.Radiobutton(dlg, text="Full run package - search list, results CSV, summary, HTML report, SHA-256 hashes",
                              value="package", variable=v_scope, style="Card.TRadiobutton")
        pkg.pack(anchor="w")
        if not self.last_outputs:
            pkg.configure(state="disabled")
        ttk.Label(dlg, text="Format", style="Field.TLabel").pack(anchor="w", pady=(10, 0))
        for val, label in (("csv", "CSV spreadsheet (opens in Excel)"), ("html", "HTML report (clickable links, printable)")):
            ttk.Radiobutton(dlg, text=label, value=val, variable=v_fmt, style="Card.TRadiobutton").pack(anchor="w")
        ttk.Checkbutton(dlg, text="Also save a SHA-256 hash file next to it", variable=v_hash,
                        style="Plat.TCheckbutton").pack(anchor="w", pady=(10, 0))
        btns = ttk.Frame(dlg, style="Inner.TFrame")
        btns.pack(fill="x", pady=(16, 0))

        def go():
            if v_scope.get() == "package":
                if self._export_package(parent=dlg):
                    dlg.destroy()
                return
            rows = shown if v_scope.get() == "shown" else list(self.all_rows)
            if not rows:
                messagebox.showinfo(APP_NAME, "No rows in that selection.", parent=dlg)
                return
            fmt = v_fmt.get()
            case = self.case_badge.cget("text")
            safe_case = re.sub(r"[^A-Za-z0-9._ -]+", "", case if case != "No case loaded" else "")[:40].strip()
            name = f"dork_export_{safe_case + '_' if safe_case else ''}{time.strftime('%Y-%m-%d_%H%M')}.{fmt}"
            path = filedialog.asksaveasfilename(
                parent=dlg, title="Save export as", initialfile=name, defaultextension=f".{fmt}",
                initialdir=self.settings.get("export_dir") or None,
                filetypes=[("CSV spreadsheet", "*.csv")] if fmt == "csv" else [("HTML report", "*.html")])
            if not path:
                return
            data = [{**r, "safety": self._safety(r.get("url", ""))[0]} for r in rows]
            scope = "rows shown (filtered)" if v_scope.get() == "shown" else "all results"
            try:
                written = export_rows(data, path, case=case if case != "No case loaded" else "", scope=scope,
                                      investigator=self.v_inv.get().strip(), with_hash=v_hash.get())
            except OSError as e:
                messagebox.showerror(APP_NAME, f"Could not save the export.\n\n{e}", parent=dlg)
                return
            self.settings["export_dir"] = os.path.dirname(path)
            self._save_settings()
            if v_scope.get() == "all":
                self.unsaved = False
            dlg.destroy()
            self.status.set(f"Exported {len(rows)} rows to {path}")
            if messagebox.askyesno(APP_NAME, f"Exported {len(rows)} rows:\n\n" + "\n".join(written) +
                                   "\n\nOpen the folder?"):
                open_path(os.path.dirname(path))

        ttk.Button(btns, text="Choose location…", style="Accent.TButton", command=go).pack(side="right")
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="right", padx=8)
        dlg.update_idletasks()
        dlg.geometry(f"+{self.winfo_rootx() + 120}+{self.winfo_rooty() + 140}")
        dlg.grab_set()

    def _toggle_hide_empty(self):
        self.settings["hide_empty"] = self.v_hide_empty.get()
        self._save_settings()
        self._apply_filter()

    def _passes(self, r):
        if self.v_flagged.get() and not r.get("flag_hits"):
            return False
        if self.v_hide_dup.get() and r.get("first_seen_row"):
            return False
        if self.v_hide_empty.get() and not r.get("url"):
            return False
        subj = self.v_subj.get()
        if subj != "All subjects" and r.get("subject") != subj:
            return False
        f = self.v_filter.get().strip().lower()
        if f and f not in " ".join(str(r.get(k, "")) for k in ("title", "url", "snippet", "query", "subject")).lower():
            return False
        return True

    def _safety(self, url: str) -> tuple[str, bool]:
        """Return (text for the Safety column, is_dangerous)."""
        if not url:
            return "", False
        local = local_checks(url)
        wr = self.safety.get(url.strip())
        if wr and wr["threats"]:
            return "⚠ " + ", ".join(THREAT_LABELS.get(t, t) for t in wr["threats"]) + " (Google)", True
        dc = self.domain_safety.get(hostname(url))
        if dc:
            text, bad = domain_summary(dc)
            if bad:
                return text, True
        parts = [domain_summary(dc)[0]] if dc and domain_summary(dc)[0] else []
        if wr and wr["error"]:
            parts.append("check failed")
        elif wr:
            parts.append("✓ no Web Risk match")
        if local:
            parts.append("• " + local[0] + (f" +{len(local) - 1}" if len(local) > 1 else ""))
        return "  ".join(parts), False

    def _insert(self, r):
        safety, danger = self._safety(r.get("url", ""))
        tags = ("danger",) if danger else \
               ("flagged",) if r.get("flag_hits") and not r.get("first_seen_row") else \
               ("dup",) if r.get("first_seen_row") else ("empty",) if not r.get("url") else ()
        title = r.get("title") or (f"({r.get('status', '')})" if not r.get("url") else "")
        iid = self.tree.insert("", "end", values=(r.get("subject", ""), r.get("rank", ""), title,
                                                  r.get("domain", "") or (hostname(r["url"]) if r.get("url") else ""),
                                                  r.get("url", ""), r.get("flag_hits", ""), safety,
                                                  r.get("query", "")), tags=tags)
        self.rows[iid] = r

    def _apply_filter(self):
        self.tree.delete(*self.tree.get_children())
        self.rows.clear()
        for r in self.all_rows:
            if self._passes(r):
                self._insert(r)
        self._update_count()

    def _update_count(self):
        total = sum(1 for r in self.all_rows if r.get("url"))
        flagged = sum(1 for r in self.all_rows if r.get("flag_hits") and not r.get("first_seen_row"))
        self.res_lbl.config(text=f"{total} results · {flagged} flagged · {len(self.rows)} rows shown  "
                                 "—  double-click a row to open it. Every hit is a lead until you verify and capture it.")

    def _sort(self, col):
        items = [(self.tree.set(i, col), i) for i in self.tree.get_children("")]
        rev = getattr(self, "_sort_rev", False) if getattr(self, "_sort_col", None) == col else False
        key = (lambda x: int(x[0]) if str(x[0]).isdigit() else 0) if col == "rank" else (lambda x: str(x[0]).lower())
        items.sort(key=key, reverse=rev)
        for n, (_, i) in enumerate(items):
            self.tree.move(i, "", n)
        self._sort_col, self._sort_rev = col, not rev

    def _selected(self):
        sel = self.tree.selection()
        return self.rows.get(sel[0]) if sel else None

    def _show_detail(self, _e=None):
        r = self._selected()
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if r:
            self.detail.insert("end", (r.get("title") or r.get("status", "")) + "\n", "t")
            if r.get("url"):
                self.detail.insert("end", r["url"] + "\n", "u")
            if r.get("snippet"):
                self.detail.insert("end", r["snippet"] + "\n")
            meta = f"Query: {r.get('query', '')}   ·   Subject: {r.get('subject', '')}"
            if r.get("flag_hits"):
                meta += f"   ·   Flags: {r['flag_hits']}"
            if r.get("run_timestamp"):
                meta += f"   ·   Searched: {r['run_timestamp']}"
            self.detail.insert("end", meta, "m")
            url = r.get("url", "")
            wr = self.safety.get(url.strip()) if url else None
            notes = local_checks(url)
            dc = self.domain_safety.get(hostname(url)) if url else None
            if wr or notes or dc:
                self.detail.insert("end", "\n")
            if dc:
                text, bad = domain_summary(dc)
                reg = f" · registered {dc['registered']}" if dc.get("registered") else ""
                self.detail.insert("end", f"Domain check ({hostname(url)}): {text or 'no verdict'}{reg} "
                                          f"· Quad9 {dc['quad9'] or '-'}, Cloudflare {dc['cloudflare'] or '-'} "
                                          f"(checked {dc['checked_at']})\n", "bad" if bad else "m")
            if wr and wr["threats"]:
                self.detail.insert("end", "Google Web Risk: " + ", ".join(THREAT_LABELS.get(t, t) for t in wr["threats"])
                                   + f" (checked {wr['checked_at']}). Do not open outside an isolated VM.\n", "bad")
            elif wr and wr["error"]:
                self.detail.insert("end", f"Web Risk check failed: {wr['error']}\n", "m")
            elif wr:
                self.detail.insert("end", f"Google Web Risk: no match (checked {wr['checked_at']}). "
                                          "Not a guarantee of safety.\n", "m")
            if notes:
                self.detail.insert("end", "Offline red flags: " + "; ".join(notes), "m")
        self.detail.configure(state="disabled")

    def _open_selected(self):
        r = self._selected()
        if r and is_web_url(r.get("url", "")):
            url = r["url"].strip()
            wr = self.safety.get(url)
            if wr and wr["threats"]:
                if not messagebox.askyesno(APP_NAME, "Google Web Risk lists this page as "
                                           + ", ".join(THREAT_LABELS.get(t, t) for t in wr["threats"]) +
                                           ".\n\nOnly open it inside an isolated investigation VM. Open anyway?",
                                           icon="warning", default="no"):
                    return
            elif self.domain_safety.get(hostname(url), {}).get("blocked"):
                if not messagebox.askyesno(APP_NAME, "This domain is on a malicious-domain blocklist (Quad9/Cloudflare)."
                                           "\n\nOnly open it inside an isolated investigation VM. Open anyway?",
                                           icon="warning", default="no"):
                    return
            elif "direct file download" in local_checks(url):
                if not messagebox.askyesno(APP_NAME, "This link points straight at a file download.\n"
                                           "Open it only in an isolated VM. Continue?", icon="warning", default="no"):
                    return
            webbrowser.open(url)
        elif r and r.get("url"):
            self.status.set("Not opened: only http(s) links are opened from results.")

    def _copy_url(self):
        r = self._selected()
        if r and r.get("url"):
            self.clipboard_clear()
            self.clipboard_append(r["url"])
            self.status.set("URL copied.")

    def _load_csv(self):
        path = filedialog.askopenfilename(title="Open a dork_results CSV", initialdir=self.v_out.get() or None,
                                          filetypes=[("Dork results", "dork_results_*.csv"), ("CSV", "*.csv")])
        if not path:
            return
        try:
            rows = list(load_results_csv(path))
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not read that CSV.\n\n{e}")
            return
        self.all_rows = rows
        self.cb_subj["values"] = ["All subjects"] + sorted({r.get("subject", "") for r in rows if r.get("subject")})
        self._apply_filter()
        self.status.set(f"Loaded {path} (read-only view - the CSV itself is not changed).")

    # ------------------------------------------------------------------ URL safety (Google Web Risk)
    def _scope_urls(self):
        scope_flagged = self.v_wr_scope.get() == "Flagged hits"
        pool = self.all_rows if scope_flagged else list(self.rows.values())
        return list(dict.fromkeys(r["url"].strip() for r in pool if is_web_url(r.get("url", ""))
                                  and (r.get("flag_hits") or not scope_flagged)))

    def _check_domains(self):
        if (self.wr_worker and self.wr_worker.is_alive()):
            return
        urls = self._scope_urls()
        hosts = list(dict.fromkeys(hostname(u) for u in urls))
        if not hosts:
            messagebox.showinfo(APP_NAME, "No web links to check in that scope.")
            return
        if not messagebox.askyesno(APP_NAME, f"Check {len(hosts)} domain(s) for free?\n\n"
                                             "Only the domain names (like example.com) are sent, over HTTPS, to Quad9 and "
                                             "Cloudflare's malicious-domain blocklists and to the public RDAP registry for "
                                             "registration dates. Full links are never sent.\n\n"
                                             "'Not on blocklists' is not proof a site is safe."):
            return
        self.wr_stop.clear()
        for b in (self.btn_dc, self.btn_wr):
            b.configure(state="disabled")
        self.btn_wr_stop.configure(state="normal")
        case = self.case_badge.cget("text")

        def work():
            res = check_domains(urls, lambda i, n, h, rec: self.events.put(
                ("dc_progress", {"i": i, "n": n, "host": h, "rec": rec})), self.wr_stop)
            self.events.put(("dc_done", {"results": res, "case": case, "asked": len(hosts)}))
        self.wr_worker = threading.Thread(target=work, daemon=True)
        self.wr_worker.start()

    def _dc_finished(self, d):
        for b in (self.btn_dc, self.btn_wr):
            b.configure(state="normal")
        self.btn_wr_stop.configure(state="disabled")
        res = d["results"]
        blocked = sum(1 for r in res.values() if r.get("blocked"))
        new = sum(1 for r in res.values() if r.get("age_days") is not None and r["age_days"] < 90)
        failed = sum(1 for r in res.values() if r["quad9"] == "error" and r["cloudflare"] == "error")
        saved = "\n\nNothing was saved to disk. Use Export results… to keep these with your results."
        msg = (f"Checked {len(res)} of {d['asked']} domain(s): {blocked} on a malicious-domain blocklist, "
               f"{new} registered in the last 90 days, {failed} could not be checked.")
        self.wr_lbl.config(text=msg)
        self._apply_filter()
        (messagebox.showwarning if blocked else messagebox.showinfo)(APP_NAME, msg + saved)

    def _check_urls(self):
        if self.wr_worker and self.wr_worker.is_alive():
            return
        urls = self._scope_urls()
        if not urls:
            messagebox.showinfo(APP_NAME, "No http(s) URLs to check in that scope.")
            return
        key = os.environ.get(ENV_KEY) or self._wr_key
        if not key:
            key = simpledialog.askstring(
                APP_NAME, "Google Web Risk API key\n\nUsed for this session only and never saved to disk.\n"
                          f"(To skip this prompt, set the {ENV_KEY} environment variable.)", show="•", parent=self)
            if not key:
                return
            self._wr_key = key.strip()
            key = self._wr_key
        if not messagebox.askyesno(APP_NAME, f"Send {len(urls)} unique URL(s) to Google Web Risk?\n\n"
                                             "Google receives each full URL. Nothing else from the case is sent.\n"
                                             "A 'no match' is not proof a page is safe."):
            return
        self.wr_stop.clear()
        for b in (self.btn_dc, self.btn_wr):
            b.configure(state="disabled")
        self.btn_wr_stop.configure(state="normal")
        case = self.case_badge.cget("text")

        def work():
            res = check_urls(urls, key, lambda i, n, u, rec: self.events.put(
                ("wr_progress", {"i": i, "n": n, "url": u, "rec": rec})), self.wr_stop)
            self.events.put(("wr_done", {"results": res, "case": case, "asked": len(urls)}))
        self.wr_worker = threading.Thread(target=work, daemon=True)
        self.wr_worker.start()

    def _wr_finished(self, d):
        for b in (self.btn_dc, self.btn_wr):
            b.configure(state="normal")
        self.btn_wr_stop.configure(state="disabled")
        res = d["results"]
        hits = sum(1 for r in res.values() if r["threats"])
        errs = [r["error"] for r in res.values() if r["error"]]
        if errs and len(errs) == len(res):
            self._wr_key = None if "HTTP 4" in errs[0] else self._wr_key  # bad key: ask again next time
            self.wr_lbl.config(text="Check failed - see message.")
            messagebox.showerror(APP_NAME, "Web Risk check failed:\n\n" + errs[0] +
                                 "\n\nCheck that the key is right, the Web Risk API is enabled for its project, "
                                 "and billing is set up in Google Cloud.")
            return
        saved = "\n\nNothing was saved to disk. Use Export results… to keep these with your results."
        msg = (f"Checked {len(res)} of {d['asked']} URL(s): {hits} listed by Google Web Risk, "
               f"{len(errs)} error(s).")
        self.wr_lbl.config(text=msg)
        self._apply_filter()
        (messagebox.showwarning if hits else messagebox.showinfo)(APP_NAME, msg + saved)

    # ------------------------------------------------------------------ settings / close
    def _load_settings(self):
        try:
            return json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_settings(self):
        try:
            SETTINGS_PATH.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")
        except OSError as e:
            self.status.set(f"Could not save settings: {e}")

    def _on_close(self):
        if self.unsaved and not (self.worker and self.worker.is_alive()):
            if not messagebox.askyesno(APP_NAME, "This run's results haven't been exported and will be lost.\n\n"
                                                 "Close anyway?", icon="warning", default="no"):
                return
        if self.worker and self.worker.is_alive():
            if not messagebox.askyesno(APP_NAME, "A run is in progress. Stop it and close?\n"
                                                 "(Results from this run haven't been exported and will be lost.)"):
                return
            self.stop_flag.set()
            self.worker.join(timeout=5)
        if self.dirty and self.editor.get("1.0", "end").strip():
            ans = messagebox.askyesnocancel(APP_NAME, "Save changes to the dork list before closing?")
            if ans is None or (ans and not self._save_dorks()):
                return
        self.destroy()


def _windows_identity():
    """Give the app its own taskbar identity so Windows shows the Dork Runner icon, not Python's."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("eliza-commit5.DorkRunner")
    except Exception:  # nosec B110 - cosmetic only
        pass


def main():
    if sys.platform.startswith("win"):
        try:  # crisp text on high-DPI screens
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass  # older Windows: default scaling is fine
    _windows_identity()
    App().mainloop()


if __name__ == "__main__":
    main()
