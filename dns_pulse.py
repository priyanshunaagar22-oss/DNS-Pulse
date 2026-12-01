#!/usr/bin/env python3
"""
DNS Pulse - DNS Tunneling & Beaconing Anomaly Detector
======================================================
A compact, explainable DNS anomaly detector with a built-in traffic simulator.
Pure standard library + tkinter.  `scapy` is OPTIONAL (pcap loading / live capture).

RUN IT IN 30 SECONDS
--------------------
    python dns_pulse.py                 # launch the app
    python dns_pulse.py --selftest      # headless engine check (no GUI needed)

    1. Scenario = "Mixed demo (all threats)", Speed = "5x".
    2. Click  "Run Simulation".  Domains stream in and are re-scored live.
    3. The top-risk domain auto-opens in the Inspector (score gauge, triggered
       indicators with plain-English "why it matters", interval chart, samples).
    Optional:  pip install scapy  ->  "Load PCAP" / "Live capture" buttons work.
               (Live capture needs admin/root + Npcap/libpcap; the app degrades
               gracefully with a friendly message if that is not available.)

HOW SCORING WORKS  (every point is explainable; final score 0-100)
------------------------------------------------------------------
Events are grouped by registrable parent domain (e.g. a.b.evil.xyz -> evil.xyz).

DNS TUNNELING  (max 95 pts, needs >= 5 queries with subdomains)
  * Long labels      avg longest subdomain label  >=40 / >=28 / >=20 chars   20/14/8
  * High entropy     mean Shannon entropy of subdomain chars >=4.0/3.5/3.1   25/17/8
  * Encoded-looking  share of queries with base32/hex/base64-like labels     15/8
  * Unusual types    share of TXT / NULL / ANY / KEY queries >=50% / >=20%   15/8
  * Many unique subs distinct subdomains >=40 / >=15 / >=8 (and mostly unique) 20/14/7

C2 BEACONING   (max 85 pts, needs >= 6 timed "bursts")
  * Regularity       jitter = stdev(interval)/mean(interval): <10% / <20% / <30% / <40%
                                                                           45/36/24/10
  * Repetitions      >=20 / >=10 / >=6 check-ins                           15/10/5
  * Tiny, steady     query-size variation <5% / <15% / <30%                15/10/4
  * Fixed hostname   few distinct FQDNs across all queries                  10/5
  (A + AAAA lookups within 250 ms count as ONE burst. Beaconing score is scaled
   x0.3 for a small allow-list of known-good domains, e.g. NTP/update checks.)

VERDICT
  score = max(tunnel, beacon) + 0.25 * min(tunnel, beacon), capped at 100
  HIGH >= 70  |  MEDIUM >= 40  |  LOW < 40
"""
from __future__ import annotations

import collections
import importlib.util
import json
import math
import os
import queue
import random
import re
import statistics
import sys
import threading
import time
from dataclasses import dataclass, asdict, field

# ----------------------------------------------------------------------------
# Optional scapy (detected cheaply; imported lazily so startup stays fast)
# ----------------------------------------------------------------------------
HAVE_SCAPY = importlib.util.find_spec("scapy") is not None
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX",
          16: "TXT", 25: "KEY", 28: "AAAA", 33: "SRV", 48: "DNSKEY", 65: "HTTPS", 255: "ANY"}

# ----------------------------------------------------------------------------
# Data model
# ----------------------------------------------------------------------------
@dataclass
class DNSEvent:
    ts: float          # seconds (epoch or simulated)
    src: str           # client IP
    qname: str         # fully-qualified name, lower-case, no trailing dot
    qtype: str         # "A", "TXT", ...
    size: int          # packet / payload size in bytes


@dataclass
class Indicator:
    kind: str          # "tunnel" | "beacon" | "info"
    title: str
    detail: str        # what we measured
    why: str           # why it matters
    points: int
    max_points: int


@dataclass
class DomainReport:
    domain: str
    score: int
    severity: str      # HIGH | MEDIUM | LOW
    verdict: str
    tunnel_score: int
    beacon_score: int
    queries: int
    unique_subs: int
    indicators: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    samples: list = field(default_factory=list)


# ----------------------------------------------------------------------------
# Detection engine
# ----------------------------------------------------------------------------
MULTI_TLDS = {"co.uk", "org.uk", "ac.uk", "com.au", "co.in", "ac.in", "gov.in", "co.jp",
              "com.br", "co.za", "co.nz", "com.cn"}
UNUSUAL_TYPES = {"TXT", "NULL", "ANY", "KEY", "DNSKEY"}
# Known-good periodic traffic (NTP, update checks).  Only dampens *beaconing*; tunneling
# is never excused because attackers happily abuse trusted-looking parents.
TRUSTED_PERIODIC = {"windows.com", "microsoft.com", "google.com", "apple.com", "ubuntu.com",
                    "cloudflare.com", "github.com", "mozilla.org", "pool.ntp.org"}


def split_domain(qname: str) -> tuple[str, str]:
    """'a.b.evil.xyz' -> ('a.b', 'evil.xyz').  Lightweight (no public-suffix list)."""
    labels = qname.lower().rstrip(".").split(".")
    if len(labels) <= 2:
        return "", ".".join(labels)
    n = 3 if ".".join(labels[-2:]) in MULTI_TLDS else 2
    if len(labels) <= n:
        return "", ".".join(labels)
    return ".".join(labels[:-n]), ".".join(labels[-n:])


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(s).values())


def encoded_like(label: str) -> bool:
    """Long, high-entropy label containing digits -> looks like base32/hex/base64 payload."""
    return len(label) >= 16 and shannon(label) >= 3.3 and any(ch.isdigit() for ch in label)


def tier(value: float, tiers) -> int:
    for threshold, pts in tiers:
        if value >= threshold:
            return pts
    return 0


def sev_of(score: int) -> str:
    return "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"


def mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def analyze_domain(base: str, events: list) -> DomainReport:
    evs = sorted(events, key=lambda e: e.ts)
    n = len(evs)
    subs = [split_domain(e.qname)[0] for e in evs]
    sub_evs = [s for s in subs if s]
    m = len(sub_evs)
    inds: list[Indicator] = []
    stats: dict = {"types": dict(collections.Counter(e.qtype for e in evs)),
                   "sources": len({e.src for e in evs})}

    # ---- DNS tunneling signals -------------------------------------------------
    tunnel = 0
    unique_subs = len(set(sub_evs))
    if m >= 5:
        longest = [max(len(l) for l in s.split(".")) for s in sub_evs]
        avg_long, max_long = mean(longest), max(longest)
        flat = [s.replace(".", "") for s in sub_evs]
        ents = [shannon(f) for f in flat if len(f) >= 8]
        avg_ent = mean(ents)
        enc_ratio = sum(any(encoded_like(l) for l in s.split(".")) for s in sub_evs) / m
        unusual = sum(e.qtype in UNUSUAL_TYPES for e in evs) / n
        uratio = unique_subs / m
        stats.update(avg_label=round(avg_long, 1), max_label=max_long,
                     entropy=round(avg_ent, 2), unusual_share=round(unusual, 2))

        p = tier(avg_long, [(40, 20), (28, 14), (20, 8)])
        if p:
            inds.append(Indicator("tunnel", "Unusually long subdomain labels",
                f"Longest label averages {avg_long:.0f} chars (max {max_long}); normal hostnames are usually under 15.",
                "Tunnels pack encoded data into subdomains. A DNS label holds up to 63 chars, so exfiltration tools fill them.",
                p, 20)); tunnel += p
        p = tier(avg_ent, [(4.0, 25), (3.5, 17), (3.1, 8)])
        if p:
            inds.append(Indicator("tunnel", "High-entropy (random-looking) subdomains",
                f"Mean Shannon entropy is {avg_ent:.2f} bits/char; readable names sit near 2.5-3.2.",
                "Encrypted or compressed payloads look like random characters, unlike human-chosen hostnames.",
                p, 25)); tunnel += p
        p = tier(enc_ratio, [(0.6, 15), (0.3, 8)])
        if p:
            inds.append(Indicator("tunnel", "Base32 / hex / base64-style labels",
                f"{enc_ratio:.0%} of queries carry long labels that look like encoded data.",
                "Encoding binary data into DNS-safe characters is the signature of tools such as iodine or dnscat2.",
                p, 15)); tunnel += p
        p = tier(unusual, [(0.5, 15), (0.2, 8)]) if n >= 5 else 0
        if p:
            inds.append(Indicator("tunnel", "Unusual record types (TXT / NULL)",
                f"{unusual:.0%} of queries use TXT/NULL/ANY records.",
                "TXT and NULL records carry larger payloads, so tunnels use them to move data in both directions.",
                p, 15)); tunnel += p
        p = tier(unique_subs, [(40, 20), (15, 14), (8, 7)]) if uratio >= 0.6 else 0
        if p:
            inds.append(Indicator("tunnel", "Many unique subdomains for one parent",
                f"{unique_subs} distinct subdomains under {base} ({uratio:.0%} of queries are unique).",
                "Each chunk of stolen data needs its own name (to dodge DNS caching), so unique names explode.",
                p, 20)); tunnel += p

    # ---- C2 beaconing signals --------------------------------------------------
    beacon = 0
    bursts, bsizes = [], []
    for e in evs:                       # collapse A+AAAA pairs etc. into one "burst"
        if not bursts or e.ts - bursts[-1] > 0.25:
            bursts.append(e.ts); bsizes.append(e.size)
    intervals = [b - a for a, b in zip(bursts, bursts[1:])]
    stats["bursts"] = len(bursts)
    stats["intervals"] = [round(x, 3) for x in intervals[-60:]]
    if len(bursts) >= 6:
        mi = mean(intervals)
        sd = statistics.pstdev(intervals)
        cv = sd / mi if mi else 9.9
        stats.update(mean_interval=round(mi, 3), stdev_interval=round(sd, 3), jitter=round(cv, 3))
        reg = 0
        if mi >= 0.5:
            reg = 45 if cv < 0.10 else 36 if cv < 0.20 else 24 if cv < 0.30 else 10 if cv < 0.40 else 0
        if reg:
            inds.append(Indicator("beacon", "Regular, low-jitter cadence",
                f"{len(bursts)} callbacks roughly every {mi:.1f}s with only {cv*100:.0f}% jitter (std dev {sd:.2f}s).",
                "People and apps query at irregular moments. Malware on a timer 'phones home' at a steady beat.",
                reg, 45)); beacon += reg
            p = tier(len(bursts), [(20, 15), (10, 10), (6, 5)])
            inds.append(Indicator("beacon", "Sustained repetition",
                f"{len(bursts)} check-ins observed in a row.",
                "A rhythm repeated this many times is very unlikely to be coincidence.", p, 15)); beacon += p
            ms = mean(bsizes)
            scv = statistics.pstdev(bsizes) / ms if ms else 9.9
            p = 15 if scv < 0.05 else 10 if scv < 0.15 else 4 if scv < 0.30 else 0
            if p:
                inds.append(Indicator("beacon", "Small, consistent query size",
                    f"Queries average {ms:.0f} bytes with {scv*100:.0f}% variation.",
                    "Heartbeats are tiny and near-identical; real browsing produces widely varying sizes.",
                    p, 15)); beacon += p
            uf = len({e.qname for e in evs}) / n
            p = 10 if uf <= 0.2 else 5 if uf <= 0.5 else 0
            if p:
                inds.append(Indicator("beacon", "Same hostname, again and again",
                    f"Only {len({e.qname for e in evs})} distinct hostname(s) across {n} queries.",
                    "Beacons reuse one fixed command-and-control hostname.", p, 10)); beacon += p
            if base in TRUSTED_PERIODIC:
                beacon = int(beacon * 0.3)
                inds.append(Indicator("info", f"Known-good domain ({base})",
                    "Beaconing score reduced to 30%.",
                    "Periodic NTP / update checks to well-known services are expected and usually benign.", 0, 0))

    tunnel, beacon = min(tunnel, 100), min(beacon, 100)
    score = min(100, round(max(tunnel, beacon) + 0.25 * min(tunnel, beacon)))
    sev = sev_of(score)
    dom = "tunnel" if tunnel >= beacon else "beacon"
    verdict = "Looks normal" if sev == "LOW" else {
        ("tunnel", "HIGH"): "Likely DNS tunneling", ("tunnel", "MEDIUM"): "Possible DNS tunneling",
        ("beacon", "HIGH"): "Likely C2 beaconing", ("beacon", "MEDIUM"): "Possible C2 beaconing"}[(dom, sev)]
    if not inds:
        inds.append(Indicator("info", "No anomalies triggered",
                              "Length, entropy, record types and timing all look ordinary.",
                              "Irregular timing and short, readable names are typical of normal user traffic.", 0, 0))
    uniq = list(dict.fromkeys(e.qname for e in evs))
    samples = sorted(uniq, key=len, reverse=True)[:5] if tunnel >= beacon else uniq[:5]
    return DomainReport(base, score, sev, verdict, tunnel, beacon, n, unique_subs, inds, stats, samples)


def analyze_all(events) -> list:
    groups = collections.defaultdict(list)
    for e in events:
        groups[split_domain(e.qname)[1]].append(e)
    return sorted((analyze_domain(d, v) for d, v in groups.items()), key=lambda r: (-r.score, -r.queries))


# ----------------------------------------------------------------------------
# Built-in traffic simulator (offline, deterministic enough for a live demo)
# ----------------------------------------------------------------------------
BENIGN_HOSTS = ["www.google.com", "mail.google.com", "github.com", "api.github.com", "www.youtube.com",
                "i.ytimg.com", "www.microsoft.com", "outlook.office365.com", "en.wikipedia.org",
                "upload.wikimedia.org", "slack.com", "zoom.us", "www.cloudflare.com", "www.nytimes.com",
                "open.spotify.com", "cdn.jsdelivr.net", "stackoverflow.com", "www.python.org"]
SCENARIOS = {
    "Mixed demo (all threats)": {"tunnel", "beacon"},
    "Normal traffic only": set(),
    "DNS tunneling attack": {"tunnel"},
    "C2 beaconing attack": {"beacon"},
}


def _b32(rng, nbytes):
    import base64
    return base64.b32encode(bytes(rng.getrandbits(8) for _ in range(nbytes))).decode().lower().rstrip("=")


def sim_normal(t0, rng, span=90.0):
    ev = []
    for _ in range(150):                     # irregular human/app browsing
        ev.append(DNSEvent(t0 + rng.uniform(0, span), f"10.0.0.{rng.randint(11, 40)}", rng.choice(BENIGN_HOSTS),
                           rng.choice(["A", "A", "AAAA", "HTTPS"]), rng.randint(54, 92)))
    t = t0 + rng.uniform(0, 3)               # benign periodic: NTP sync (shows false-positive handling)
    while t < t0 + span:
        ev.append(DNSEvent(t, "10.0.0.5", "time.windows.com", "A", 62))
        t += 8 * rng.uniform(0.97, 1.03)
    return ev


def sim_tunnel(t0, rng):
    ev, t = [], t0 + rng.uniform(5, 10)
    for i in range(60):                      # base32 exfiltration, TXT/NULL heavy
        qt = rng.choices(["TXT", "NULL", "A", "CNAME"], [55, 10, 20, 15])[0]
        ev.append(DNSEvent(t, "10.0.0.23", f"{_b32(rng, rng.randint(26, 32))}.{i:04x}.updates-cdn-sync.xyz",
                           qt, rng.randint(110, 240)))
        t += rng.expovariate(1 / 0.4)
    t = t0 + rng.uniform(20, 30)
    for _ in range(14):                      # slower hex-encoded trickle -> MEDIUM
        qt = rng.choices(["TXT", "A", "AAAA"], [40, 40, 20])[0]
        ev.append(DNSEvent(t, "10.0.0.31", f"{rng.getrandbits(128):032x}.cache-node7.info", qt, rng.randint(90, 150)))
        t += rng.expovariate(1 / 1.5)
    return ev


def sim_beacon(t0, rng):
    ev, t = [], t0 + rng.uniform(2, 6)
    for _ in range(24):                      # tight ~3 s heartbeat, ~5% jitter -> HIGH
        ev.append(DNSEvent(t, "10.0.0.17", "gw.cloud-sync-svc.net", "A", rng.randint(72, 76)))
        t += 3.0 * rng.uniform(0.92, 1.08)
    t = t0 + rng.uniform(8, 14)
    for _ in range(14):                      # evasive ~4 s beacon with heavy jitter -> MEDIUM
        ev.append(DNSEvent(t, "10.0.0.44", "ping.weather-widget-api.com", "A", rng.randint(60, 100)))
        t += 4.0 * rng.uniform(0.65, 1.35)
    return ev


def build_scenario(mode, t0=None, seed=None):
    rng = random.Random(seed)
    t0 = time.time() if t0 is None else t0
    ev = sim_normal(t0, rng)
    flags = SCENARIOS.get(mode, set())
    if "tunnel" in flags:
        ev += sim_tunnel(t0, rng)
    if "beacon" in flags:
        ev += sim_beacon(t0, rng)
    return sorted(ev, key=lambda e: e.ts)


# ----------------------------------------------------------------------------
# Optional scapy helpers
# ----------------------------------------------------------------------------
_SC = None


def _scapy():
    global _SC
    if _SC is None:
        import logging
        logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
        from scapy.all import DNS, DNSQR, IP, IPv6  # noqa
        _SC = (DNS, DNSQR, IP, IPv6)
    return _SC


def pkt_to_event(pkt):
    DNS, DNSQR, IP, IPv6 = _scapy()
    if not (pkt.haslayer(DNS) and pkt.haslayer(DNSQR)) or pkt[DNS].qr != 0:
        return None
    q = pkt[DNSQR]
    name = q.qname.decode(errors="ignore") if isinstance(q.qname, bytes) else str(q.qname)
    src = pkt[IP].src if pkt.haslayer(IP) else pkt[IPv6].src if pkt.haslayer(IPv6) else "?"
    return DNSEvent(float(pkt.time), src, name.rstrip(".").lower(), QTYPES.get(q.qtype, str(q.qtype)), len(pkt))


# ============================================================================
# GUI
# ============================================================================
BG, CARD, BORDER, TEXT, MUTED = "#F4F6F9", "#FFFFFF", "#E2E8F0", "#0F172A", "#475569"
COBALT, EMERALD, AMBER, CRIMSON = "#1D4ED8", "#059669", "#D97706", "#DC2626"
SEV_COLOR = {"HIGH": CRIMSON, "MEDIUM": AMBER, "LOW": EMERALD}
SEV_TINT = {"HIGH": "#FEF2F2", "MEDIUM": "#FFFBEB", "LOW": CARD}
SOFT = {CRIMSON: "#FEE2E2", AMBER: "#FEF3C7", EMERALD: "#D1FAE5", COBALT: "#DBEAFE"}
KIND_COLOR = {"tunnel": CRIMSON, "beacon": AMBER, "info": COBALT}
KIND_LABEL = {"tunnel": "TUNNELING SIGNAL", "beacon": "BEACONING SIGNAL", "info": "CONTEXT"}
SPEEDS = {"Instant": 0, "5x": 5, "1x (real time)": 1}
F: dict = {}


def init_fonts(tkfont):
    avail = set(tkfont.families())
    pick = lambda fams, d: next((f for f in fams if f in avail), d)
    ui = pick(["Segoe UI", "Inter", "SF Pro Text", "Helvetica Neue", "DejaVu Sans"], "TkDefaultFont")
    mono = pick(["Cascadia Mono", "Consolas", "Menlo", "DejaVu Sans Mono"], "TkFixedFont")
    F.update(ui=(ui, 10), small=(ui, 9), smallb=(ui, 9, "bold"), bold=(ui, 10, "bold"), h2=(ui, 12, "bold"),
             title=(ui, 19, "bold"), big=(ui, 26, "bold"), kpi=(ui, 22, "bold"), mono=(mono, 9))


def run_gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, font as tkfont

    class Btn(tk.Label):
        """Flat label-button: identical look on Windows / macOS / Linux."""
        def __init__(self, master, text, cmd, kind="secondary"):
            super().__init__(master, text=text, font=F["bold"], padx=14, pady=7, cursor="hand2",
                             highlightthickness=1, bd=0)
            self.kind, self.cmd, self.on = kind, cmd, True
            self._paint(False)
            self.bind("<Enter>", lambda e: self._paint(True))
            self.bind("<Leave>", lambda e: self._paint(False))
            self.bind("<Button-1>", lambda e: self.cmd() if self.on else None)

        def _paint(self, hover):
            if not self.on:
                self.config(bg="#F1F5F9", fg="#94A3B8", highlightbackground=BORDER, cursor="arrow")
            elif self.kind == "primary":
                self.config(bg="#1E40AF" if hover else COBALT, fg="white", highlightbackground=COBALT, cursor="hand2")
            else:
                self.config(bg="#F1F5F9" if hover else CARD, fg=CRIMSON if self.kind == "danger" else TEXT,
                            highlightbackground=BORDER, cursor="hand2")

        def enable(self, on):
            self.on = on
            self._paint(False)

    class ScrollFrame(tk.Frame):
        def __init__(self, master, bg):
            super().__init__(master, bg=bg)
            self.cv = tk.Canvas(self, bg=bg, highlightthickness=0)
            sb = ttk.Scrollbar(self, orient="vertical", command=self.cv.yview)
            self.inner = tk.Frame(self.cv, bg=bg)
            self.win = self.cv.create_window((0, 0), window=self.inner, anchor="nw")
            self.cv.configure(yscrollcommand=sb.set)
            self.cv.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            self.inner.bind("<Configure>", lambda e: self.cv.configure(scrollregion=self.cv.bbox("all")))
            self.cv.bind("<Configure>", lambda e: self.cv.itemconfigure(self.win, width=e.width))
            for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                self.bind_all(ev, self._wheel, add="+")

        def _wheel(self, e):
            w = self.winfo_containing(*self.winfo_pointerxy())
            while w is not None and w is not self:
                w = w.master
            if w is self:
                self.cv.yview_scroll(-2 if (e.num == 4 or e.delta > 0) else 2, "units")

    def card(parent, **kw):
        return tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1, **kw)

    def draw_gauge(cv, score, color):
        cv.delete("all")
        W = int(cv["width"]); p = 10
        cv.create_arc(p, p, W - p, W - p, start=225, extent=-270, style="arc", width=11, outline=BORDER)
        if score > 0:
            cv.create_arc(p, p, W - p, W - p, start=225, extent=-270 * score / 100, style="arc", width=11, outline=color)
        cv.create_text(W / 2, W / 2 - 4, text=str(score), font=F["big"], fill=TEXT)
        cv.create_text(W / 2, W / 2 + 24, text="/ 100", font=F["small"], fill=MUTED)

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("DNS Pulse - DNS Tunneling & Beaconing Anomaly Detector")
            self.geometry("1260x780"); self.minsize(1040, 660); self.configure(bg=BG)
            init_fonts(tkfont)
            self.q = queue.Queue(); self.stop_evt = threading.Event(); self.busy = None
            self.by_domain, self.reports, self.dirty = {}, {}, set()
            self.total, self.shown_key, self.auto_done, self.cur = 0, None, False, None
            self._style(); self._build()
            self.after(300, self._tick)

        # ------------------------------------------------------------- layout
        def _style(self):
            s = ttk.Style(self)
            s.theme_use("clam")
            s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT, rowheight=32,
                        borderwidth=0, font=F["ui"])
            s.configure("Treeview.Heading", background="#F8FAFC", foreground=MUTED, relief="flat",
                        font=F["smallb"], padding=(8, 6))
            s.map("Treeview", background=[("selected", "#DBEAFE")], foreground=[("selected", TEXT)])
            s.map("Treeview.Heading", background=[("active", "#F1F5F9")])
            s.configure("TCombobox", fieldbackground=CARD, background=CARD, foreground=TEXT, bordercolor=BORDER,
                        arrowcolor=MUTED, padding=4)
            s.configure("Vertical.TScrollbar", background="#CBD5E1", troughcolor=CARD, bordercolor=CARD,
                        arrowcolor=MUTED, relief="flat")

        def _build(self):
            self.grid_columnconfigure(0, weight=1); self.grid_rowconfigure(3, weight=1)
            # header
            h = tk.Frame(self, bg=BG); h.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 8))
            logo = tk.Canvas(h, width=34, height=34, bg=BG, highlightthickness=0); logo.pack(side="left")
            logo.create_rectangle(0, 0, 34, 34, fill=COBALT, outline="")
            logo.create_line(5, 18, 12, 18, 16, 8, 21, 27, 25, 18, 29, 18, fill="white", width=2,
                             joinstyle="round", capstyle="round")
            t = tk.Frame(h, bg=BG); t.pack(side="left", padx=12)
            tk.Label(t, text="DNS Pulse", font=F["title"], bg=BG, fg=TEXT).pack(anchor="w")
            tk.Label(t, text="DNS tunneling & C2 beaconing anomaly detector", font=F["small"], bg=BG,
                     fg=MUTED).pack(anchor="w")
            ok = HAVE_SCAPY
            tk.Label(h, text="● scapy ready" if ok else "○ scapy not installed (optional)", font=F["smallb"],
                     bg=SOFT[EMERALD] if ok else "#E2E8F0", fg=EMERALD if ok else MUTED, padx=10, pady=4
                     ).pack(side="right")
            # toolbar
            tb = card(self); tb.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 10))
            row = tk.Frame(tb, bg=CARD); row.pack(fill="x", padx=12, pady=10)
            tk.Label(row, text="Scenario", font=F["small"], bg=CARD, fg=MUTED).pack(side="left")
            self.mode = ttk.Combobox(row, values=list(SCENARIOS), state="readonly", width=24)
            self.mode.current(0); self.mode.pack(side="left", padx=(6, 14))
            tk.Label(row, text="Speed", font=F["small"], bg=CARD, fg=MUTED).pack(side="left")
            self.speed = ttk.Combobox(row, values=list(SPEEDS), state="readonly", width=13)
            self.speed.current(1); self.speed.pack(side="left", padx=(6, 14))
            self.b_run = Btn(row, "▶  Run Simulation", self.run_sim, "primary"); self.b_run.pack(side="left", padx=3)
            self.b_stop = Btn(row, "■  Stop", self.stop, "danger"); self.b_stop.pack(side="left", padx=3)
            self.b_clear = Btn(row, "Clear", self.clear); self.b_clear.pack(side="left", padx=3)
            Btn(row, "Export JSON", self.export).pack(side="right", padx=3)
            Btn(row, "Live capture", self.live).pack(side="right", padx=3)
            Btn(row, "Load PCAP…", self.load_pcap).pack(side="right", padx=3)
            self.b_stop.enable(False)
            # KPIs
            k = tk.Frame(self, bg=BG); k.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 10))
            self.kpi = {}
            for i, (name, color) in enumerate([("DNS queries", TEXT), ("Domains", TEXT), ("High risk", CRIMSON),
                                               ("Medium risk", AMBER), ("Low risk", EMERALD)]):
                k.grid_columnconfigure(i, weight=1, uniform="k")
                c = card(k); c.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
                tk.Label(c, text=name.upper(), font=F["smallb"], bg=CARD, fg=MUTED).pack(anchor="w", padx=14, pady=(10, 0))
                self.kpi[name] = tk.Label(c, text="0", font=F["kpi"], bg=CARD, fg=color)
                self.kpi[name].pack(anchor="w", padx=14, pady=(0, 8))
            # main
            main = tk.Frame(self, bg=BG); main.grid(row=3, column=0, sticky="nsew", padx=20)
            main.grid_columnconfigure(0, weight=1); main.grid_columnconfigure(1, minsize=490)
            main.grid_rowconfigure(0, weight=1)
            left = card(main); left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
            lh = tk.Frame(left, bg=CARD); lh.pack(fill="x", padx=14, pady=(12, 8))
            tk.Label(lh, text="Domains ranked by anomaly score", font=F["h2"], bg=CARD, fg=TEXT).pack(side="left")
            tk.Label(lh, text="click a row to inspect", font=F["small"], bg=CARD, fg=MUTED).pack(side="right")
            cols = [("sev", "SEVERITY", 90, "w"), ("score", "SCORE", 60, "center"), ("dom", "DOMAIN", 215, "w"),
                    ("verdict", "VERDICT", 160, "w"), ("q", "QUERIES", 70, "center"), ("sub", "SUBS", 55, "center"),
                    ("sig", "TOP SIGNALS", 260, "w")]
            wrap = tk.Frame(left, bg=CARD); wrap.pack(fill="both", expand=True)
            self.tree = ttk.Treeview(wrap, columns=[c[0] for c in cols], show="headings", selectmode="browse")
            for cid, txt, w, a in cols:
                self.tree.heading(cid, text=txt, anchor="w" if a == "w" else "center")
                self.tree.column(cid, width=w, anchor=a, stretch=(cid == "sig"))
            for sev, tint in SEV_TINT.items():
                self.tree.tag_configure(sev, background=tint)
            sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
            self.tree.configure(yscrollcommand=sb.set)
            self.tree.pack(side="left", fill="both", expand=True); sb.pack(side="right", fill="y")
            self.tree.bind("<<TreeviewSelect>>", self._on_select)
            right = card(main); right.grid(row=0, column=1, sticky="nsew")
            tk.Label(right, text="Inspector", font=F["h2"], bg=CARD, fg=TEXT).pack(anchor="w", padx=14, pady=(12, 4))
            self.insp = ScrollFrame(right, CARD); self.insp.pack(fill="both", expand=True)
            self._placeholder()
            # status
            self.status = tk.Label(self, text="", font=F["small"], bg=BG, fg=MUTED, anchor="w")
            self.status.grid(row=4, column=0, sticky="ew", padx=22, pady=(8, 10))
            self.set_status("Ready - pick a scenario and press Run Simulation.")

        def set_status(self, text):
            self.status.config(text="●  " + text)

        def _placeholder(self):
            for w in self.insp.inner.winfo_children():
                w.destroy()
            tk.Label(self.insp.inner, text="Select a domain to see its score, triggered\nindicators and why they matter.",
                     font=F["ui"], bg=CARD, fg=MUTED, justify="center").pack(pady=60, padx=20)
            self.shown_key = None

        # ------------------------------------------------------------ actions
        def _set_busy(self, mode):
            self.busy = mode
            self.b_run.enable(mode is None); self.b_stop.enable(mode is not None); self.b_clear.enable(mode is None)

        def clear(self):
            if self.busy:
                return
            self.by_domain.clear(); self.reports.clear(); self.dirty.clear()
            self.total, self.auto_done, self.cur = 0, False, None
            self.tree.delete(*self.tree.get_children())
            self._placeholder(); self._kpis([])
            self.set_status("Cleared.")

        def stop(self):
            if self.busy:
                self.stop_evt.set(); self.set_status("Stopping…")

        def run_sim(self):
            if self.busy:
                return
            self.clear(); self.stop_evt.clear(); self._set_busy("sim")
            events = build_scenario(self.mode.get())
            self.set_status(f"Simulating {len(events)} DNS queries…")
            threading.Thread(target=self._replay, args=(events, SPEEDS[self.speed.get()]), daemon=True).start()

        def _replay(self, events, speed):
            prev = None
            for ev in events:
                if self.stop_evt.is_set():
                    self.q.put(("done", "Stopped.")); return
                if speed and prev is not None:
                    self.stop_evt.wait(min(1.0, (ev.ts - prev) / speed))
                prev = ev.ts
                self.q.put(ev)
            self.q.put(("done", f"Simulation complete - {len(events)} queries analysed."))

        def load_pcap(self):
            if self.busy:
                return
            if not HAVE_SCAPY:
                msg = "scapy is not installed (pip install scapy). The simulator works without it."
                self.set_status(msg); messagebox.showinfo("scapy not available", msg); return
            path = filedialog.askopenfilename(filetypes=[("Packet captures", "*.pcap *.pcapng"), ("All files", "*.*")])
            if not path:
                return
            self.clear(); self.stop_evt.clear(); self._set_busy("pcap")
            self.set_status(f"Reading {os.path.basename(path)}…")
            threading.Thread(target=self._pcap_worker, args=(path,), daemon=True).start()

        def _pcap_worker(self, path):
            try:
                _scapy()
                from scapy.all import PcapReader
                n = 0
                with PcapReader(path) as rd:
                    for pkt in rd:
                        if self.stop_evt.is_set():
                            break
                        ev = pkt_to_event(pkt)
                        if ev:
                            self.q.put(ev); n += 1
                self.q.put(("done", f"Loaded {n} DNS queries from the capture." if n
                            else "No DNS queries found in that capture - try the simulator."))
            except Exception as ex:
                self.q.put(("done", f"Could not read capture ({type(ex).__name__}: {ex}). Try the simulator."))

        def live(self):
            if self.busy:
                return
            if not HAVE_SCAPY:
                msg = "scapy is not installed (pip install scapy). Use Run Simulation for the offline demo."
                self.set_status(msg); messagebox.showinfo("scapy not available", msg); return
            self.stop_evt.clear(); self._set_busy("live")
            self.set_status("Live capture on UDP/53… press Stop to finish.")
            threading.Thread(target=self._live_worker, daemon=True).start()

        def _live_worker(self):
            try:
                _scapy()
                from scapy.all import sniff
                seen, start, warned = [0], time.time(), False

                def on_pkt(p):
                    ev = pkt_to_event(p)
                    if ev:
                        seen[0] += 1; self.q.put(ev)
                while not self.stop_evt.is_set():
                    sniff(filter="udp port 53", prn=on_pkt, store=False, timeout=1)
                    if not seen[0] and not warned and time.time() - start > 10:
                        warned = True
                        self.q.put(("status", "No DNS packets seen yet (needs admin/root + Npcap/libpcap). "
                                              "Still listening - or Stop and use the simulator."))
                self.q.put(("done", f"Live capture stopped - {seen[0]} queries."))
            except Exception as ex:
                self.q.put(("done", f"Live capture unavailable ({type(ex).__name__}: {ex}). "
                                    "Run as admin/root, or use Run Simulation."))

        def export(self):
            if not self.reports:
                self.set_status("Nothing to export yet."); return
            path = filedialog.asksaveasfilename(defaultextension=".json", initialfile="dns_pulse_report.json",
                                                filetypes=[("JSON", "*.json")])
            if path:
                reps = sorted(self.reports.values(), key=lambda r: -r.score)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "queries": self.total,
                               "reports": [asdict(r) for r in reps]}, fh, indent=2)
                self.set_status(f"Report saved to {path}")

        # --------------------------------------------------------- live updates
        def _tick(self):
            changed = False
            try:
                for _ in range(5000):
                    it = self.q.get_nowait()
                    if isinstance(it, DNSEvent):
                        if it.qname.endswith((".arpa", ".local")) or not it.qname:
                            continue
                        base = split_domain(it.qname)[1]
                        lst = self.by_domain.setdefault(base, [])
                        lst.append(it)
                        if len(lst) > 6000:
                            del lst[:1000]
                        self.dirty.add(base); self.total += 1; changed = True
                    elif it[0] == "status":
                        self.set_status(it[1])
                    elif it[0] == "done":
                        self._set_busy(None); self.set_status(it[1]); changed = True
            except queue.Empty:
                pass
            if changed:
                self.refresh()
            self.after(400, self._tick)

        def refresh(self):
            for d in self.dirty:
                self.reports[d] = analyze_domain(d, self.by_domain[d])
            self.dirty.clear()
            reps = sorted(self.reports.values(), key=lambda r: (-r.score, -r.queries))
            existing = set(self.tree.get_children())
            for i, r in enumerate(reps):
                sig = "; ".join(x.title for x in r.indicators if x.points)[:90] or "-"
                vals = (f"● {r.severity}", r.score, r.domain, r.verdict, r.queries, r.unique_subs, sig)
                if r.domain in existing:
                    self.tree.item(r.domain, values=vals, tags=(r.severity,))
                else:
                    self.tree.insert("", "end", iid=r.domain, values=vals, tags=(r.severity,))
                self.tree.move(r.domain, "", i)
            self._kpis(reps)
            sel = self.tree.selection()
            if sel and sel[0] in self.reports:
                r = self.reports[sel[0]]
                if (r.domain, r.score, r.queries) != self.shown_key:
                    self.show_report(r)
            elif not self.auto_done and reps and reps[0].score >= 40:
                self.auto_done = True
                self.tree.selection_set(reps[0].domain)

        def _kpis(self, reps):
            c = collections.Counter(r.severity for r in reps)
            for k, v in (("DNS queries", self.total), ("Domains", len(reps)), ("High risk", c["HIGH"]),
                         ("Medium risk", c["MEDIUM"]), ("Low risk", c["LOW"])):
                self.kpi[k].config(text=f"{v:,}")

        def _on_select(self, _e):
            sel = self.tree.selection()
            if sel and sel[0] in self.reports:
                self.show_report(self.reports[sel[0]])

        # ------------------------------------------------------------ inspector
        def show_report(self, r):
            self.cur = r
            self.shown_key = (r.domain, r.score, r.queries)
            inner = self.insp.inner
            for w in inner.winfo_children():
                w.destroy()
            color = SEV_COLOR[r.severity]
            box = tk.Frame(inner, bg=CARD); box.pack(fill="x", padx=14, pady=(4, 14))
            top = tk.Frame(box, bg=CARD); top.pack(fill="x")
            g = tk.Canvas(top, width=124, height=124, bg=CARD, highlightthickness=0); g.pack(side="left")
            draw_gauge(g, r.score, color)
            info = tk.Frame(top, bg=CARD); info.pack(side="left", fill="x", expand=True, padx=(12, 0))
            tk.Label(info, text=f" {r.severity} RISK ", font=F["smallb"], bg=SOFT[color], fg=color).pack(anchor="w")
            tk.Label(info, text=r.verdict, font=F["h2"], bg=CARD, fg=TEXT, wraplength=290, justify="left"
                     ).pack(anchor="w", pady=(6, 0))
            tk.Label(info, text=r.domain, font=F["mono"], bg=CARD, fg=COBALT, wraplength=290, justify="left"
                     ).pack(anchor="w")
            types = "  ".join(f"{k} {v}" for k, v in sorted(r.stats.get("types", {}).items(), key=lambda kv: -kv[1])[:4])
            tk.Label(info, text=f"{r.queries} queries · {r.unique_subs} unique subs · {r.stats.get('sources', 0)} client(s)\n{types}",
                     font=F["small"], bg=CARD, fg=MUTED, justify="left").pack(anchor="w", pady=(4, 0))
            # sub-score bars
            for label, val, col in (("Tunneling", r.tunnel_score, CRIMSON), ("Beaconing", r.beacon_score, AMBER)):
                rw = tk.Frame(box, bg=CARD); rw.pack(fill="x", pady=(8, 0))
                tk.Label(rw, text=label, font=F["small"], bg=CARD, fg=MUTED, width=10, anchor="w").pack(side="left")
                bar = tk.Canvas(rw, width=250, height=8, bg=CARD, highlightthickness=0); bar.pack(side="left")
                bar.create_rectangle(0, 0, 250, 8, fill=BORDER, outline="")
                if val:
                    bar.create_rectangle(0, 0, 250 * val / 100, 8, fill=col, outline="")
                tk.Label(rw, text=str(val), font=F["smallb"], bg=CARD, fg=TEXT).pack(side="left", padx=8)
            # indicators
            tk.Label(box, text="Triggered indicators", font=F["h2"], bg=CARD, fg=TEXT).pack(anchor="w", pady=(16, 6))
            for ind in r.indicators:
                self._indicator_card(box, ind)
            # timing
            ivs = r.stats.get("intervals") or []
            if len(ivs) >= 5:
                tk.Label(box, text="Query timing (seconds between bursts)", font=F["h2"], bg=CARD, fg=TEXT
                         ).pack(anchor="w", pady=(16, 6))
                cv = tk.Canvas(box, width=420, height=96, bg="#F8FAFC", highlightbackground=BORDER,
                               highlightthickness=1); cv.pack(anchor="w")
                self._draw_intervals(cv, ivs, r)
                if "jitter" in r.stats:
                    s = r.stats
                    tk.Label(box, text=f"mean {s['mean_interval']:.2f}s · std dev {s['stdev_interval']:.2f}s · "
                                       f"jitter {s['jitter']*100:.0f}% · {s['bursts']} bursts",
                             font=F["small"], bg=CARD, fg=MUTED).pack(anchor="w", pady=(4, 0))
            # samples
            tk.Label(box, text="Sample queries", font=F["h2"], bg=CARD, fg=TEXT).pack(anchor="w", pady=(16, 6))
            for s in r.samples:
                txt = s if len(s) <= 56 else s[:53] + "…"
                tk.Label(box, text=txt, font=F["mono"], bg="#F8FAFC", fg=TEXT, anchor="w", padx=8, pady=3
                         ).pack(fill="x", pady=1)
            self.insp.cv.yview_moveto(0)

        def _indicator_card(self, parent, ind):
            col = KIND_COLOR[ind.kind]
            c = tk.Frame(parent, bg="#F8FAFC", highlightbackground=BORDER, highlightthickness=1)
            c.pack(fill="x", pady=4)
            tk.Frame(c, bg=col, width=4).pack(side="left", fill="y")
            body = tk.Frame(c, bg="#F8FAFC"); body.pack(side="left", fill="both", expand=True, padx=10, pady=8)
            head = tk.Frame(body, bg="#F8FAFC"); head.pack(fill="x")
            tk.Label(head, text=KIND_LABEL[ind.kind], font=F["smallb"], bg="#F8FAFC", fg=col).pack(side="left")
            if ind.max_points:
                tk.Label(head, text=f" +{ind.points}/{ind.max_points} ", font=F["smallb"], bg=SOFT[col], fg=col
                         ).pack(side="right")
            tk.Label(body, text=ind.title, font=F["bold"], bg="#F8FAFC", fg=TEXT, anchor="w", wraplength=370,
                     justify="left").pack(fill="x", pady=(2, 0))
            tk.Label(body, text=ind.detail, font=F["small"], bg="#F8FAFC", fg=TEXT, anchor="w", wraplength=370,
                     justify="left").pack(fill="x", pady=(2, 0))
            tk.Label(body, text="Why it matters: " + ind.why, font=F["small"], bg="#F8FAFC", fg=MUTED, anchor="w",
                     wraplength=370, justify="left").pack(fill="x", pady=(3, 0))

        def _draw_intervals(self, cv, ivs, r):
            ivs = ivs[-40:]
            W, H, pad = int(cv["width"]), int(cv["height"]), 10
            mi = mean(ivs)
            top = max(max(ivs) * 1.15, mi * 1.6, 0.1)
            col = SEV_COLOR[r.severity] if r.beacon_score >= 40 else "#94A3B8"
            bw = (W - 2 * pad) / len(ivs)
            for i, v in enumerate(ivs):
                h = (H - 2 * pad) * v / top
                x = pad + i * bw
                cv.create_rectangle(x + 1, H - pad - h, x + bw - 1, H - pad, fill=col, outline="")
            y = H - pad - (H - 2 * pad) * mi / top
            cv.create_line(pad, y, W - pad, y, fill=TEXT, dash=(4, 3))
            cv.create_text(W - pad, y - 7, text=f"mean {mi:.1f}s", font=F["small"], fill=TEXT, anchor="e")

    App().mainloop()


# ----------------------------------------------------------------------------
# Headless self-test (no display needed): python dns_pulse.py --selftest
# ----------------------------------------------------------------------------
def selftest():
    ev = build_scenario("Mixed demo (all threats)", t0=1_700_000_000.0, seed=7)
    reps = {r.domain: r for r in analyze_all(ev)}
    print(f"{len(ev)} events, {len(reps)} domains\n")
    for r in sorted(reps.values(), key=lambda r: -r.score)[:8]:
        print(f"{r.severity:<6} {r.score:>3}  T={r.tunnel_score:<3} B={r.beacon_score:<3} {r.domain:<28} {r.verdict}")
    assert reps["updates-cdn-sync.xyz"].severity == "HIGH"
    assert reps["cache-node7.info"].severity in ("MEDIUM", "HIGH")
    assert reps["cloud-sync-svc.net"].severity == "HIGH"
    assert reps["weather-widget-api.com"].severity == "MEDIUM"
    assert reps["windows.com"].severity == "LOW"
    benign = {split_domain(h)[1] for h in BENIGN_HOSTS}
    assert all(reps[d].severity == "LOW" for d in benign), [d for d in benign if reps[d].severity != "LOW"]
    print("\nselftest OK")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        run_gui()
