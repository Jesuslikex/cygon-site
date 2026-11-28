"""Combine two public incident catalogs and retain official reports for notable cases."""

import datetime as dt
import html
import json
import math
import re
from urllib.parse import urlsplit

DEFILLAMA = "https://api.llama.fi/hacks"
SLOWMIST = "https://hacked.slowmist.io/"
SNAPSHOT_URL = "https://raw.githubusercontent.com/Jesuslikex/cygon-site/refs/heads/hacks-feed/hacks.json"
DEFILLAMA_CATALOG = "https://defillama.com/hacks"
OFFICIAL_REGISTRY = "https://raw.githubusercontent.com/Jesuslikex/cygon-site/refs/heads/main/scripts/official_incidents.json"

BINANCE_UPDATE = "https://www.binance.com/en-AE/support/announcement/detail/d3306d9dca5243548c813b605e1d1751"
BINANCE_FINDINGS = "https://www.binance.com/en/blog/community/3229153443759566763"
BYBIT_FBI = "https://www.fbi.gov/investigate/cyber/alerts/2025/north-korea-responsible-for-1-5-billion-bybit-hack"
BYBIT_TIMELINE = "https://www.bybit.com/en/learn/this-week-in-bybit/bybit-security-incident-timeline"
EULER_FOUNDATION = "https://forum.euler.finance/t/special-announcement/900"
EULER_LABS = "https://euler.finance/blog/war-peace-behind-the-scenes-of-eulers-240m-exploit-recovery"
HARMONY_FBI = "https://www.fbi.gov/news/press-releases/fbi-confirms-lazarus-group-cyber-actors-responsible-for-harmonys-horizon-bridge-currency-theft"
RONIN_SEIZURE = "https://www.chainalysis.com/blog/axie-infinity-ronin-bridge-dprk-hack-seizure/"
RONIN_TESTIMONY = "https://www.congress.gov/117/meeting/house/115144/witnesses/HHRG-117-BA10-Wstate-RedbordA-20220920.pdf"
BITFINEX_REPORT = "https://blog.bitfinex.com/announcements/bitfinex-announces-sizable-token-equity-exchange-customers/"
BITFINEX_DOJ = "https://www.justice.gov/usao-dc/pr/two-arrested-alleged-conspiracy-launder-45-billion-stolen-cryptocurrency"
BITFINEX_AFFIDAVIT = "https://www.justice.gov/archives/opa/press-release/file/1470211/dl?inline="
NOTABLE = (
    {
        "name": "Binance",
        "date": "2026-10-29",
        "amount": 6_340_000_000,
        "source": BINANCE_FINDINGS,
        "publisher": "Binance",
        "summary": "Binance reported unauthorized transfers from exchange hot wallets across several networks.",
        "amountLabel": "Assets reported affected",
        "fundStatus": [
            {"label": "Frozen or intercepted", "amount": 2_850_000_000, "date": "2026-11-03",
             "source": BINANCE_FINDINGS, "publisher": "Binance"},
        ],
        "lossHistory": [
            {"date": "2026-10-30", "amount": 6_300_000_000, "source": BINANCE_UPDATE,
             "label": "Binance security update", "kind": "Published estimate", "series": "Binance"},
            {"date": "2026-11-03", "amount": 6_340_000_000, "source": BINANCE_FINDINGS,
             "label": "Binance initial findings", "kind": "Published estimate", "series": "Binance"},
        ],
    },
    {
        "name": "Bybit",
        "date": "2025-02-21",
        "amount": 1_460_000_000,
        "source": BYBIT_TIMELINE,
        "publisher": "Bybit",
        "summary": "Bybit reported that a single Ethereum cold wallet was compromised. The FBI attributed the theft to North Korea.",
        "amountLabel": "Assets reported stolen",
        "fundStatus": [
            {"label": "Reported frozen", "amount": 42_890_000, "date": "2025-02-23",
             "source": BYBIT_TIMELINE, "publisher": "Bybit"},
        ],
        "lossHistory": [
            {"date": "2025-02-26", "amount": 1_500_000_000, "source": BYBIT_FBI,
             "label": "FBI public advisory", "kind": "Published estimate", "series": "FBI"},
            {"date": "2025-03-03", "amount": 1_460_000_000, "source": BYBIT_TIMELINE,
             "label": "Bybit incident chronology", "kind": "Published estimate", "series": "Bybit"},
        ],
    },
    {
        "name": "Euler Finance",
        "date": "2023-03-13",
        "amount": 197_000_000,
        "source": EULER_LABS,
        "publisher": "Euler Labs",
        "summary": "Euler V1 lost assets in a March 2023 exploit. The Euler Foundation later confirmed that all recoverable funds had been returned.",
        "fundStatus": [
            {"label": "Return reported", "display": "All recoverable funds", "date": "2023-04-03",
             "source": EULER_FOUNDATION, "publisher": "Euler Foundation"},
        ],
        "lossHistory": [
            {"date": "2023-04-04", "amount": 200_000_000, "source": EULER_FOUNDATION,
             "label": "Euler Foundation announcement", "kind": "Published estimate", "series": "Euler Foundation"},
            {"date": "2024-01-10", "amount": 197_000_000, "source": EULER_LABS,
             "label": "Euler Labs retrospective", "kind": "Published estimate", "series": "Euler Labs"},
        ],
    },
    {
        "name": "Harmony Horizon Bridge",
        "date": "2022-06-24",
        "amount": 100_000_000,
        "source": HARMONY_FBI,
        "publisher": "FBI",
        "summary": "The FBI attributed the roughly $100 million theft from Harmony’s Horizon Bridge to the Lazarus Group.",
        "fundStatus": [
            {"label": "Portion reported frozen", "date": "2023-01-23",
             "source": HARMONY_FBI, "publisher": "FBI"},
        ],
        "lossHistory": [
            {"date": "2023-01-23", "amount": 100_000_000, "source": HARMONY_FBI,
             "label": "FBI attribution statement", "kind": "Published estimate", "series": "FBI"},
        ],
    },
    {
        "name": "Ronin Bridge",
        "date": "2022-03-23",
        "amount": 600_000_000,
        "lowerBound": True,
        "source": RONIN_SEIZURE,
        "publisher": "Chainalysis",
        "summary": "The bridge serving Axie Infinity was drained of ETH and USDC in March 2022. Chainalysis later reported that law enforcement and investigators had seized part of the stolen assets.",
        "fundStatus": [
            {"label": "Seized at time of report", "amount": 30_000_000, "lowerBound": True, "date": "2022-09-08",
             "source": RONIN_SEIZURE, "publisher": "Chainalysis"},
        ],
        "lossHistory": [
            {"date": "2022-09-08", "amount": 600_000_000, "lowerBound": True, "source": RONIN_SEIZURE,
             "label": "Chainalysis seizure report", "kind": "Published lower bound", "series": "Chainalysis"},
            {"date": "2022-09-20", "amount": 600_000_000, "lowerBound": True, "source": RONIN_TESTIMONY,
             "label": "TRM Labs congressional testimony", "kind": "Published lower bound", "series": "TRM Labs"},
        ],
    },
    {
        "name": "Bitfinex",
        "date": "2016-08-02",
        "amount": 71_000_000,
        "amountContext": "USD estimate at the time of the 2016 breach.",
        "source": BITFINEX_AFFIDAVIT,
        "publisher": "U.S. Department of Justice",
        "summary": "Approximately 120,000 BTC were stolen from Bitfinex in 2016. U.S. authorities later seized more than 94,000 BTC associated with the theft.",
        "fundStatus": [
            {"label": "Seized at 2022 valuation", "amount": 3_600_000_000, "lowerBound": True, "date": "2022-02-08",
             "source": BITFINEX_DOJ, "publisher": "U.S. Department of Justice"},
        ],
        "lossHistory": [
            {"date": "2016-10-13", "amount": 70_000_000, "lowerBound": True, "source": BITFINEX_REPORT,
             "label": "Bitfinex customer update", "kind": "2016 value · reported lower bound", "series": "Bitfinex"},
            {"date": "2022-02-07", "amount": 71_000_000, "source": BITFINEX_AFFIDAVIT,
             "label": "U.S. Department of Justice affidavit", "kind": "Retrospective estimate of 2016 value", "series": "DOJ"},
        ],
    },
)

# Different labels for the same project in the two catalogs.
ALIASES = {"binancecex": "binance", "biswapv3": "biswap", "chainflipamm": "chainflip",
           "cyberbridge": "cyberconnect", "moatsapp": "themoats"}


def name_key(name):
    key = re.sub(r"[^a-z0-9]+", "", name.casefold())
    return ALIASES.get(key, key)


def incident_id(row):
    return row.get("id") or f"{row['date']}-{name_key(row['name'])}"


def with_observation(row, checked):
    history = list(row.get("lossHistory", ()))
    amount = row.get("amount")
    if checked and not row.get("publisher") and (not history or history[-1]["amount"] != amount):
        history.append({"date": checked, "amount": amount, "source": DEFILLAMA_CATALOG,
                        "label": "DefiLlama catalog", "kind": "Recorded by Cygon"})
    return {**row, "id": incident_id(row), "lossHistory": history}


def merge_archive(previous, latest, previous_checked=None, checked=None):
    """Replace revised reports while keeping incidents that leave the catalogs."""
    rows = {}
    by_source = {}
    baseline = [with_observation(row, previous_checked) for row in previous]
    for row in [*baseline, *latest]:
        name = name_key(row["name"])
        key = (name, row["date"])
        ref = (name, row["source"])
        old = by_source.get(ref)
        prior = rows.get(key) or rows.get(old)
        if old and old != key:
            rows.pop(old, None)
        if prior:
            history = prior.get("lossHistory", [])
            if row.get("verification") == "official":
                history = sorted(
                    history + [entry for entry in row["lossHistory"] if entry not in history],
                    key=lambda entry: entry["date"],
                )
            row = {**row, "id": incident_id(prior), "lossHistory": history}
        rows[key] = with_observation(row, checked)
        by_source[ref] = key
    return sorted(rows.values(), key=lambda row: (row["date"], row["name"]), reverse=True)


def reference_url(value):
    url = urlsplit(html.unescape(value))
    if url.scheme == "https" and url.hostname and not url.username and not url.password:
        return url.geturl()
    return None


def slowmist_records(page):
    for entry in re.findall(r"<li\b[^>]*>(.*?)</li>", page, re.S | re.I):
        date = re.search(r'<span class="time">\s*(\d{4}-\d{2}-\d{2})\s*</span>', entry)
        target = re.search(r"<h3>\s*<em>Hacked target:\s*</em>(.*?)</h3>", entry, re.S)
        reference = re.search(r'<p class="link-reference">\s*<a href="([^"]+)"', entry)
        if not (date and target and reference):
            continue
        source = reference_url(reference[1])
        name = html.unescape(re.sub(r"<[^>]+>", "", target[1])).strip()
        if source and name:
            yield name_key(name), dt.date.fromisoformat(date[1]), source


def official_incidents(payload):
    records = json.loads(payload)
    if not isinstance(records, list):
        raise ValueError("Official disclosures must be a list")
    result = []
    for row in records:
        # Admission comes from the reviewed registry, even when a notice uses social media.
        day = dt.date.fromisoformat(row["date"])
        source = reference_url(row["source"])
        if not source or not all(row.get(key, "").strip() for key in ("name", "publisher", "summary")):
            raise ValueError("Official disclosure needs an incident, publisher and HTTPS source")
        history = row.get("lossHistory") or [
            {"date": day.isoformat(), "amount": row.get("amount"), "source": source,
             "label": row["publisher"] + " disclosure", "kind": "Project disclosure"},
        ]
        result.append({**row, "source": source, "verification": "official", "lossHistory": history})
    if len({incident_id(row) for row in result}) != len(result):
        raise ValueError("Duplicate official incident")
    return result


def collect(get, today, confirmed=()):
    records = json.loads(get(DEFILLAMA, 30))
    if not isinstance(records, list) or not records:
        raise ValueError("DefiLlama returned no hack records")
    references = {}
    for key, date, source in slowmist_records(get(SLOWMIST, 30).decode()):
        references.setdefault(key, []).append((date, source))
    if not references:
        raise ValueError("SlowMist returned no linked hack records")

    notable = {(name_key(row["name"]), row["date"]) for row in NOTABLE}
    recent = {
        (name_key(row["name"]), row["date"]): row
        for row in confirmed
        if dt.timedelta(0) <= today - dt.date.fromisoformat(row["date"]) <= dt.timedelta(days=90)
    }
    disclosed_dates = {}
    for key, day in recent:
        disclosed_dates.setdefault(key, []).append(dt.date.fromisoformat(day))
    for row in sorted(records, key=lambda row: row["date"], reverse=True):
        name = row["name"].strip()
        key = name_key(name)
        day = dt.datetime.fromtimestamp(row["date"], dt.timezone.utc).date()
        if not dt.timedelta(0) <= today - day <= dt.timedelta(days=90):
            continue
        identifier = (key, day.isoformat())
        if identifier in notable or identifier in recent:
            continue
        if any(abs(disclosed - day) <= dt.timedelta(days=2) for disclosed in disclosed_dates.get(key, ())):
            continue
        matches = [(abs(posted - day), url) for posted, url in references.get(key, ())
                   if abs(posted - day) <= dt.timedelta(days=2)]
        if not matches:
            continue
        amount = row.get("amount")
        recent[identifier] = {
            "name": name,
            "date": day.isoformat(),
            "amount": amount if type(amount) in (int, float) and math.isfinite(amount) and amount > 0 else None,
            "source": min(matches)[1],
        }
    if not recent:
        raise ValueError("No recent incidents met the verification criteria")
    return sorted(recent.values(), key=lambda row: row["date"], reverse=True)
