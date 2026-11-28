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

NOTABLE = (
    {
        "name": "Binance",
        "date": "2026-10-29",
        "amount": 6_300_000_000,
        "source": "https://www.binance.com/en/blog/community/3229153443759566763",
        "publisher": "Binance",
    },
    {
        "name": "Bybit",
        "date": "2025-02-21",
        "amount": 1_500_000_000,
        "source": "https://www.fbi.gov/investigate/cyber/alerts/2025/north-korea-responsible-for-1-5-billion-bybit-hack",
        "publisher": "FBI",
    },
)

# Different labels for the same project in the two catalogs.
ALIASES = {"binancecex": "binance", "biswapv3": "biswap", "chainflipamm": "chainflip",
           "cyberbridge": "cyberconnect", "moatsapp": "themoats"}


def name_key(name):
    key = re.sub(r"[^a-z0-9]+", "", name.casefold())
    return ALIASES.get(key, key)


def merge_archive(previous, latest):
    """Replace revised reports while keeping incidents that leave the catalogs."""
    rows = {}
    by_source = {}
    for row in [*previous, *latest]:
        name = name_key(row["name"])
        key = (name, row["date"])
        ref = (name, row["source"])
        old = by_source.get(ref)
        if old and old != key:
            rows.pop(old, None)
        rows[key] = row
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


def collect(get, today):
    records = json.loads(get(DEFILLAMA, 30))
    if not isinstance(records, list) or not records:
        raise ValueError("DefiLlama returned no hack records")
    references = {}
    for key, date, source in slowmist_records(get(SLOWMIST, 30).decode()):
        references.setdefault(key, []).append((date, source))
    if not references:
        raise ValueError("SlowMist returned no linked hack records")

    notable = {(name_key(row["name"]), row["date"]) for row in NOTABLE}
    recent = {}
    for row in sorted(records, key=lambda row: row["date"], reverse=True):
        name = row["name"].strip()
        key = name_key(name)
        day = dt.datetime.fromtimestamp(row["date"], dt.timezone.utc).date()
        if not dt.timedelta(0) <= today - day <= dt.timedelta(days=90):
            continue
        identifier = (key, day.isoformat())
        if identifier in notable or identifier in recent:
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
        raise ValueError("No recent incidents matched across both catalogs")
    return list(recent.values())
