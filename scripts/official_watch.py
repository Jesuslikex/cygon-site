"""Find explicit incident confirmations on project-controlled public feeds."""

import datetime as dt
import html
import json
import re
from concurrent.futures import ThreadPoolExecutor

import hacks

TELEGRAM_CHANNELS = (
    ("Atoshi Bridge", "Atoshi", "atoshichannel"),
    ("Binance", "Binance", "binance_announcements"),
    ("OKX", "OKX", "OKXAnnouncements"),
    ("Crypto.com", "Crypto.com", "CryptoComOfficialAnnouncements"),
    ("Gate.io", "Gate.io", "GateOfficialNews"),
    ("Bitget", "Bitget", "Bitget_Announcements"),
    ("MEXC", "MEXC", "MEXC_OfficialAnnouncements"),
)
BYBIT_ANNOUNCEMENTS = "https://api.bybit.com/v5/announcements/index?locale=en-US&limit=50"
BYBIT_ARTICLE = re.compile(r"https://announcements\.bybit\.com/(?:en-US|en)/article/[a-z0-9-]+/?")
KUCOIN_ANNOUNCEMENTS = (
    "https://api.kucoin.com/api/ua/v1/market/announcement?language=en_US&pageNumber=1&pageSize=50"
)
KUCOIN_ARTICLE = re.compile(r"https://www\.kucoin\.com/announcement/en-[a-z0-9-]+/?(?:\?lang=en_US)?")
STATUS_PAGES = {
    "Coinbase": "status.coinbase.com",
    "Kraken": "status.kraken.com",
    "Solana": "status.solana.com",
    "Circle": "status.circle.com",
    "Fireblocks": "status.fireblocks.com",
}

FACT = (
    r"(?:a |an |the )?(?:cybersecurity incident|security incident|security breach|cyberattack|"
    r"external attack|unauthori[sz]ed (?:transfers?|withdrawals?|access)|"
    r"(?:our|an) (?:internal |hot |cold )?(?:wallet|bridge|signing key|smart contract) "
    r"(?:was|has been) (?:compromised|exploited))"
)
CONFIRMATION = re.compile(
    r"\b(?:have |has )?(experienced|suffered|confirmed|identified|detected|discovered)\s+" + FACT + r"\b",
    re.I,
)
HEDGED = re.compile(
    r"\b(?:no|not|never|potential|possible|suspected|alleged|unconfirmed|"
    r"exercise|simulation|drill|hypothetical|false alarm|"
    r"phishing warning|reports? of|third[- ]party|post[- ]mortem|last year|"
    r"at (?:a |our |the )?(?:vendor|supplier|provider))\b",
    re.I,
)
FOOTNOTES = re.compile(r"<[^>]+>")


def text_only(markup):
    return " ".join(html.unescape(FOOTNOTES.sub(" ", markup)).split())


def confirms(text, publisher):
    publisher_pattern = r"Gate(?:\.io|\.com)?" if publisher == "Gate.io" else re.escape(publisher)
    owner = re.compile(r"\b(?:we|our team|" + publisher_pattern + r")\s+", re.I)
    for sentence in re.split(r"[!?\n]+|\.(?=\s|$)", text):
        subject = owner.search(sentence)
        if not subject or HEDGED.search(sentence):
            continue
        confirmation = CONFIRMATION.match(sentence[subject.end():])
        own_scope = re.search(r"\b(?:our|us)\b|\b" + publisher_pattern + r"(?![\w.])", sentence[subject.end():], re.I)
        if confirmation and (confirmation[1].lower() in ("experienced", "suffered") or own_scope):
            return True
    return False


def telegram_posts(get, channel):
    page = get(f"https://t.me/s/{channel}", 8).decode("utf-8")
    posts = re.split(r'\bdata-post="' + re.escape(channel) + r'/(\d+)"', page, flags=re.I)
    if len(posts) < 3:
        raise ValueError("Telegram channel messages missing")
    for number, markup in zip(posts[1::2], posts[2::2]):
        if "tgme_widget_message_forwarded_from" in markup:
            continue
        stamp = re.search(r'<time datetime="([^"]+)"', markup)
        body = re.search(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', markup, re.S)
        if stamp and body:
            yield stamp[1], f"https://t.me/{channel}/{number}", text_only(body[1])


def statuspage_posts(get, host):
    payload = json.loads(get(f"https://{host}/api/v2/incidents.json", 8))
    for incident in payload["incidents"]:
        key = incident["id"]
        if not re.fullmatch(r"[a-z0-9]+", key):
            continue
        text = "\n".join(text_only(update["body"]) for update in incident["incident_updates"])
        yield incident["created_at"], f"https://{host}/incidents/{key}", text


def bybit_posts(get):
    payload = json.loads(get(BYBIT_ANNOUNCEMENTS, 8))
    if payload["retCode"] != 0:
        raise ValueError("Bybit announcements API error")
    articles = payload["result"]["list"]
    if not isinstance(articles, list):
        raise ValueError("Invalid Bybit announcements list")
    for article in articles:
        link = article["url"]
        if not BYBIT_ARTICLE.fullmatch(link):
            continue
        published = dt.datetime.fromtimestamp(article["publishTime"] / 1000, dt.timezone.utc)
        text = "\n".join(text_only(article[key]) for key in ("title", "description"))
        yield published.isoformat(), link, text


def kucoin_posts(get):
    payload = json.loads(get(KUCOIN_ANNOUNCEMENTS, 8))
    if payload["code"] != "200000":
        raise ValueError("KuCoin announcements API error")
    articles = payload["data"]["list"]
    if not isinstance(articles, list):
        raise ValueError("Invalid KuCoin announcements list")
    for article in articles:
        link = article["url"]
        if not KUCOIN_ARTICLE.fullmatch(link):
            continue
        published = dt.datetime.fromtimestamp(article["releaseTime"] / 1000, dt.timezone.utc)
        text = "\n".join(text_only(article[key]) for key in ("title", "description"))
        yield published.isoformat(), link.split("?", 1)[0], text


def discover(get, today, known):
    """Return recent announcements, with an audit of source availability."""
    sources = [
        (name, publisher, lambda channel=channel: telegram_posts(get, channel))
        for name, publisher, channel in TELEGRAM_CHANNELS
    ]
    sources.extend([
        ("Bybit", "Bybit", lambda: bybit_posts(get)),
        ("KuCoin", "KuCoin", lambda: kucoin_posts(get)),
    ])
    sources.extend(
        (publisher, publisher, lambda host=host: statuspage_posts(get, host))
        for publisher, host in STATUS_PAGES.items()
    )

    def scan(source):
        name, publisher, entries = source
        try:
            notices = []
            for stamp, link, text in entries():
                day = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(dt.timezone.utc).date()
                if dt.timedelta(0) <= today - day <= dt.timedelta(days=7) and confirms(text, publisher):
                    notices.append((day, link))
            return name, publisher, sorted(notices), True
        except (OSError, ValueError, KeyError, TypeError) as ex:
            print(f"Official source unavailable: {publisher} ({type(ex).__name__})")
            return name, publisher, [], False

    records = []
    audit = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        for name, publisher, notices, ok in pool.map(scan, sources):
            added = 0
            for day, link in notices:
                key = hacks.name_key(name)
                matches = [
                    row for row in (*known, *records)
                    if hacks.name_key(row["name"]) == key
                    and abs(day - dt.date.fromisoformat(row["date"])) <= dt.timedelta(days=2)
                ]
                if any(row["source"] == link or row.get("verification") == "official" for row in matches):
                    continue
                case_day = matches[0]["date"] if len(matches) == 1 else day.isoformat()
                records.append({
                    "name": name, "date": case_day, "amount": None, "source": link,
                    "publisher": publisher, "verification": "official", "discovery": "automatic",
                    "summary": f"{publisher} confirmed a security incident in its official announcement.",
                    "lossHistory": [{"date": day.isoformat(), "amount": None, "source": link,
                                     "label": f"{publisher} announcement", "kind": "Project disclosure"}],
                })
                added += 1
            audit.append({"publisher": publisher, "checked": ok, "matches": len(notices), "added": added})
    return records, audit
