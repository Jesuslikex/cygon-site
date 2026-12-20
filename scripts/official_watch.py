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
    ("Upbit", "Upbit", "upbit_news"),
    ("HTX", "HTX", "HTXGlobalAnnouncementChannel"),
)
BYBIT_ANNOUNCEMENTS = "https://api.bybit.com/v5/announcements/index?locale=en-US&limit=50"
BYBIT_ARTICLE = re.compile(r"https://announcements\.bybit\.com/(?:en-US|en)/article/[a-z0-9-]+/?")
KUCOIN_ANNOUNCEMENTS = (
    "https://api.kucoin.com/api/ua/v1/market/announcement?language=en_US&pageNumber=1&pageSize=50"
)
KUCOIN_ARTICLE = re.compile(r"https://www\.kucoin\.com/announcement/en-[a-z0-9-]+/?(?:\?lang=en_US)?")
BITHUMB_NOTICES = "https://feed-api.bithumb.com/v1/notices?count=20"
BITHUMB_ARTICLE = re.compile(r"https://feed\.bithumb\.com/notice/[0-9]+")
KOREAN_PUBLISHERS = {"Upbit": "업비트", "Bithumb": "빗썸"}
UPBIT_ARTICLE = re.compile(
    r'href="https://www\.upbit\.com/service_center/notice\?id=([0-9]+|[0-9a-f-]{36})(?=["&])'
)
UPBIT_SECURITY_HEADLINE = re.compile(r"긴급\s*(?:보안\s*)?점검|비정상\s*출금|보안\s*사고|해킹|무단\s*출금|자산\s*유출")
KOREAN_UNCERTAIN = re.compile(
    r"의심|가능성|추정|예방|주의|가정|훈련|모의|과거|지난해|사칭|피싱|타사|외부\s*업체|"
    r"없었|없습|않았|아닙|아닌|확인되지"
)
KOREAN_INCIDENT = re.compile(
    r"(?:해킹\s*피해|보안\s*사고|무단\s*출금|자산\s*탈취)(?:이|가|을|를|는|은)?\s*(?:발생|확인)"
    r"|(?:핫월렛|핫\s*월렛|지갑)에서[^.!?\n]{0,100}비정상\s*(?:적인\s*)?출금(?:이|을|은)?\s*(?:발생|확인)"
    r"|지정하?지\s*않은\s*(?:지갑\s*주소|외부\s*지갑)[^.!?\n]{0,90}전송된\s*(?:정황|사실)을?\s*확인"
)
STATUS_PAGES = {
    "Coinbase": "status.coinbase.com",
    "Kraken": "status.kraken.com",
    "Bitfinex": "bitfinex.statuspage.io",
    "Bitstamp": "status.bitstamp.net",
    "Gemini": "status.gemini.com",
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
    if publisher in KOREAN_PUBLISHERS:
        brand = re.escape(KOREAN_PUBLISHERS[publisher])
        first_party = re.compile(r"(?<!\w)(?:" + brand + r"|당사|저희)(?:에서는|에서|는|은|가|이|의)?\s")
        for sentence in re.split(r"[.!?\n]+", text):
            if first_party.search(sentence) and KOREAN_INCIDENT.search(sentence) and not KOREAN_UNCERTAIN.search(sentence):
                return True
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
    detail_reads = 0
    for number, markup in reversed(list(zip(posts[1::2], posts[2::2]))):
        if "tgme_widget_message_forwarded_from" in markup:
            continue
        stamp = re.search(r'<time datetime="([^"]+)"', markup)
        body = re.search(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', markup, re.S)
        if not stamp or not body:
            continue
        text = text_only(body[1])
        link = f"https://t.me/{channel}/{number}"
        if channel == "upbit_news" and detail_reads < 3 and UPBIT_SECURITY_HEADLINE.search(text):
            article = UPBIT_ARTICLE.search(body[1])
            if article:
                detail_reads += 1
                title, article_body = upbit_article(get, article[1])
                link = f"https://www.upbit.com/service_center/notice?id={article[1]}"
                text = "\n".join((text, title, article_body))
        yield stamp[1], link, text


CRYPTO_CONTEXT = re.compile(
    r"\b(?:crypto(?:currency)?|exchange|defi|wallet|bridge|blockchain|protocol|stablecoin|"
    r"bitcoin|ethereum|solana|usdc|usdt|bybit|binance|coinbase|kraken)\b", re.I,
)
BREACH_REPORT = re.compile(
    r"\b(?:hacked|(?:security|data) breach|security incident|cyberattack|"
    r"(?:wallet|funds|assets|tokens) (?:were |was )?(?:drained|stolen|compromised)|"
    r"unauthori[sz]ed (?:withdrawals|transfers)|"
    r"(?:protocol|bridge|pool) (?:was |has been )?exploited)\b", re.I,
)
NON_INCIDENT = re.compile(
    r"\b(?:account (?:on )?x|x account|twitter account|discord (?:server|account)|"
    r"telegram account|scam warning|phishing warning|fake news|"
    r"(?:was |were |has |have )not (?:been )?(?:hacked|compromised)|"
    r"no (?:security breach|security incident|hack))\b", re.I,
)


def scan_news(get, now, previous):
    """Log Watcher.Guru leads without making them eligible for publication."""
    last_post = previous.get("lastPost", 0)
    leads = []
    newest = 0
    try:
        for stamp, link, text in telegram_posts(get, "WatcherGuru"):
            post = int(link.rsplit("/", 1)[1])
            newest = max(newest, post)
            published = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if post <= last_post or not dt.timedelta(0) <= now - published <= dt.timedelta(days=1):
                continue
            if CRYPTO_CONTEXT.search(text) and BREACH_REPORT.search(text) and not NON_INCIDENT.search(text):
                leads.append(link)
        if not newest:
            raise ValueError("Watcher.Guru channel contains no readable posts")
    except (OSError, ValueError, TypeError) as ex:
        print(f"Watcher.Guru leads unavailable ({type(ex).__name__})")
        return {"checked": False, "lastPost": last_post, "newLeads": 0}

    for link in reversed(leads):
        print(f"Watcher.Guru lead for verification: {link}")
    print(f"Watcher.Guru checked. New leads: {len(leads)}.")
    return {"checked": True, "lastPost": max(newest, last_post), "newLeads": len(leads)}


def upbit_article(get, notice_id):
    payload = json.loads(get(f"https://api-manager.upbit.com/api/v1/announcements/{notice_id}", 8))
    if payload["success"] is not True or str(payload["data"]["uuid"]) != notice_id:
        raise ValueError("Unexpected Upbit announcement")
    notice = payload["data"]
    return text_only(notice["title"]), text_only(notice["body"])


def bithumb_posts(get):
    notices = json.loads(get(BITHUMB_NOTICES, 8))
    if not isinstance(notices, list):
        raise ValueError("Invalid Bithumb announcements list")
    for notice in notices:
        link = notice["pc_url"]
        if not BITHUMB_ARTICLE.fullmatch(link):
            continue
        published = dt.datetime.fromisoformat(notice["published_at"]).replace(
            tzinfo=dt.timezone(dt.timedelta(hours=9))
        )
        yield published.isoformat(), link, text_only(notice["title"])


def statuspage_posts(get, host):
    payload = json.loads(get(f"https://{host}/api/v2/incidents.json", 8))
    for incident in payload["incidents"]:
        key = incident["id"]
        if not re.fullmatch(r"[a-z0-9]+", key):
            continue
        text = "\n".join(text_only(update["body"]) for update in incident["incident_updates"])
        yield incident["created_at"], f"https://{host}/incidents/{key}", text


def bybit_posts(get):
    try:
        raw = get(BYBIT_ANNOUNCEMENTS, 8)
    except OSError as ex:
        print(f"Bybit API unavailable ({type(ex).__name__}), checking Bybit Announcements on Telegram")
        posts = list(telegram_posts(get, "Bybit_Announcements"))
        if not posts:
            raise ValueError("No readable Bybit announcements") from ex
        yield from posts
        return
    payload = json.loads(raw)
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
        ("Bithumb", "Bithumb", lambda: bithumb_posts(get)),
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
