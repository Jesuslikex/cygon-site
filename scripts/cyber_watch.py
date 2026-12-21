"""Surface incident leads from official news feeds for editorial review."""

import base64
import datetime as dt
import gzip
import io
import json
import os
import re
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from email.utils import parsedate_to_datetime
from html import unescape
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urljoin, urlsplit
from urllib.request import Request, urlopen
from xml.etree import ElementTree


AUSTRALIA_COORDINATOR = "Australia National Cyber Security Coordinator"
INDIA_CERT = "India CERT-In"
ISRAEL_INCD = "Israel National Cyber Directorate"
SOUTH_KOREA_CERT = "South Korea KrCERT/CC"
SOURCES = {
    "Bank of Ghana": "https://www.bog.gov.gh/news/feed/",
    "UK NCSC": "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml",
    "US SEC": "https://www.sec.gov/news/pressreleases.rss",
    "Brazil CERT.br": "https://cert.br/rss/certbr-rss.xml",
    "Canada Cyber Centre": "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en",
    "France CERT-FR": "https://cert.cyber.gouv.fr/actualite/feed/",
    "Japan JPCERT/CC": "https://www.jpcert.or.jp/rss/jpcert.rdf",
    "Netherlands NCSC": "https://feeds.ncsc.nl/nieuws.rss",
    "Poland CERT Polska": "https://cert.pl/en/rss.xml",
    "Sweden CERT-SE": "https://www.cert.se/feed.rss",
    AUSTRALIA_COORDINATOR: "https://www.homeaffairs.gov.au/about-us/our-portfolios/cyber-security/cyber-coordinator/news-and-media",
    "Germany BSI": "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_Presse_Veranstaltungen.xml",
    "Singapore CSA": "https://www.csa.gov.sg/alerts-and-advisories/advisories/rss.xml",
    SOUTH_KOREA_CERT: "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",
    INDIA_CERT: "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&year={year}",
    ISRAEL_INCD: "https://t.me/s/Israel_Cyber",
    "Taiwan TWCERT/CC": "https://www.twcert.org.tw/tw/rss-104-1.xml",
    "Ukraine CERT-UA": "https://cert.gov.ua/api/articles/rss",
    "Spain INCIBE-CERT": "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed",
}
ARTICLE_HOSTS = {
    "Brazil CERT.br": {"cursos.cert.br", "cartilha.cert.br"},
    "Netherlands NCSC": {"ncsc.nl"},
}
REGISTRY_URL = "https://raw.githubusercontent.com/Jesuslikex/cygon-site/main/scripts/cyber_incidents.json"
ATOM = "{http://www.w3.org/2005/Atom}"
RSS1 = "{http://purl.org/rss/1.0/}"
RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
DC = "{http://purl.org/dc/elements/1.1/}"
INCIDENT = re.compile(
    r"\b(?:cyber[ -]?(?:attacks?|(?:security[ -])?incidents?|aanval(?:len)?|incidenten|angrepp(?:en)?|angriff(?:e|en)?)|"
    r"ransomware|data breach|unauthori[sz]ed (?:access|(?:fund )?transfers?)|"
    r"AI[- ](?:driven|assisted) attacks?|cyberattaques?|attaques? informatiques?|"
    r"violations? de données|rançongiciels?|datalek(?:ken)?|gijzelsoftware|"
    r"ciberataques?|ataques? cibernéticos?|vazamento de dados|dataintrång|cyberattacker?|"
    r"IT-Sicherheitsvorf(?:all|älle)|Daten(?:leck|lecks|diebstahl)|"
    r"ciberincidentes?|filtraci[oó]n de datos|acceso no autorizado|ataques? informáticos?|"
    r"кібер\s*(?:атак\w*|інцидент\w*)|витік\w* даних|несанкціонован\w* доступ\w*|"
    r"скомпрометован\w* вебсайт\w*)\b"
    r"|サイバー攻撃|ランサムウェア|不正アクセス|情報漏えい|情報漏洩"
    r"|사이버\s*공격|침해\s*사고|랜섬웨어|해킹|(?:개인)?정보\s*유출"
    r"|(?:מתקפ(?:ת|ות)|תקיפ(?:ת|ות)|אירוע(?:י)?)\s+סייבר|כופרה|דליפ(?:ת|ות)\s+מידע"
    r"|網路攻擊|資安事件|遭駭|駭客攻擊|勒索軟體|資料外洩|資料洩漏|未經授權存取",
    re.I,
)
IMPACT = re.compile(
    r"\b(?:disrupt\w*|outages?|victims?|breached|stolen|compromis\w*|affected|targeted|incident response|"
    r"perturbations?|victimes?|volées?|interruption\w*|slachtoffers?|getroffen|gestolen|"
    r"storingen?|verstoringen?|afetad\w*|vítimas?|roubad\w*|indisponibilidade|"
    r"driftstör\w*|drabbad\w*|drabbats|stul\w*|Ausf(?:all|älle|ällen)|"
    r"betr[oa]ff\w*|gestohlen|entwendet|lahmgelegt|kompromittiert|fraudulent transfers?|"
    r"afectad\w*|víctimas?|robados?|interrupci[oó]n|filtraci[oó]n de datos|"
    r"постраждал\w*|викраден\w*|збо[їюй]\w*|скомпрометован\w*|витік\w* даних)\b"
    r"|被害|障害|停止|流出|漏えい|漏洩|피해|장애|중단|탈취|유출|확인"
    r"|שיבוש|השבתה|נפגע|נפגעו|גניב(?:ה|ת)|נחש(?:ף|פו)|דליפ(?:ת|ות)\s+מידע"
    r"|受影響|受害|中斷|停擺|停機|竊取|遭竊|外洩|洩漏|遭駭",
    re.I,
)
COORDINATOR_NOTICE = re.compile(
    r'<li>[^<]*<a\b[^>]*\bhref="(/news-media/(?:archive/article\?itemId=\d+|on-the-record/[^"]+))"[^>]*>'
    r'(.*?)</a>([^<]*)',
    re.S | re.I,
)
DATE_IN_NOTICE = re.compile(r"\b\d{1,2}\s+[A-Za-z]+\s+\d{4}\b")
CERT_IN_ROW = re.compile(
    r'<a href="(/s2cMainServlet\?pageid=PUBVLNOTES02(?:&amp;|&)VLCODE=CIAD-\d{4}-\d+)"[^>]*>'
    r'(?:(?!</table>).)*?\(([A-Za-z]+\s+\d{1,2},\s+\d{4})\)'
    r'(?:(?!</table>).)*?<span\s+style="padding-left:\s*20px"[^>]*>(.*?)</span>',
    re.S | re.I,
)


def feed_items(body):
    root = ElementTree.fromstring(body)
    if root.tag == "rss" and root.find("channel") is not None:
        for item in root.findall("channel/item"):
            yield tuple(item.findtext(field, "") for field in ("title", "description", "link", "pubDate"))
    elif root.tag == ATOM + "feed":
        for item in root.findall(ATOM + "entry"):
            link = next((link.get("href", "") for link in item.findall(ATOM + "link")
                         if link.get("rel", "alternate") == "alternate"), "")
            date = item.findtext(ATOM + "published") or item.findtext(ATOM + "updated", "")
            yield item.findtext(ATOM + "title", ""), item.findtext(ATOM + "summary", ""), link, date
    elif root.tag == RDF + "RDF":
        for item in root.findall(RSS1 + "item"):
            yield (
                item.findtext(RSS1 + "title", ""), item.findtext(RSS1 + "description", ""),
                item.findtext(RSS1 + "link", ""), item.findtext(DC + "date", ""),
            )
    else:
        raise ValueError("Expected an RSS or Atom feed")


def publication_date(value, source_name):
    value = value.strip()
    try:
        published = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        published = parsedate_to_datetime(value)
    if published.tzinfo is not None:
        return published
    offset = {SOUTH_KOREA_CERT: dt.timedelta(hours=9), INDIA_CERT: dt.timedelta(hours=5, minutes=30)}
    return published.replace(tzinfo=dt.timezone(offset.get(source_name, dt.timedelta())))


def coordinator_items(body):
    """Read dated notice links from the coordinator's official news listing."""
    html = body.decode("utf-8")
    notices = []
    for link, title, date_text in COORDINATOR_NOTICE.findall(html):
        date = DATE_IN_NOTICE.search(unescape(date_text).replace("\u200b", ""))
        if not date:
            continue
        try:
            published = dt.datetime.strptime(" ".join(date[0].split()), "%d %B %Y").date()
        except ValueError:
            continue
        title = unescape(re.sub(r"<[^>]*>", "", title)).replace("\u200b", "")
        notices.append((title, "", unescape(link), published.isoformat()))
    if not notices:
        raise ValueError("No dated notices found in coordinator listing")
    return notices


def article_key(source):
    host = source.netloc.removeprefix("www.")
    path = source.path.rstrip("/")
    key_param = {
        ("homeaffairs.gov.au", "/news-media/archive/article"): "itemId",
        ("cert-in.org.in", "/s2cMainServlet"): "VLCODE",
        ("boho.or.kr", "/kr/bbs/view.do"): "nttId",
    }.get((host, path))
    item_id = parse_qs(source.query).get(key_param, [""])[0] if key_param else ""
    return host, path, item_id


def cert_in_items(body):
    notices = []
    for link, date, title in CERT_IN_ROW.findall(body.decode("iso-8859-1")):
        try:
            published = dt.datetime.strptime(" ".join(date.split()), "%B %d, %Y").date()
        except ValueError:
            continue
        title = unescape(re.sub(r"<[^>]*>", " ", title))
        notices.append((title, "", unescape(link), published.isoformat()))
    if not notices:
        raise ValueError("No dated advisories found in CERT-In listing")
    return notices


def israel_posts(body):
    page = body.decode("utf-8")
    posts = re.split(r'\bdata-post="Israel_Cyber/(\d+)"', page, flags=re.I)
    if len(posts) < 3:
        raise ValueError("No INCD posts found in Telegram preview")
    notices = []
    for number, markup in zip(posts[1::2], posts[2::2]):
        if "tgme_widget_message_forwarded_from" in markup:
            continue
        stamp = re.search(r'<time datetime="([^"]+)"', markup)
        text = re.search(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', markup, re.S)
        if stamp and text:
            plain = " ".join(unescape(re.sub(r"<[^>]*>", " ", text[1])).split())
            notices.append((plain[:150], plain, f"https://t.me/Israel_Cyber/{number}", stamp[1]))
    if not notices:
        raise ValueError("No dated INCD text posts found in Telegram preview")
    return notices


SOURCE_PARSERS = {
    AUSTRALIA_COORDINATOR: coordinator_items,
    INDIA_CERT: cert_in_items,
    ISRAEL_INCD: israel_posts,
}


def fetch_feed(get, source):
    name, feed = source
    relay = os.environ.get("CYGON_INCIBE")
    if name == "Spain INCIBE-CERT" and relay:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(relay, validate=True))) as stream:
                body = stream.read(2097153)
            if len(body) > 2097152:
                raise ValueError("Oversized INCIBE response")
            items = list(feed_items(body))
            if not any(urlsplit(item[2]).hostname in ("www.incibe.es", "incibe.es") and item[0] and item[3]
                       for item in items):
                raise ValueError("No INCIBE entries")
            print("Spain INCIBE-CERT: parsed official RSS fetched by Cloudflare")
            return items, None
        except (OSError, EOFError, ValueError, zlib.error, ElementTree.ParseError) as ex:
            print(f"INCIBE relay invalid ({type(ex).__name__}), checking the original feed directly")
    try:
        try:
            body = get(feed, timeout=10)
        except (OSError, HTTPException) as ex:
            if isinstance(ex, HTTPError) and ex.code not in (408, 500, 502, 503, 504):
                raise
            print(f"{name}: retrying once after {type(ex).__name__}")
            time.sleep(2)
            body = get(feed, timeout=15)
        return list(SOURCE_PARSERS.get(name, feed_items)(body)), None
    except (OSError, HTTPException, ValueError, ElementTree.ParseError) as ex:
        return [], ex


def scan(get, now, published_urls):
    cutoff = now - dt.timedelta(days=14)
    published_paths = {article_key(urlsplit(url)) for url in published_urls}
    checked = lead_count = 0
    sources = {name: feed.format(year=now.year) for name, feed in SOURCES.items()}
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda source: fetch_feed(get, source), sources.items()))
    for (name, feed), (items, error) in zip(sources.items(), results):
        if error is not None:
            print(f"{name}: unavailable this run ({error})")
            continue
        checked += 1
        leads = {}
        allowed_hosts = {urlsplit(feed).netloc.removeprefix("www.")} | ARTICLE_HOSTS.get(name, set())
        for title, description, raw_link, date in items:
            title = " ".join(title.split())
            raw_link = raw_link.strip()
            if not raw_link or re.search(r"[\s<>]", raw_link):
                continue
            try:
                link = urljoin(feed, raw_link)
                source = urlsplit(link)
                published = publication_date(date, name)
            except (ValueError, TypeError):
                continue
            host = source.netloc.removeprefix("www.")
            if source.scheme != "https" or host not in allowed_hosts:
                continue
            if article_key(source) in published_paths:
                continue
            if not cutoff <= published <= now:
                continue
            text = title + " " + re.sub(r"<[^>]*>", " ", description)
            headline = text if name in {"France CERT-FR", ISRAEL_INCD} else title
            coordinator_statement = name == AUSTRALIA_COORDINATOR and re.search(r"\b(?:statement|update)\b", title, re.I)
            if INCIDENT.search(headline) and (IMPACT.search(text) or coordinator_statement):
                leads[link] = title
        lead_count += len(leads)
        print(f"{name}: {len(leads)} leads from {len(items)} entries")
        for link, title in leads.items():
            safe_title = re.sub(r"[^\w .,:;!?&–—-]", "", title)
            print(f"Lead: {safe_title} ({link})")
    print(f"Cyber incident scan complete: {checked}/{len(SOURCES)} sources reached, {lead_count} leads")
    return checked


def get(url, timeout):
    request = Request(url, headers={"User-Agent": "cygon-site-builder"})
    max_bytes = 2 * 1024 * 1024
    with urlopen(request, timeout=timeout) as response:
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise ValueError("Response exceeds size limit")
    return body


def published_urls(body):
    return {source["url"] for entry in json.loads(body) for source in entry["sources"]}


def main():
    try:
        urls = published_urls(get(REGISTRY_URL, timeout=8))
    except (OSError, HTTPException, ValueError, TypeError, KeyError) as ex:
        print(f"Reviewed registry unavailable ({ex}), using the installed copy")
        urls = published_urls(Path(__file__).with_name("cyber_incidents.json").read_bytes())
    return 0 if scan(get, dt.datetime.now(dt.timezone.utc), urls) else 1


if __name__ == "__main__":
    raise SystemExit(main())
