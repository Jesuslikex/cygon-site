"""Surface incident leads from official news feeds for editorial review."""

import datetime as dt
import json
import re
from concurrent.futures import ThreadPoolExecutor
from email.utils import parsedate_to_datetime
from html import unescape
from http.client import HTTPException
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit
from urllib.request import Request, urlopen
from xml.etree import ElementTree


AUSTRALIA_COORDINATOR = "Australia National Cyber Security Coordinator"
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
    r"ransomware|data breach|unauthori[sz]ed access|cyberattaques?|attaques? informatiques?|"
    r"violations? de données|rançongiciels?|datalek(?:ken)?|gijzelsoftware|"
    r"ciberataques?|ataques? cibernéticos?|vazamento de dados|dataintrång|cyberattacker?|"
    r"IT-Sicherheitsvorf(?:all|älle)|Daten(?:leck|lecks|diebstahl))\b"
    r"|サイバー攻撃|ランサムウェア|不正アクセス|情報漏えい|情報漏洩",
    re.I,
)
IMPACT = re.compile(
    r"\b(?:disrupt\w*|outages?|victims?|breached|stolen|compromis\w*|affected|targeted|incident response|"
    r"perturbations?|victimes?|volées?|interruption\w*|slachtoffers?|getroffen|gestolen|"
    r"storingen?|verstoringen?|afetad\w*|vítimas?|roubad\w*|indisponibilidade|"
    r"driftstör\w*|drabbad\w*|drabbats|stul\w*|Ausf(?:all|älle|ällen)|"
    r"betr[oa]ff\w*|gestohlen|entwendet|lahmgelegt|kompromittiert)\b|被害|障害|停止|流出|漏えい|漏洩",
    re.I,
)
COORDINATOR_NOTICE = re.compile(
    r'<li>[^<]*<a\b[^>]*\bhref="(/news-media/(?:archive/article\?itemId=\d+|on-the-record/[^"]+))"[^>]*>'
    r'(.*?)</a>([^<]*)',
    re.S | re.I,
)
DATE_IN_NOTICE = re.compile(r"\b\d{1,2}\s+[A-Za-z]+\s+\d{4}\b")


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


def publication_date(value):
    try:
        published = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        published = parsedate_to_datetime(value)
    return published if published.tzinfo else published.replace(tzinfo=dt.timezone.utc)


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
    item_id = parse_qs(source.query).get("itemId", [""])[0] if path == "/news-media/archive/article" else ""
    return host, path, item_id


def fetch_feed(get, source):
    name, feed = source
    try:
        body = get(feed, timeout=10)
        items = coordinator_items(body) if name == AUSTRALIA_COORDINATOR else list(feed_items(body))
        return items, None
    except (OSError, HTTPException, ValueError, ElementTree.ParseError) as ex:
        return [], ex


def scan(get, now, published_urls):
    cutoff = now - dt.timedelta(days=14)
    published_paths = {article_key(urlsplit(url)) for url in published_urls}
    checked = lead_count = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda source: fetch_feed(get, source), SOURCES.items()))
    for (name, feed), (items, error) in zip(SOURCES.items(), results):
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
                published = publication_date(date)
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
            headline = text if name == "France CERT-FR" else title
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
