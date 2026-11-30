"""Surface incident leads from official news feeds for editorial review."""

import datetime as dt
import json
import re
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen
from xml.etree import ElementTree


SOURCES = {
    "Bank of Ghana": "https://www.bog.gov.gh/news/feed/",
    "UK NCSC": "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml",
    "US SEC": "https://www.sec.gov/news/pressreleases.rss",
}
REGISTRY_URL = "https://raw.githubusercontent.com/Jesuslikex/cygon-site/main/scripts/cyber_incidents.json"
INCIDENT = re.compile(
    r"\b(?:cyber[ -]?(?:attacks?|incidents?)|ransomware|data breach|unauthori[sz]ed access)\b",
    re.I,
)
IMPACT = re.compile(
    r"\b(?:disrupt\w*|outages?|victims?|breached|stolen|compromis\w*|affected|targeted|incident response)\b",
    re.I,
)


def scan(get, now, published_urls):
    cutoff = now - dt.timedelta(days=14)
    published_paths = {(urlsplit(url).netloc, urlsplit(url).path.rstrip("/")) for url in published_urls}
    checked = lead_count = 0
    for name, feed in SOURCES.items():
        try:
            channel = ElementTree.fromstring(get(feed, timeout=10)).find("channel")
            if channel is None:
                raise ValueError("Expected an RSS channel")
            items = channel.findall("item")
        except (OSError, ValueError, ElementTree.ParseError) as ex:
            print(f"{name}: unavailable this run ({ex})")
            continue
        checked += 1
        leads = {}
        for item in items:
            title = " ".join(item.findtext("title", "").split())
            description = re.sub(r"<[^>]*>", " ", item.findtext("description", ""))
            raw_link = item.findtext("link", "").strip()
            if not raw_link or re.search(r"[\s<>]", raw_link):
                continue
            try:
                link = urljoin(feed, raw_link)
                source = urlsplit(link)
                published = parsedate_to_datetime(item.findtext("pubDate", ""))
                if published.tzinfo is None:
                    published = published.replace(tzinfo=dt.timezone.utc)
            except (ValueError, TypeError):
                continue
            if source.scheme != "https" or source.netloc != urlsplit(feed).netloc:
                continue
            if (source.netloc, source.path.rstrip("/")) in published_paths:
                continue
            if cutoff <= published <= now and INCIDENT.search(title) and IMPACT.search(title + " " + description):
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
    except (OSError, ValueError, TypeError, KeyError) as ex:
        print(f"Reviewed registry unavailable ({ex}), using the installed copy")
        urls = published_urls(Path(__file__).with_name("cyber_incidents.json").read_bytes())
    return 0 if scan(get, dt.datetime.now(dt.timezone.utc), urls) else 1


if __name__ == "__main__":
    raise SystemExit(main())
