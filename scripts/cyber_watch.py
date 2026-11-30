"""Surface incident leads from official news feeds for editorial review."""

import datetime as dt
import os
import re
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree


SOURCES = {
    "Bank of Ghana": "https://www.bog.gov.gh/news/feed/",
    "UK NCSC": "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml",
    "US SEC": "https://www.sec.gov/news/pressreleases.rss",
}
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
    lines = ["### Official cyber incident leads", ""]
    for name, feed in SOURCES.items():
        try:
            channel = ElementTree.fromstring(get(feed, timeout=10)).find("channel")
            if channel is None:
                raise ValueError("Expected an RSS channel")
            items = channel.findall("item")
        except (OSError, ValueError, ElementTree.ParseError) as ex:
            print(f"::warning title=Cyber incident source unavailable::{name}: {type(ex).__name__}")
            lines.append(f"- {name}: unavailable this run")
            continue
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
        lines.append(f"- {name}: {len(leads)} leads from {len(items)} entries")
        for link, title in leads.items():
            safe_title = re.sub(r"[^\w .,:;!?&–—-]", "", title)
            lines.append(f"  - {safe_title} (<{link}>)")
    print("\n".join(lines))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n\n")
