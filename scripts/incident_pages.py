"""Render public incident pages and a route for newly published incidents."""

import html
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import hacks
from incident_card import render_card

BASE_URL = "https://cygon.xyz"


def build_pages(root, out, data):
    template = (Path(root) / "incident.html").read_text(encoding="utf-8")
    directory = Path(out) / "incidents"
    directory.mkdir(parents=True, exist_ok=True)
    incidents = {
        hacks.incident_id(row): row
        for row in [*data.get("hackArchive", data.get("hacks", [])), *data["notableHacks"]]
    }
    archive_rows = []
    year_counts = Counter()
    for incident_id, row in sorted(incidents.items(), key=lambda item: item[1]["date"], reverse=True):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}-[a-z0-9]*", incident_id):
            raise ValueError("Invalid public incident ID")
        target = directory / incident_id
        target.mkdir(exist_ok=True)
        canonical = f"{BASE_URL}/incidents/{incident_id}/"
        label = row.get("amountLabel", "Reported loss")
        qualifier = "more than" if row.get("lowerBound") else "approximately"
        amount = f"{label} · {qualifier} ${row['amount']:,.0f} USD." if row.get("amount") else "Loss undisclosed."
        card = target / "share.png"
        render_card(root, card, row)
        version = hashlib.sha256(card.read_bytes()).hexdigest()[:12]
        share_amount = (
            f"{'>' if row.get('lowerBound') else '≈'} ${row['amount']:,.0f} USD"
            if row.get("amount") is not None else "Loss undisclosed"
        )
        if row.get("amount") and row.get("amountLabel"):
            share_amount = f"{label} {share_amount}"
        share = {
            "title": f"{row['name']} · {share_amount}",
            "image": f"{canonical}share.png?v={version}",
            "alt": f"Cygon incident report for {row['name']}. {amount}",
        }
        write_page(template, target, canonical, row["name"], f"{row['name']} · {row['date']}. {amount} Sources and loss timeline.", row, share=share)
        date = html.escape(row["date"])
        name = html.escape(row["name"])
        year = date[:4]
        year_counts[year] += 1
        archive_rows.append(f'<li data-year="{year}"><a href="/incidents/{incident_id}/"><time datetime="{date}">{date}</time>'
                            f'<strong>{name}</strong><span>{html.escape(amount)}</span></a></li>')
    years = sorted(year_counts)
    coverage = f"{years[0]}–{years[-1]}" if len(years) > 1 else (years[0] if years else "Awaiting records")
    maximum = max(year_counts.values(), default=1)
    year_controls = "".join(
        f'<button class="index-year" type="button" data-year="{year}" aria-pressed="false" '
        f'aria-label="{year}, {year_counts[year]} archived incidents">'
        f'<span>{year}</span><meter min="0" max="{maximum}" value="{year_counts[year]}" aria-hidden="true"></meter>'
        f'<strong>{year_counts[year]}</strong></button>'
        for year in years
    )
    archive = (
        '<section id="incident-index" aria-label="Archived incidents">'
        '<div class="index-overview">'
        f'<div class="index-span"><span class="label">Archive coverage</span><strong>{coverage}</strong>'
        f'<p class="muted">{len(archive_rows)} source-linked incident reports</p><a href="/#hacks">See the latest feed</a></div>'
        '<div class="index-years" id="index-years" hidden><span class="label">Archived incidents by year</span>'
        f'<div class="index-year-list" role="group" aria-label="Filter by incident year">{year_controls}</div>'
        '<button type="button" id="index-all" aria-pressed="true">Show all years</button></div></div>'
        '<div class="index-search" id="index-search" hidden><label for="index-query">Search incidents</label>'
        '<input type="search" id="index-query" placeholder="Project, date or loss"></div>'
        f'<p id="index-count" class="muted" role="status">{len(archive_rows)} incidents</p>'
        '<p id="index-empty" class="muted" hidden>No incidents match this search and year.</p>'
        f'<ul class="index-list">{"".join(archive_rows)}</ul></section>'
    )
    write_page(template, directory, BASE_URL + "/incidents/", "Incident archive",
               "Browse source-linked crypto incident reports and loss timelines.", None, archive=archive)
    return list(incidents)


def write_page(template, target, canonical, title, description, row, archive="", share=None):
    share = share or {"title": title, "image": BASE_URL + "/og.jpg", "alt": "Cygon Global Threat Monitor"}
    replacements = {
        "/*TITLE*/": html.escape(title, quote=True),
        "/*DESCRIPTION*/": html.escape(description, quote=True),
        "/*CANONICAL*/": canonical,
        "/*EYEBROW*/": "Crypto incidents" if archive else "Crypto incident",
        "/*RECORD*/": json.dumps(row).replace("<", "\\u003c"),
        "/*ARCHIVE*/": archive,
        "/*SHARE_TITLE*/": html.escape(share["title"], quote=True),
        "/*SHARE_IMAGE*/": html.escape(share["image"], quote=True),
        "/*SHARE_ALT*/": html.escape(share["alt"], quote=True),
    }
    markup = re.sub(r"/\*[A-Z_]+\*/", lambda match: replacements[match[0]], template)
    (target / "index.html").write_text(markup, encoding="utf-8")
