"""Render public incident pages and a route for newly published incidents."""

import html
import json
import re
from pathlib import Path

import hacks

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
    for incident_id, row in sorted(incidents.items(), key=lambda item: item[1]["date"], reverse=True):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}-[a-z0-9]*", incident_id):
            raise ValueError("Invalid public incident ID")
        target = directory / incident_id
        target.mkdir(exist_ok=True)
        canonical = f"{BASE_URL}/incidents/{incident_id}/"
        label = row.get("amountLabel", "Reported loss")
        qualifier = "more than" if row.get("lowerBound") else "approximately"
        amount = f"{label} · {qualifier} ${row['amount']:,.0f} USD." if row.get("amount") else "Loss undisclosed."
        write_page(template, target, canonical, row["name"], f"{row['name']} · {row['date']}. {amount} Sources and loss timeline.", row)
        date = html.escape(row["date"])
        name = html.escape(row["name"])
        archive_rows.append(f'<li><a href="/incidents/{incident_id}/"><time datetime="{date}">{date}</time>'
                            f'<strong>{name}</strong><span>{html.escape(amount)}</span></a></li>')
    archive = (
        '<section id="incident-index" aria-label="Archived incidents">'
        '<p class="muted">Browse source-linked incident reports and loss timelines. '
        '<a href="/#hacks">See the latest feed</a>.</p>'
        '<div class="index-search"><label for="index-query">Search incidents</label>'
        '<input type="search" id="index-query" placeholder="Project, date or loss">'
        f'<p id="index-count" class="muted" role="status">{len(archive_rows)} incidents</p></div>'
        f'<ul class="index-list">{"".join(archive_rows)}</ul></section>'
    )
    write_page(template, directory, BASE_URL + "/incidents/", "Incident archive",
               "Browse source-linked crypto incident reports and loss timelines.", None, archive=archive)
    return list(incidents)


def write_page(template, target, canonical, title, description, row, archive=""):
    replacements = {
        "/*TITLE*/": html.escape(title, quote=True),
        "/*DESCRIPTION*/": html.escape(description, quote=True),
        "/*CANONICAL*/": canonical,
        "/*EYEBROW*/": "Crypto incidents" if archive else "Crypto incident",
        "/*RECORD*/": json.dumps(row).replace("<", "\\u003c"),
        "/*ARCHIVE*/": archive,
    }
    markup = re.sub(r"/\*(?:TITLE|DESCRIPTION|CANONICAL|EYEBROW|RECORD|ARCHIVE)\*/",
                    lambda match: replacements[match[0]], template)
    (target / "index.html").write_text(markup, encoding="utf-8")
