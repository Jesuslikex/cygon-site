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
    for incident_id, row in incidents.items():
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}-[a-z0-9]*", incident_id):
            raise ValueError("Invalid public incident ID")
        target = directory / incident_id
        target.mkdir(exist_ok=True)
        canonical = f"{BASE_URL}/incidents/{incident_id}/"
        label = row.get("amountLabel", "Reported loss")
        qualifier = "more than" if row.get("lowerBound") else "approximately"
        amount = f"{label} · {qualifier} ${row['amount']:,.0f} USD." if row.get("amount") else "Loss undisclosed."
        write_page(template, target, canonical, row["name"], f"{row['name']} · {row['date']}. {amount} Sources and loss timeline.", row)
    write_page(template, directory, BASE_URL + "/incidents/", "Incident details",
               "Source-linked crypto incident reports and loss timelines.", None)
    return list(incidents)


def write_page(template, target, canonical, title, description, row):
    replacements = {
        "/*TITLE*/": html.escape(title, quote=True),
        "/*DESCRIPTION*/": html.escape(description, quote=True),
        "/*CANONICAL*/": canonical,
        "/*RECORD*/": json.dumps(row).replace("<", "\\u003c"),
    }
    markup = re.sub(r"/\*(?:TITLE|DESCRIPTION|CANONICAL|RECORD)\*/", lambda match: replacements[match[0]], template)
    (target / "index.html").write_text(markup, encoding="utf-8")
