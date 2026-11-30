"""Refresh the public incident archive in a checkout of the hacks-feed branch."""

import datetime as dt
import json
import os
import sys
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

import hacks
import official_watch


def get(url, timeout):
    request = Request(url, headers={"User-Agent": "cygon-hacks-feed"})
    with urlopen(request, timeout=timeout) as response:
        return response.read()


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get_official(url, timeout):
    request = Request(url, headers={"User-Agent": "cygon-hacks-feed"})
    with build_opener(NoRedirects()).open(request, timeout=timeout) as response:
        payload = response.read(1_048_577)
    if len(payload) > 1_048_576:
        raise ValueError("Oversized official feed")
    return payload


path = Path(sys.argv[1])
previous = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
previous_archive = previous.get("archive", previous.get("incidents", []))
registry = Path(__file__).with_name("official_incidents.json")
confirmed = hacks.official_incidents(registry.read_bytes() if registry.exists() else get(hacks.OFFICIAL_REGISTRY, 15))
today = dt.datetime.now(dt.timezone.utc).date()
retained = [row for row in previous_archive if row.get("discovery") == "automatic"]
discovered, audit = official_watch.discover(get_official, today, [*confirmed, *previous_archive])
incidents = hacks.collect(get, today, [*retained, *discovered, *confirmed])
news_scan = official_watch.scan_news(get_official, dt.datetime.now(dt.timezone.utc), previous.get("newsScan", {}))
checked = dt.datetime.now(dt.timezone.utc).replace(second=0, microsecond=0)
stamp = checked.strftime("%Y-%m-%dT%H:%MZ")
archive = hacks.merge_archive(previous_archive, incidents, previous.get("checked"), stamp)
by_incident = {(hacks.name_key(row["name"]), row["date"]): row for row in archive}
snapshot = {
    "checked": stamp,
    "incidents": [by_incident[hacks.name_key(row["name"]), row["date"]] for row in incidents],
    "archive": archive,
    "trigger": os.environ.get("CYGON_TRIGGER", "github-actions"),
    "officialScan": audit,
    "newsScan": news_scan,
}
if previous.get("checked"):
    gap = checked - dt.datetime.fromisoformat(previous["checked"].replace("Z", "+00:00"))
    snapshot["gapMinutes"] = int(gap.total_seconds() // 60)

path.write_text(json.dumps(snapshot, separators=(",", ":")), encoding="utf-8")
preview_index = [
    {key: row.get(key) for key in ("id", "name", "date", "amount", "amountLabel", "lowerBound")}
    for row in archive
]
path.with_name("incident-preview-index.json").write_text(
    json.dumps(preview_index, separators=(",", ":")), encoding="utf-8"
)
print(f"Matched {len(incidents)} incidents at {snapshot['checked']}. Gap: {snapshot.get('gapMinutes', 'first run')} minutes.")
print(f"Official sources checked: {sum(row['checked'] for row in audit)}/{len(audit)}. New confirmations: {len(discovered)}.")
