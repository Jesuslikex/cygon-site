"""Refresh the public incident archive in a checkout of the hacks-feed branch."""

import datetime as dt
import json
import os
import sys
from pathlib import Path
from urllib.request import Request, urlopen

import hacks


def get(url, timeout):
    request = Request(url, headers={"User-Agent": "cygon-hacks-feed"})
    with urlopen(request, timeout=timeout) as response:
        return response.read()


path = Path(sys.argv[1])
previous = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
registry = Path(__file__).with_name("official_incidents.json")
confirmed = hacks.official_incidents(registry.read_bytes() if registry.exists() else get(hacks.OFFICIAL_REGISTRY, 15))
incidents = hacks.collect(get, dt.datetime.now(dt.timezone.utc).date(), confirmed)
checked = dt.datetime.now(dt.timezone.utc).replace(second=0, microsecond=0)
stamp = checked.strftime("%Y-%m-%dT%H:%MZ")
archive = hacks.merge_archive(previous.get("archive", previous.get("incidents", [])),
                              incidents, previous.get("checked"), stamp)
by_incident = {(hacks.name_key(row["name"]), row["date"]): row for row in archive}
snapshot = {
    "checked": stamp,
    "incidents": [by_incident[hacks.name_key(row["name"]), row["date"]] for row in incidents],
    "archive": archive,
    "trigger": os.environ.get("CYGON_TRIGGER", "github-actions"),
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
