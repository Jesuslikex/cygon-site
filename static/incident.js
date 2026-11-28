"use strict";

const feedUrl = "https://raw.githubusercontent.com/Jesuslikex/cygon-site/refs/heads/hacks-feed/hacks.json";
const el = id => document.getElementById(id);
const seed = JSON.parse(el("incident-record").textContent);
const id = seed?.id || new URLSearchParams(location.search).get("id");
const currency = new Intl.NumberFormat("en-US", {style: "currency", currency: "USD", maximumFractionDigits: 0});
const fullDate = new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeZone: "UTC"});
const dateAndTime = new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeStyle: "short", timeZone: "UTC"});

function amount(value, lowerBound) {
  return Number.isFinite(value) ? (lowerBound ? "> " : "≈ ") + currency.format(value) : "Undisclosed";
}

function element(tag, value) {
  const node = document.createElement(tag);
  node.textContent = value;
  return node;
}

function sourceLink(url, label) {
  try {
    const target = new URL(url);
    if (target.protocol !== "https:" || target.username || target.password) return null;
    const anchor = element("a", label);
    anchor.href = target.href;
    anchor.rel = "noopener";
    return anchor;
  } catch {
    return null;
  }
}

function show(row) {
  el("incident-name").textContent = row.name;
  el("incident-date").textContent = "Incident date · " + fullDate.format(new Date(row.date));
  el("incident-summary").textContent = row.summary || "";
  el("incident-summary").hidden = !row.summary;
  el("loss-heading").textContent = row.amountLabel || "Latest reported loss";
  el("current-loss").textContent = amount(row.amount, row.lowerBound);
  el("loss-context").textContent = row.amountContext || (row.lowerBound ? "Reported USD lower bound" : "USD estimate");
  document.title = row.name + " | Cygon";

  const history = [...(row.lossHistory || [])].reverse();
  const sources = new Map([[row.source, row.publisher || "Incident reference"]]);
  for (const entry of history) sources.set(entry.source, entry.label);
  if (!row.publisher) sources.set("https://hacked.slowmist.io/", "SlowMist catalog");
  el("sources").replaceChildren();
  for (const [url, label] of sources) {
    const link = sourceLink(url, label);
    if (!link) continue;
    const item = document.createElement("li");
    item.append(link);
    el("sources").append(item);
  }

  const fundStatus = row.fundStatus || [];
  el("fund-status").hidden = !fundStatus.length;
  el("fund-figures").replaceChildren();
  for (const figure of fundStatus) {
    const item = document.createElement("li");
    const date = element("time", fullDate.format(new Date(figure.date)));
    date.dateTime = figure.date;
    item.append(element("span", figure.label), element("strong", figure.display || amount(figure.amount, figure.lowerBound)), date);
    const source = sourceLink(figure.source, figure.publisher + " report");
    if (source) item.append(source);
    el("fund-figures").append(item);
  }

  el("timeline").replaceChildren();
  for (const [index, entry] of history.entries()) {
    const item = document.createElement("li");
    const displayDate = entry.date.includes("T")
      ? dateAndTime.format(new Date(entry.date)) + " UTC"
      : fullDate.format(new Date(entry.date));
    const stamp = element("time", displayDate);
    stamp.dateTime = entry.date;
    const detail = document.createElement("div");
    detail.append(element("strong", amount(entry.amount, entry.lowerBound)), element("small", entry.kind));
    const prior = history[index + 1];
    const previousAmount = prior?.amount;
    if (entry.series === prior?.series && !entry.lowerBound && !prior?.lowerBound &&
        Number.isFinite(entry.amount) && Number.isFinite(previousAmount) && entry.amount !== previousAmount) {
      const change = entry.amount - previousAmount;
      detail.append(element("small", (change > 0 ? "+" : "−") + currency.format(Math.abs(change)) + " vs. previous estimate"));
    }
    const link = sourceLink(entry.source, entry.label);
    if (link) detail.append(link);
    item.append(stamp, detail);
    el("timeline").append(item);
  }
  if (!history.length) el("timeline").append(element("li", "No dated estimates available."));
  el("status").hidden = true;
  el("record").hidden = false;
  el("share").hidden = false;
}

async function load() {
  if (seed) show(seed);
  if (seed?.publisher && seed.verification !== "official") return;
  const index = el("incident-index");
  if (!id) {
    if (index) {
      el("status").hidden = true;
      const rows = [...index.querySelectorAll(".index-list li")];
      const yearButtons = [...index.querySelectorAll(".index-year")];
      const requestedYear = new URL(location.href).searchParams.get("year");
      let year = yearButtons.some(button => button.dataset.year === requestedYear) ? requestedYear : "";
      const renderIndex = () => {
        const query = el("index-query").value.trim().toLowerCase();
        let visible = 0;
        for (const row of rows) {
          row.hidden = (year && row.dataset.year !== year) || !row.textContent.toLowerCase().includes(query);
          if (!row.hidden) visible++;
        }
        for (const button of yearButtons) button.setAttribute("aria-pressed", String(button.dataset.year === year));
        el("index-all").setAttribute("aria-pressed", String(!year));
        el("index-count").textContent = visible + " of " + rows.length + " incidents";
        el("index-empty").hidden = visible !== 0;
      };
      const selectYear = selected => {
        year = selected;
        const url = new URL(location.href);
        if (year) url.searchParams.set("year", year);
        else url.searchParams.delete("year");
        history.replaceState(null, "", url);
        renderIndex();
      };
      for (const button of yearButtons) button.addEventListener("click", () => selectYear(button.dataset.year));
      el("index-all").addEventListener("click", () => selectYear(""));
      el("index-query").addEventListener("input", renderIndex);
      el("index-years").hidden = false;
      el("index-search").hidden = false;
      renderIndex();
      return;
    }
    el("status").textContent = "Choose an incident from the Cygon hacks feed.";
    return;
  }
  if (index) index.hidden = true;
  try {
    const response = await fetch(feedUrl, {cache: "no-store", signal: AbortSignal.timeout(10000)});
    if (!response.ok) throw new Error("Feed unavailable");
    const snapshot = await response.json();
    const latest = (snapshot.archive || snapshot.incidents).find(row => row.id === id);
    if (latest) {
      const latestDate = latest.lossHistory?.at(-1)?.date || "";
      const seedDate = seed?.lossHistory?.at(-1)?.date || "";
      if (!seed || latestDate >= seedDate) show(latest);
    } else if (!seed) {
      el("status").textContent = "Incident not found. Open the latest link from the Cygon hacks feed.";
    }
  } catch {
    if (!seed) el("status").textContent = "Incident data is temporarily unavailable. Refresh to try again.";
  }
}

el("share").addEventListener("click", async () => {
  let shareUrl = location.href;
  if (seed) shareUrl = document.querySelector('link[rel="canonical"]').href;
  else if (/^\d{4}-\d{2}-\d{2}-[a-z0-9]+$/.test(id || "")) {
    const canonical = new URL(`/incidents/${id}/`, location.origin);
    try {
      const response = await fetch(canonical, {method: "HEAD", signal: AbortSignal.timeout(2000)});
      if (response.ok) shareUrl = canonical.href;
    } catch {
      // The live incident URL is available while its canonical page is publishing.
    }
  }
  try {
    await navigator.clipboard.writeText(shareUrl);
    el("share").textContent = "Link copied";
  } catch {
    el("share").textContent = "Copy the URL from your address bar";
  }
});

load();
