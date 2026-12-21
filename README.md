# $CYGON Threat Monitor

Static site on GitHub Pages. A scheduled GitHub Action (every 3 hours, plus on every push) pulls public feeds and renders `site/index.html` from `template.html`:

- IPsum threat feed (stamparm/ipsum)
- CISA Known Exploited Vulnerabilities
- CVE Program cvelistV5 delta log
- DB-IP country lite (via sapics/ip-location-db), CC BY 4.0

Cloudflare Worker `cygon-feed-scheduler` dispatches `hacks-feed.yml` at :07, :22, :37 and :52 UTC. GitHub runs both jobs on hosted runners. Check the Cloudflare slot in the run title against the start time, both source counts and the published snapshot. Queue and network delays can affect publication time. The Worker sends the official INCIBE feed as compressed workflow input when available. The cyber job validates the feed and fetches directly if needed. Deploy from `scheduler/` with `wrangler deploy --keep-vars`. Renew the Worker secret `GITHUB_DISPATCH_TOKEN` before expiration using a fine-grained GitHub token limited to this repository with Actions write permission. Use Run workflow for an immediate check. The crypto job publishes successful snapshots to `hacks-feed`. Neither job requires a VPS or a local PC. If Bybit's API is unreachable, the crypto job checks its verified Bybit_Announcements Telegram channel instead.

The page loads the snapshot on open and checks every five minutes while visible. The site build embeds a fallback copy. Entries qualify through matching DefiLlama and SlowMist reports with a reference, a first-party confirmation from a monitored channel, or a reviewed first-party disclosure in `scripts/official_incidents.json`. `scripts/official_watch.py` checks the official Atoshi, Binance, OKX, Crypto.com, Gate.io, Bitget, MEXC, Upbit, and HTX Telegram announcement channels, Bybit and KuCoin’s public announcements APIs (titles and descriptions), Bithumb's public notice headlines, and the first-party status feeds for Coinbase, Kraken, Bitfinex, Bitstamp, Gemini, Solana, Circle, and Fireblocks. The watcher checks Korean confirmation language in Upbit and Bithumb notices and follows security-related Upbit headlines to the official article. Register and verify each new project source once. Automatic notices require explicit first-party confirmation, retain the source link, and leave the USD loss undisclosed. The snapshot includes source availability and match counts. Each publisher run reads the reviewed registry, and an official record takes precedence over a same-incident catalog match. Catalog dates and loss estimates come from DefiLlama. The archive retains qualified incidents and revised estimates. The monthly total sums archived incidents with a reported USD loss estimate.

The same refresh scans Watcher.Guru’s public Telegram channel for crypto security leads. Matching post links go to the publisher log for review, and the feed snapshot reports scan availability, the latest post ID, and the number of new leads. Watcher.Guru posts do not qualify incidents for publication.

Incident pages have stable URLs, source links and a loss estimate timeline. Catalog entries record the baseline and later changes using the time Cygon observed each amount. Curated disclosures use the source’s publication date. The site prebuilds pages with share metadata and reads the current snapshot for new incidents and revisions between deployments.

The Threat briefing includes major cyber incidents with documented impact, such as disruption to banking, healthcare or other essential services. Add reviewed disclosures from the affected organization or an authority to `scripts/cyber_incidents.json` using the disclosure date, a summary of the confirmed impact and the official source links. The independent cyber-watch job scans official sources on the same schedule. Sources include the Bank of Ghana, UK NCSC, US SEC, Brazil CERT.br, Canadian Centre for Cyber Security, France CERT-FR, Japan JPCERT/CC, Netherlands NCSC, Poland CERT Polska, Sweden CERT-SE, Australia’s National Cyber Security Coordinator news listing, Germany’s BSI press feed and Singapore’s CSA advisory feed. The scan also checks South Korea KISA/KrCERT security notices, the India CERT-In advisory listing and the Israel National Cyber Directorate public Telegram channel. Additional RSS sources include Taiwan TWCERT/CC security news, Ukraine CERT-UA publications and Spain INCIBE-CERT early warnings. Check the cyber-watch job log for leads and source availability. A lead needs editorial review before it can appear in the briefing. The job can use the checked-out registry if the main-branch registry is unavailable.

If a feed fails, the build keeps its last good data (read back from the live `data.json`) and the page shows a "Delayed" notice once data is more than 6 hours old (or one source is more than 12 hours old). `scripts/health.py` fails the run when any feed has had no good refresh for 12 hours, and the workflow then opens a "Site data refresh is failing" issue, which closes itself on the next good run.

Status history: `.github/workflows/status-history.yml` polls the 13 status pages every 15 minutes and stores incidents and state changes as JSON on the `status-history` branch (`scripts/history.py`, no database). A state change triggers a redeploy. `build.py` turns that file into the 90-day bars, 30-day uptime and incident timeline in the Outages section.

Alerts: on a state change the same workflow runs `scripts/alert.py`, which posts one message per run to Telegram and/or X. Each channel stays off until its repo secrets exist (Settings → Secrets and variables → Actions):

- Telegram: `TELEGRAM_BOT_TOKEN` (from @BotFather) and `TELEGRAM_CHAT_ID` (your channel, e.g. `@cygon_alerts`, with the bot added as admin). Test with Actions → Status history → Run workflow → tick "Send a test message".
- X: `X_API_KEY`, `X_API_SECRET`, `X_ACCESS_TOKEN`, `X_ACCESS_SECRET` from a developer.x.com app with Read and Write permission.

Threat of the day: `.github/workflows/threat-of-day.yml` runs every morning at 07:05 UTC (and on demand from the Actions tab). It builds fresh data, then `scripts/threat_of_day.py` picks one headline (newest CISA exploited entry if added in the last 3 days, else the top CVSS 9+ CVE from the last 24 hours, else the country with the most flagged IPs; never the same headline two days running) and renders a 1200x675 card plus X post text of 275 weighted characters or fewer. Both are committed to the `threat-of-day` branch (`YYYY-MM-DD/card.png`, `post.txt`, and `latest.*`), and the site's "Threat of the day" section shows them with Copy text, Download card and Post on X buttons. Nothing is posted automatically. Fonts in `scripts/fonts` are Chakra Petch and JetBrains Mono (SIL OFL).

The page sets a Content-Security-Policy and referrer policy in meta tags (GitHub Pages can't send headers); `build.py` fills in the inline script hashes.

three.js (r128, MIT) and the globe texture are self-hosted from `static/`. The globe loads after the data panels, pauses when off screen, and lowers its quality on weak devices.

Run locally: `python3 scripts/build.py` then open `site/index.html`.

$CYGON is a community meme token with no intrinsic value and no promise of financial return. It is not affiliated with BI.ZONE, the Cyber Polygon exercise, or the World Economic Forum.
