const dispatch = "https://api.github.com/repos/Jesuslikex/cygon-site/actions/workflows/hacks-feed.yml/dispatches";
const incibe = "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed";

async function fetchSpain() {
  const res = await fetch(incibe, {
    headers: { Accept: "application/rss+xml", "User-Agent": "cygon-site-builder" },
    redirect: "manual", signal: AbortSignal.timeout(12000), cache: "no-store"
  });
  if (!res.ok || !res.body) throw new Error(`INCIBE HTTP ${res.status}`);
  const compressed = res.body.pipeThrough(new CompressionStream("gzip"));
  const bytes = new Uint8Array(await new Response(compressed).arrayBuffer());
  if (bytes.length > 45000) throw new Error("INCIBE exceeds dispatch input budget");
  return btoa(String.fromCharCode(...bytes));
}

export default {
  async scheduled(event, env) {
    if (!env.GITHUB_DISPATCH_TOKEN) throw new Error("Missing GitHub dispatch secret");
    const slot = new Date(event.scheduledTime).toISOString();
    const inputs = { source: `cloudflare-cron ${slot}` };
    try {
      inputs.incibe = await fetchSpain();
    } catch (error) {
      console.warn("INCIBE will be fetched by GitHub instead", error.message);
    }
    const response = await fetch(dispatch, {
      method: "POST",
      redirect: "manual",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${env.GITHUB_DISPATCH_TOKEN}`,
        "Content-Type": "application/json",
        "User-Agent": "cygon-feed-scheduler",
        "X-GitHub-Api-Version": "2022-11-28"
      },
      body: JSON.stringify({ ref: "main", inputs }),
      signal: AbortSignal.timeout(15000)
    });
    if (!response.ok) throw new Error(`GitHub dispatch failed for ${slot} (HTTP ${response.status})`);
    console.log("GitHub accepted Cygon checks for", slot);
  }
};
