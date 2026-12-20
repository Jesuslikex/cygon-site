const dispatch = "https://api.github.com/repos/Jesuslikex/cygon-site/actions/workflows/hacks-feed.yml/dispatches";

export default {
  async scheduled(event, env) {
    if (!env.GITHUB_DISPATCH_TOKEN) throw new Error("Missing GitHub dispatch secret");
    const slot = new Date(event.scheduledTime).toISOString();
    const response = await fetch(dispatch, {
      method: "POST",
      redirect: "error",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${env.GITHUB_DISPATCH_TOKEN}`,
        "Content-Type": "application/json",
        "User-Agent": "cygon-feed-scheduler",
        "X-GitHub-Api-Version": "2022-11-28"
      },
      body: JSON.stringify({ ref: "main", inputs: { source: `cloudflare-cron ${slot}` } }),
      signal: AbortSignal.timeout(15000)
    });
    if (!response.ok) throw new Error(`GitHub dispatch failed for ${slot} (HTTP ${response.status})`);
    console.log("GitHub accepted Cygon checks for", slot);
  }
};
