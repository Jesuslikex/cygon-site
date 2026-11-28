const dispatchUrl =
  "https://api.github.com/repos/Jesuslikex/cygon-site/actions/workflows/hacks-feed.yml/dispatches";

export default {
  async scheduled(controller, env) {
    if (!env.GITHUB_DISPATCH_TOKEN) {
      throw new Error("Missing GITHUB_DISPATCH_TOKEN");
    }

    const response = await fetch(dispatchUrl, {
      method: "POST",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${env.GITHUB_DISPATCH_TOKEN}`,
        "Content-Type": "application/json",
        "User-Agent": "cygon-hacks-scheduler",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      body: JSON.stringify({ ref: "main", inputs: { source: "cloudflare-cron" } }),
      signal: AbortSignal.timeout(15000),
    });

    if (!response.ok) {
      throw new Error(`GitHub workflow dispatch failed with status ${response.status}`);
    }
    console.log("GitHub accepted the feed refresh", new Date(controller.scheduledTime).toISOString());
  },
};
