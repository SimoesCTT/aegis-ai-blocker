// Aegis Cloudflare Worker: block AI crawler user-agents at the edge.
// Honest limit: user-agents can be spoofed; this stops declared crawlers.
const BLOCKED = ["gptbot","claudebot","anthropic-ai","ccbot","bytespider","amazonbot","meta-externalagent","facebookbot","diffbot","imagesiftbot","omgilibot","cohere-ai","ai2bot","mistralai-training"];
export function isBlocked(ua) {
  const lower = (ua || "").toLowerCase();
  return BLOCKED.some((bot) => lower.includes(bot));
}
export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/robots.txt") {
      const rules = BLOCKED.map(t => `User-agent: ${t}\nDisallow: /\n`).join("\n");
      return new Response("# Aegis\n" + rules + "\nUser-agent: Google-Extended\nDisallow: /\n\nUser-agent: Applebot-Extended\nDisallow: /\n", { headers: { "content-type": "text/plain" } });
    }
    if (isBlocked(request.headers.get("user-agent"))) {
      return new Response("Blocked by Aegis", { status: 403 });
    }
    return fetch(request);
  },
};
