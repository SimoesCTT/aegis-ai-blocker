# Aegis — store copy & wiring spec (CONSISTENT format, like Plutarch)

## Payhip (parent/browser step — generic subagent cannot operate live browser)
Create a **digital download** product (NOT membership, NO unlock codes,
NO banner/template sections — same format as Plutarch Speech to Text Pro):
- Title: Aegis AI Blocker Pro — Block AI Everywhere
- Price: **US$19.00 one-time**
- Cover: docs/payhip-cover.png
- File: aegis-ai-blocker-pro.zip (repo root / release assets)
- Visible, Software collection
- Description: "Aegis AI Blocker Pro — Block AI Everywhere — block GPTBot, ClaudeBot,
  CCBot, Bytespider and 26 more AI crawlers from your website. Desktop GUI
  + Linux CLI: robots.txt, nginx, Apache, Caddy and Cloudflare rules, plus
  a log analyser showing which AI crawlers hit your site and whether they
  obeyed robots.txt. Your download is available immediately after payment.
  No refunds. Support amexsimoes@gmail.com"
- Verify live page shows cover, US$19.00, Add to Cart / Buy Now,
  "You will get a ZIP file". Then replace PAYHIP_URL_PLACEHOLDER in
  README.md and docs/index.html, push, verify Pages.

## Short description
Aegis blocks AI training crawlers from your website: 30 known crawlers,
robots.txt + server edge rules, and a log analyser that catches scrapers
ignoring your rules. Rust GUI + CLI, fully offline. US$19 download, no refunds.

## Tags
ai blocker, gptbot, claudebot, robots.txt, web scraping, crawler, nginx,
cloudflare, website protection, rust, offline, log analysis

## Promotion (parent/browser step)
Systems + AERA OS Facebook, Threads, Instagram. Feature-led, Payhip link,
no-refunds wording, gold cover. NOT AI Lounge. No fake engagement.
Draft: "AI crawlers are reading your site to train models — GPTBot, ClaudeBot,
CCBot, Bytespider. Aegis blocks 30 of them: robots.txt, nginx/Apache/Caddy/
Cloudflare edge rules, and a log analyser that shows who hit you and whether
they obeyed robots.txt. US$19 one-time download, no refunds. <PAYHIP_URL>"

## Workplace / school tier copy (prepared, price pending Americo)
"Aegis for Workplaces and Schools — one shield for every desk and classroom.
Block AI scrapers from your public site, AI chatbots and features on managed
browsers, and AI trackers on the network with DNS blocklists for Pi-hole/
AdGuard/dnsmasq. Per-category control: allow what teaching or work requires,
block the rest. Fully offline tools, no student/employee data collected,
no account, no telemetry. Site licence pricing on request:
amexsimoes@gmail.com. Honest limits: cannot remove AI inside closed apps,
cannot detect all AI content, robots.txt is voluntary."
