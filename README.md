# Aegis — Block AI Everywhere

![Aegis](docs/cover.png)

**Aegis — the all-in-one AI blocker. Block AI scrapers taking your work, AI chatbots and AI features forced into your browser and phone, and AI trackers learning from you. One shield, everywhere. AI gets no data to learn on.** For everyone who never consented. Aegis identifies 30 known AI crawlers and control
tokens, generates blocking rules for robots.txt, nginx, Apache, Caddy and
Cloudflare Workers, and analyses your access logs to show which AI crawlers
hit your site, what paths they took, and whether they fetched robots.txt
first. Rust desktop GUI + CLI, standard-library core, fully offline.

**Get Aegis Pro (GUI + CLI + log analyser): US$29 one-time download —
https://buy.stripe.com/aFacMYbuT9O9fsdgmfbbG0E** — available immediately after payment. No refunds.

Free: the robots.txt generator on the
[landing page](https://simoesctt.github.io/aegis-ai-blocker/) and the CLI
`robots` command.

## Honest limits

robots.txt is voluntary. Honest crawlers (GPTBot, ClaudeBot, CCBot) obey it;
determined scrapers ignore it or spoof a browser user-agent and rotate IPs.
Server rules enforce a block at your edge against declared user-agents, and
the log analyser flags disguised-crawler behaviour (volume, missing referer,
no asset fetches, path enumeration) as a heuristic score for inspection —
not proof. No tool can promise perfect detection or perfect blocking.
Aegis raises the cost and shows you the evidence.

Blocking AI *search* crawlers (OAI-SearchBot, PerplexityBot) costs citations
in AI answers; blocking *training* crawlers costs nothing in search. The
default policy blocks training + control tokens and keeps search/user-fetch.

## Usage

```sh
aegis list                      # 30 known AI crawlers/tokens
aegis robots > robots.txt       # default policy
aegis robots --all              # block every AI crawler
aegis nginx                     # edge rules (also: apache, caddy, cloudflare)
aegis check-ua "Mozilla/5.0 (compatible; GPTBot/1.2)"
aegis analyse /var/log/nginx/access.log
aegis-gui                       # desktop GUI
```

## Build

```sh
cargo build --release
cargo build --release --manifest-path gui/Cargo.toml
cargo test --release
```

## The full suite

- **Website side:** website crawler blocker (above), WordPress plugin
  (`wordpress/`, installable zip in releases), Cloudflare Worker
  (`cloudflare/`), free robots.txt generator on the landing page.
- **Personal side:** browser extension (`extension/`, Chrome MV3 + Firefox)
  hiding AI Overviews, Copilot blocks, AI widgets and upsells; DNS/hosts
  blocklists (`dns/`: hosts, dnsmasq, Pi-hole, AdGuard, by category);
  Android app (`android/`, offline, no internet permission) generating
  per-category blocklists + AI-app disable guidance.
- **AI Crawler Report:** `report/` generator + monthly process; sample
  report is synthetic and labelled as such.

Honest limits: Aegis cannot detect all AI-generated content, cannot remove
AI inside closed apps, and robots.txt is voluntary. Blocking a DNS domain
breaks that service entirely — your choice, per category.

## Licence

Source-Available Licence 1.0 — Copyright (c) 2026 Americo Simoes (OLYSSIPO).
Individual use is open; Linux distributions and other redistributors may not
package, redistribute or sell Aegis without prior written permission.
Support: amexsimoes@gmail.com
