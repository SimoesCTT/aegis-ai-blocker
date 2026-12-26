# Aegis — AI Crawler Blocker

![Aegis](docs/cover.png)

**Your site. Your rules.** Aegis identifies 30 known AI crawlers and control
tokens, generates blocking rules for robots.txt, nginx, Apache, Caddy and
Cloudflare Workers, and analyses your access logs to show which AI crawlers
hit your site, what paths they took, and whether they fetched robots.txt
first. Rust desktop GUI + CLI, standard-library core, fully offline.

**Get Aegis Pro (GUI + CLI + log analyser): US$19 one-time download —
PAYHIP_URL_PLACEHOLDER** — available immediately after payment. No refunds.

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

Android is deliberately skipped: Aegis is a website-owner tool used beside
server logs and config files, which live on a desktop/server, not a phone.

## Licence

Source-Available Licence 1.0 — Copyright (c) 2026 Americo Simoes (OLYSSIPO).
Individual use is open; Linux distributions and other redistributors may not
package, redistribute or sell Aegis without prior written permission.
Support: amexsimoes@gmail.com
