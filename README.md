# Aegis — Block AI Everywhere

![Aegis](docs/cover.png)

**Aegis — the all-in-one AI blocker. Block AI scrapers taking your work, AI chatbots and AI features forced into your browser and phone, and AI trackers learning from you. One shield, everywhere. AI gets no data to learn on. Intruders get the decoy, the evidence, and the invoice.** For everyone who never consented. Aegis identifies 58 known AI crawlers and control
tokens, generates blocking rules for robots.txt, nginx, Apache, Caddy and
Cloudflare Workers, and analyses your access logs to show which AI crawlers
hit your site, what paths they took, and whether they fetched robots.txt
first. Rust desktop GUI + CLI, standard-library core, fully offline.

**Get Aegis Pro (GUI + CLI + log analyser): US$29 one-time download —
https://buy.stripe.com/aFacMYbuT9O9fsdgmfbbG0E** — also on Payhip https://payhip.com/b/EVADj and itch.io https://amexsimoesgmailcom.itch.io/aegis-the-all-in-one-ai-blocker — available immediately after payment. No refunds.

Free: the robots.txt generator on the
[landing page](https://simoesctt.github.io/aegis-ai-blocker/) and the CLI
`robots` command.

## Decoy mode (opt-in): intruders get the decoy
They are not visitors. With decoy mode on, requests identifying as selected AI crawlers, following trap links, or scoring as disguised crawlers receive plausible generated decoy content — fake articles and facts with a per-site canary token and trap links only bots follow — instead of your real content, and intruder hits are logged/counted. Real human visitors and ordinary search engines always get the real site. Available in the WordPress plugin, Cloudflare Worker (DECOY=1), server configs (`aegis nginx-decoy|apache-decoy|caddy-decoy`) and CLI (`aegis decoy <site-seed> [path]`, `aegis decoy-robots <site-seed>`). Owner responsibility: decoy content is fake by design; do not point it at humans.

## Phase 2: data-licence portal — AI pays for data

Intruders get the decoy; paying guests get the real site. AI companies and
crawler operators buy a data licence at the
[portal](https://simoesctt.github.io/aegis-ai-blocker/licence.html) —
**Site US$99/year, Catalogue US$999/year, Enterprise negotiated** — receive a
signed licence key (`AEGIS1.<tier>.<expiry>.<site>.<signature>`, SHA-256 over
the owner's secret), and present it as header `X-Aegis-Licence-Key` on every
request. Licensed crawlers receive clean, canary-free content with
attribution; unlicensed AI crawlers receive the decoy, and canaries prove
the scrape if it surfaces. Discovery is machine-readable:
`/.well-known/ai-data-licence.json` on every protected site (WordPress and
Cloudflare serve it automatically), a licence line in robots.txt, and an
agent/MCP manifest (`docs/ai-data-licence-mcp.json`). Owner tooling:
`aegis licence-issue <secret> site <domain> 365`,
`aegis licence-verify <secret> <key> <domain>`,
`aegis licence-manifest <domain> <portal-url> <contact>`. WordPress: set the
licence secret in Settings → Aegis AI Blocker. Cloudflare: set
`LICENCE_SECRET` (and optionally `LICENCE_PORTAL`). No refunds. Honest
limit: a key proves payment, not crawler identity — pair with user-agent
checks and log analysis; leaked keys work until expiry or secret rotation.

## Phase 3: automated thief invoicing — the decoy, the evidence, and the invoice

Every phone and PC becomes a data centre AI has to pay for, and thieves
get billed automatically. A canary hit, trap-link hit, or unlicensed
known-crawler log entry becomes, with no manual paperwork:

1. **Forensic evidence pack** (`evidence.json` + print/PDF-ready
   `evidence.html`): crawler user-agent, IP, timestamp, trap path, canary
   ID, verbatim log line (Exhibit A), terms breached, and a SHA-256 hash
   chain (`hash = SHA-256(prev_hash | canonical incident)`) so tampering
   with any earlier record breaks every later hash. Identity is labelled
   with confidence: a company is named only when the declared user-agent
   matches a known crawler, and then at *medium* confidence because
   user-agents can be spoofed. Unknown scrapers are "Unidentified
   operator" — never a guessed name.
2. **Numbered settlement invoice** (`AEGIS-INV-YYYYMMDD-NNNN`, HTML/text/
   JSON): one-year licence price × settlement multiplier (default 3 —
   Site US$99 → **US$297**, Catalogue US$999 → **US$2,997**), due in 14
   days, payment-link config point (Stripe links drop in; until then a
   clearly-flagged placeholder, never a fake checkout).
3. **Draft email** to the operator's abuse/legal contact route from its
   own crawler documentation — polite, factual, evidence attached, no
   threats beyond a lawful small-claims option.
4. **Small-claims summary**: claimant, respondent, facts, amount,
   exhibits — ready for a no-lawyers small-claims filing.

Automation: `automation/aegis_watch.py scan` (cron-ready) scans logs /
incident files, dedupes repeat hits, chains hashes, persists the invoice
sequence, and queues each pack as `PENDING_OWNER_APPROVAL`.
**Nothing is ever auto-sent.** A legal claim needs the owner's explicit
yes; approval is one tap (`aegis_watch.py approve <entry>` produces a
send-ready draft; the owner sends it). CLI: `aegis incidents-from-log`,
`aegis evidence-pack`, `aegis evidence-verify`. GUI: Logs tab →
"Phase 3: evidence + invoice".

Honest legal limits: a canary proves inclusion of decoy content in a
dataset/model; a log line proves a request with a declared user-agent.
Neither guarantees a court outcome. The settlement amount is an offer to
settle, not a court-awarded sum. Jurisdiction, limitation periods and
small-claims caps vary. Not legal advice.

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
default policy (owner switch, since 1.1.4) blocks training, search and user-fetch; the owner opens a category only by choice, e.g. `aegis robots --allow=user-fetch` lets assistant-sent visitors in while training stays blocked.

## Usage

```sh
aegis list                      # 58 known AI crawlers/tokens
aegis robots > robots.txt       # default policy
aegis robots --allow=user-fetch # owner switch: allow one category only
aegis nginx                     # edge rules (also: apache, caddy, cloudflare)
aegis check-ua "Mozilla/5.0 (compatible; GPTBot/1.2)"
aegis analyse /var/log/nginx/access.log
aegis incidents-from-log /var/log/nginx/access.log example.com
python3 automation/aegis_watch.py scan --log /var/log/nginx/access.log --site example.com --queue ~/aegis-queue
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
