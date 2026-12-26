=== Aegis All-in-One AI Blocker ===
Contributors: simoesctt
Tags: ai blocker, gptbot, robots.txt, crawler, scraping
Requires at least: 5.8
Tested up to: 6.8
Stable tag: 1.0.0
License: Source-Available Licence 1.0

Block AI training crawlers (GPTBot, ClaudeBot, CCBot, Bytespider and more) via robots.txt and optional 403 responses, with a blocked-hits counter.

== Description ==

AI companies crawl your site to train models. Aegis gives you the switch.

* 30 known AI crawlers/tokens: training, search, user-fetch and robots.txt control tokens (Google-Extended, Applebot-Extended).
* Default policy blocks training crawlers and control tokens, keeps AI search crawlers so assistants can still cite you.
* Optional hard block: HTTP 403 for selected crawler user-agents, with per-crawler blocked-hit counts in Settings > Aegis AI Blocker.

Honest limit: robots.txt is voluntary. Honest crawlers obey it; determined scrapers may ignore it or spoof a browser user-agent. No plugin can promise perfect blocking. Aegis raises the cost and shows you the counts.

Full desktop GUI + access-log analyser: https://simoesctt.github.io/aegis-ai-blocker/

== Installation ==

1. Upload the plugin zip via Plugins > Add New > Upload Plugin, or unzip into wp-content/plugins/.
2. Activate Aegis All-in-One AI Blocker.
3. Configure under Settings > Aegis AI Blocker.

== Frequently Asked Questions ==

= Will blocking GPTBot hurt my Google ranking? =
No. GPTBot is OpenAI's training crawler, separate from Googlebot. The default policy does not block search crawlers.

= Does this stop all scraping? =
No tool does. robots.txt is voluntary and user-agents can be spoofed. Aegis blocks declared AI crawlers and counts the hits.

== Changelog ==

= 1.0.0 =
* First release: 30 crawlers, robots.txt rules, optional 403 enforcement, blocked-hits counter.
