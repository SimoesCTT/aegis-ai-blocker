//! Aegis core: AI crawler identification, blocking-rule generation and
//! access-log analysis. Standard library only, fully offline.
//!
//! Honest limits: robots.txt is voluntary. Well-behaved crawlers obey it;
//! determined scrapers ignore it or disguise their user-agent. Server rules
//! (nginx/Apache/Caddy/Cloudflare) enforce a block at your edge, but a
//! scraper that spoofs a browser user-agent and rotates IP addresses can
//! still get through. Aegis raises the cost and shows you the evidence in
//! your logs; no tool can promise perfect detection or perfect blocking.

use std::collections::BTreeMap;

pub mod phase3;
pub use phase3::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// Collects content that may train models.
    Training,
    /// Indexes pages so AI search/assistants can cite them.
    Search,
    /// Fetches a page live because a user asked an assistant.
    UserFetch,
    /// robots.txt control token only; no crawler sends this user-agent.
    ControlToken,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Training => "training",
            Category::Search => "search",
            Category::UserFetch => "user-fetch",
            Category::ControlToken => "control-token",
        }
    }
    pub fn parse(s: &str) -> Option<Category> {
        match s.to_ascii_lowercase().as_str() {
            "training" => Some(Category::Training),
            "search" => Some(Category::Search),
            "user-fetch" | "userfetch" | "fetch" => Some(Category::UserFetch),
            "control-token" | "control" => Some(Category::ControlToken),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Crawler {
    /// robots.txt user-agent token.
    pub token: &'static str,
    pub operator: &'static str,
    pub category: Category,
    /// Whether the operator states it honours robots.txt.
    pub honours_robots: bool,
    pub note: &'static str,
}

use Category::*;

/// Curated list, names verified against operator documentation summaries
/// in December 2026. Operators rename crawlers; re-check before relying
/// on any single entry.
pub const CRAWLERS: &[Crawler] = &[
    Crawler { token: "GPTBot", operator: "OpenAI", category: Training, honours_robots: true, note: "Content that may train OpenAI models" },
    Crawler { token: "OAI-SearchBot", operator: "OpenAI", category: Search, honours_robots: true, note: "Indexes pages for ChatGPT search" },
    Crawler { token: "ChatGPT-User", operator: "OpenAI", category: UserFetch, honours_robots: false, note: "Fetches pages for a ChatGPT user; rules may not apply" },
    Crawler { token: "ClaudeBot", operator: "Anthropic", category: Training, honours_robots: true, note: "Content that may train Claude" },
    Crawler { token: "Claude-SearchBot", operator: "Anthropic", category: Search, honours_robots: true, note: "Indexes pages for Claude search" },
    Crawler { token: "Claude-User", operator: "Anthropic", category: UserFetch, honours_robots: true, note: "Fetches pages for a Claude user" },
    Crawler { token: "anthropic-ai", operator: "Anthropic", category: Training, honours_robots: true, note: "Legacy Anthropic training token" },
    Crawler { token: "CCBot", operator: "Common Crawl", category: Training, honours_robots: true, note: "Open web archive widely used for training" },
    Crawler { token: "Google-Extended", operator: "Google", category: ControlToken, honours_robots: true, note: "Controls Gemini training use of Googlebot crawls; no UA of its own" },
    Crawler { token: "Applebot-Extended", operator: "Apple", category: ControlToken, honours_robots: true, note: "Controls Apple model training use; no UA of its own" },
    Crawler { token: "PerplexityBot", operator: "Perplexity", category: Search, honours_robots: true, note: "Indexes pages for Perplexity answers" },
    Crawler { token: "Perplexity-User", operator: "Perplexity", category: UserFetch, honours_robots: false, note: "Fetches pages for a Perplexity user; generally ignores robots.txt" },
    Crawler { token: "Bytespider", operator: "ByteDance", category: Training, honours_robots: false, note: "ByteDance crawler; robots compliance not confirmed" },
    Crawler { token: "Amazonbot", operator: "Amazon", category: Training, honours_robots: true, note: "Improves Amazon products; may train models" },
    Crawler { token: "Amzn-SearchBot", operator: "Amazon", category: Search, honours_robots: true, note: "Amazon/Alexa search indexing" },
    Crawler { token: "meta-externalagent", operator: "Meta", category: Training, honours_robots: true, note: "Crawls for Meta AI models and products" },
    Crawler { token: "meta-externalfetcher", operator: "Meta", category: UserFetch, honours_robots: false, note: "Fetches links for a Meta AI user" },
    Crawler { token: "meta-webindexer", operator: "Meta", category: Search, honours_robots: true, note: "Indexes for citations in Meta AI products" },
    Crawler { token: "FacebookBot", operator: "Meta", category: Training, honours_robots: true, note: "Meta crawler token (not facebookexternalhit link previews)" },
    Crawler { token: "Diffbot", operator: "Diffbot", category: Training, honours_robots: true, note: "Structured-data extraction crawler" },
    Crawler { token: "ImagesiftBot", operator: "ImageSift", category: Training, honours_robots: true, note: "Image dataset crawler" },
    Crawler { token: "Omgilibot", operator: "Omgili", category: Training, honours_robots: true, note: "Discussion/forum data crawler" },
    Crawler { token: "cohere-ai", operator: "Cohere", category: Training, honours_robots: true, note: "Cohere training crawler token" },
    Crawler { token: "YouBot", operator: "You.com", category: Search, honours_robots: true, note: "You.com search/AI indexing" },
    Crawler { token: "AI2Bot", operator: "Allen Institute for AI", category: Training, honours_robots: true, note: "Research dataset crawler" },
    Crawler { token: "Timpibot", operator: "Timpi", category: Search, honours_robots: true, note: "Decentralised search index crawler" },
    Crawler { token: "MistralAI-Training", operator: "Mistral AI", category: Training, honours_robots: true, note: "Mistral training dataset crawler" },
    Crawler { token: "Google-Agent", operator: "Google", category: UserFetch, honours_robots: false, note: "Google agents browsing for a user" },
    Crawler { token: "Applebot", operator: "Apple", category: Search, honours_robots: true, note: "Siri/Spotlight search crawler" },
    Crawler { token: "bingbot", operator: "Microsoft", category: Search, honours_robots: true, note: "Bing search; Copilot draws on it" },
    Crawler { token: "DuckAssistBot", operator: "DuckDuckGo", category: Search, honours_robots: true, note: "Fetches pages in real time for DuckDuckGo AI-assisted answers; operator states not used for training, robots change takes up to 72h" },
    Crawler { token: "MistralAI-Index", operator: "Mistral AI", category: Search, honours_robots: true, note: "Indexes pages for Mistral search and answers" },
    Crawler { token: "MistralAI-User", operator: "Mistral AI", category: UserFetch, honours_robots: true, note: "Fetches pages for a Mistral user" },
    Crawler { token: "Amzn-User", operator: "Amazon", category: UserFetch, honours_robots: false, note: "Fetches pages for an Amazon/Alexa user; rules may not apply" },
    Crawler { token: "Claude-Agent", operator: "Anthropic", category: UserFetch, honours_robots: false, note: "Hosted browser agent acting for a Claude user; robots behaviour not stated" },
    Crawler { token: "OAI-AdsBot", operator: "OpenAI", category: UserFetch, honours_robots: false, note: "Validates landing pages submitted as ChatGPT ads; operator states not used to train foundation models, robots behaviour not stated" },
    Crawler { token: "GoogleOther", operator: "Google", category: Training, honours_robots: true, note: "Google generic crawler for product/research crawls outside Search" },
    Crawler { token: "Google-CloudVertexBot", operator: "Google", category: Training, honours_robots: true, note: "Crawls a site at its owner's request to build Vertex AI Agents; allow it if you run one" },
    Crawler { token: "Google-GeminiNotebook", operator: "Google", category: UserFetch, honours_robots: false, note: "Fetches pages a user adds as Gemini Notebook sources; user-triggered fetchers generally ignore robots.txt" },
    Crawler { token: "__usage_ai-training", operator: "IETF aipref draft", category: ControlToken, honours_robots: true, note: "Shared training-preference signal (draft, not a crawler): recognised by Anthropic since 2026-10-30, Microsoft from 2027-02-01, Google/OpenAI announced; keep per-crawler rules too" },
    Crawler { token: "KimiBot", operator: "Moonshot AI", category: Training, honours_robots: true, note: "Crawls content that may train Kimi foundation models; independent of Kimi search" },
    Crawler { token: "Kimi-SearchBot", operator: "Moonshot AI", category: Search, honours_robots: true, note: "Builds Kimi search index; blocking removes site from Kimi search results" },
    Crawler { token: "Kimi-User", operator: "Moonshot AI", category: UserFetch, honours_robots: false, note: "Fetches pages for a Kimi user; operator states robots.txt may not directly apply" },
    Crawler { token: "ExaSearchBot", operator: "Exa", category: Search, honours_robots: true, note: "Indexes pages for Exa AI search; requests signed with Web Bot Auth, no static IP ranges" },
    Crawler { token: "ExaUser", operator: "Exa", category: UserFetch, honours_robots: false, note: "Retrieves a page on demand for an Exa user/app; operator states robots.txt may not apply" },
    Crawler { token: "ShapBot", operator: "Parallel Web Systems", category: Search, honours_robots: true, note: "Builds Parallel search index for AI apps; honours Crawl-delay, signed with Web Bot Auth" },
    Crawler { token: "Shap-User", operator: "Parallel Web Systems", category: UserFetch, honours_robots: false, note: "Fetches pages for a Parallel user; operator states it is for visibility, not robots.txt control" },
    Crawler { token: "FirecrawlAgent", operator: "Firecrawl", category: UserFetch, honours_robots: true, note: "Extracts pages for Firecrawl API customers; operator documents this robots.txt token (crawls honour it, Enterprise override exists) and warns it is not necessarily the User-Agent header sent" },
    Crawler { token: "Bravebot", operator: "Brave", category: Search, honours_robots: false, note: "Observed Brave Search crawler user-agent feeding Brave AI Answers; Brave documents no token of its own and says its crawler follows Googlebot rules, so a server rule is the separate switch" },
    Crawler { token: "Manus-User", operator: "Manus", category: UserFetch, honours_robots: false, note: "Manus cloud-browser agent acting for a user; observed token, requests signed with Web Bot Auth, robots behaviour not documented by operator" },
    Crawler { token: "GoogleAgent-URLContext", operator: "Google", category: UserFetch, honours_robots: true, note: "Reported token for Gemini API URL-context fetches; Google does not document the token but states the tool adheres to robots.txt policies" },
    Crawler { token: "AzureAI-SearchBot", operator: "Microsoft (attributed)", category: Search, honours_robots: false, note: "AI search crawler name seen in logs and bot directories; Microsoft publishes no documentation for it, so attribution and robots behaviour are unconfirmed" },
    Crawler { token: "LinkupBot", operator: "Linkup", category: Search, honours_robots: true, note: "Builds Linkup search index powering search and web grounding for AI applications; operator states it respects robots.txt and publishes IP ranges" },
    Crawler { token: "Linkup-User", operator: "Linkup", category: UserFetch, honours_robots: false, note: "Fetches a single page on demand for a Linkup API application; operator makes no robots.txt statement for this fetcher" },
    Crawler { token: "Kagibot", operator: "Kagi", category: Search, honours_robots: true, note: "Kagi search crawler; honours rules naming Kagibot, and falls back to Googlebot rules when no Kagibot group exists, so name it explicitly" },
    Crawler { token: "OctenSearchBot", operator: "Octen", category: Search, honours_robots: true, note: "Indexes public pages for Octen AI search; operator states it respects robots.txt and signs requests with Web Bot Auth" },
    Crawler { token: "TavilyBot", operator: "Tavily (reported)", category: UserFetch, honours_robots: false, note: "Reported token for Tavily search-API fetches for AI agents; Tavily publishes no crawler documentation naming it, so robots behaviour is unconfirmed" },
    Crawler { token: "DeepSeekBot", operator: "DeepSeek (reported)", category: Training, honours_robots: false, note: "Reported DeepSeek training/search crawler name in public registries; DeepSeek publishes no crawler token or IP list, and registries report robots non-compliance" },
    Crawler { token: "PetalBot", operator: "Huawei", category: Search, honours_robots: true, note: "Builds the Petal Search index feeding Huawei Assistant and AI Search; Huawei states it follows robots.txt, verify by forward-confirmed reverse DNS ending petalsearch.com or aspiegel.com" },
    Crawler { token: "Andibot", operator: "Andi (reported)", category: Search, honours_robots: false, note: "AI search crawler name in public registries; no operator robots.txt policy found, so behaviour is unconfirmed" },
    Crawler { token: "PhindBot", operator: "Phind (reported)", category: UserFetch, honours_robots: false, note: "Assistant fetcher name in public registries; no operator robots.txt policy found, so behaviour is unconfirmed" },
    Crawler { token: "Claude-Web", operator: "Anthropic (reported legacy)", category: Training, honours_robots: false, note: "Legacy Anthropic token in public registries; Anthropic no longer documents it (ClaudeBot is the active token), so treat a hit as a clue, not proof" },
    Crawler { token: "GoogleAgent-Mariner", operator: "Google (reported)", category: UserFetch, honours_robots: false, note: "Reported Project Mariner browser-agent token; Google documents Google-Agent instead and Mariner shut down in May 2026, so treat a hit as unverified" },
];

pub fn crawlers_in(categories: &[Category]) -> Vec<&'static Crawler> {
    CRAWLERS.iter().filter(|c| categories.contains(&c.category)).collect()
}

/// Owner-controlled category switch. Every category is blocked by
/// default; the site owner may explicitly allow training, search or
/// user-fetch (e.g. allow user-fetch for assistant-sent visitors while
/// still refusing training). Control tokens follow training: they are
/// only dropped when the owner allows training.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnerPolicy {
    pub allow_training: bool,
    pub allow_search: bool,
    pub allow_user_fetch: bool,
}
impl OwnerPolicy {
    pub fn allow(&mut self, c: Category) {
        match c { Training=>self.allow_training=true, Search=>self.allow_search=true,
                  UserFetch=>self.allow_user_fetch=true, ControlToken=>self.allow_training=true }
    }
    pub fn allows(&self, c: Category) -> bool {
        match c { Training|ControlToken=>self.allow_training, Search=>self.allow_search, UserFetch=>self.allow_user_fetch }
    }
    pub fn blocked_categories(&self) -> Vec<Category> {
        [Training,Search,UserFetch,ControlToken].into_iter().filter(|c|!self.allows(*c)).collect()
    }
    pub fn selected(&self) -> Vec<&'static Crawler> { crawlers_in(&self.blocked_categories()) }
}
/// Default policy: block every category. Owner opens a category only
/// by explicit choice (see OwnerPolicy / --allow=...).
pub fn default_categories() -> Vec<Category> {
    OwnerPolicy::default().blocked_categories()
}

/// Match a user-agent string to a known AI crawler (case-insensitive
/// substring on the token). Longest token wins so Claude-SearchBot is not
/// reported as ClaudeBot.
pub fn match_user_agent(ua: &str) -> Option<&'static Crawler> {
    let lower = ua.to_ascii_lowercase();
    CRAWLERS
        .iter()
        .filter(|c| c.category != ControlToken)
        // "Applebot-Extended" is a control token, not the Applebot crawler.
        .filter(|c| {
            !CRAWLERS.iter().any(|t| {
                t.category == ControlToken
                    && lower.contains(&t.token.to_ascii_lowercase())
                    && t.token.to_ascii_lowercase().contains(&c.token.to_ascii_lowercase())
            })
        })
        .filter(|c| lower.contains(&c.token.to_ascii_lowercase()))
        .max_by_key(|c| c.token.len())
}

const HEADER: &str = "# Generated by Aegis - all-in-one AI blocker (OLYSSIPO)\n\
# robots.txt is voluntary: honest crawlers obey it, determined scrapers\n\
# ignore it. Pair this with server rules (nginx/Apache/Caddy/Cloudflare)\n\
# and check your logs. https://simoesctt.github.io/aegis-ai-blocker/\n";

pub fn robots_txt(selected: &[&Crawler]) -> String {
    let mut out = String::from(HEADER);
    for c in selected {
        out.push_str(&format!(
            "\n# {} ({}, {}){}\nUser-agent: {}\nDisallow: /\n",
            c.token,
            c.operator,
            c.category.label(),
            if c.honours_robots { "" } else { " - may ignore robots.txt" },
            c.token
        ));
    }
    out
}

fn ua_regex(selected: &[&Crawler]) -> String {
    selected
        .iter()
        .filter(|c| c.category != ControlToken)
        .map(|c| c.token.replace('.', "\\.").replace('-', "\\-"))
        .collect::<Vec<_>>()
        .join("|")
}

pub fn nginx_config(selected: &[&Crawler]) -> String {
    format!(
        "# Aegis: block AI crawlers at the edge (nginx)\n\
         # Place inside your server {{ }} block. Robots-only control\n\
         # tokens have no user-agent; they belong in robots.txt only.\n\
         if ($http_user_agent ~* \"({})\") {{\n    return 403;\n}}\n",
        ua_regex(selected)
    )
}

pub fn apache_config(selected: &[&Crawler]) -> String {
    format!(
        "# Aegis: block AI crawlers at the edge (Apache .htaccess)\n\
         RewriteEngine On\n\
         RewriteCond %{{HTTP_USER_AGENT}} ({}) [NC]\n\
         RewriteRule .* - [F,L]\n",
        ua_regex(selected)
    )
}

pub fn caddy_config(selected: &[&Crawler]) -> String {
    format!(
        "# Aegis: block AI crawlers at the edge (Caddyfile)\n\
         @aegis_ai header_regexp User-Agent (?i)({})\n\
         respond @aegis_ai \"Blocked by Aegis\" 403\n",
        ua_regex(selected)
    )
}

pub fn cloudflare_worker(selected: &[&Crawler]) -> String {
    let list = selected
        .iter()
        .filter(|c| c.category != ControlToken)
        .map(|c| format!("\"{}\"", c.token.to_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "// Aegis: block AI crawlers at the edge (Cloudflare Worker)\n\
         const BLOCKED = [{list}];\n\
         export default {{\n  async fetch(request, env, ctx) {{\n    \
         const ua = (request.headers.get(\"user-agent\") || \"\").toLowerCase();\n    \
         if (BLOCKED.some((bot) => ua.includes(bot))) {{\n      \
         return new Response(\"Blocked by Aegis\", {{ status: 403 }});\n    }}\n    \
         return fetch(request);\n  }},\n}};\n"
    )
}

// ---------- Access-log analysis ----------

#[derive(Debug, Clone, Default)]
pub struct LogEntry {
    pub ip: String,
    pub method: String,
    pub path: String,
    pub status: u32,
    pub referer: String,
    pub user_agent: String,
}

/// Parse one Apache/Nginx combined-log line:
/// ip - - [date] "METHOD path HTTP/x" status bytes "referer" "user-agent"
pub fn parse_log_line(line: &str) -> Option<LogEntry> {
    let ip = line.split_whitespace().next()?.to_string();
    let quoted: Vec<&str> = line.split('"').collect();
    // quoted[1] = request, quoted[3] = referer, quoted[5] = user-agent
    if quoted.len() < 6 {
        return None;
    }
    let mut req = quoted[1].split_whitespace();
    let method = req.next().unwrap_or("").to_string();
    let path = req.next().unwrap_or("").to_string();
    let status: u32 = quoted[2].split_whitespace().next()?.parse().ok()?;
    Some(LogEntry {
        ip,
        method,
        path,
        status,
        referer: quoted[3].to_string(),
        user_agent: quoted[5].to_string(),
    })
}

#[derive(Debug, Default)]
pub struct CrawlerHits {
    pub token: &'static str,
    pub operator: &'static str,
    pub hits: usize,
    pub paths: BTreeMap<String, usize>,
    pub ips: BTreeMap<String, usize>,
    pub fetched_robots: bool,
    pub served_ok: usize,
}

#[derive(Debug)]
pub struct Suspect {
    pub ip: String,
    pub user_agent: String,
    pub requests: usize,
    pub score: u32,
    pub reasons: Vec<String>,
}

#[derive(Debug, Default)]
pub struct LogReport {
    pub total_lines: usize,
    pub parsed: usize,
    pub crawler_hits: Vec<CrawlerHits>,
    pub suspects: Vec<Suspect>,
}

fn is_asset(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    [".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".webp"]
        .iter()
        .any(|e| p.ends_with(e))
}

/// Analyse combined-format access logs. Known crawlers are matched by
/// user-agent. Unknown clients are scored for disguised-crawler signals
/// available in logs alone: request volume, no referer, no asset fetches,
/// wide path enumeration, error probing. This is a heuristic score, not
/// proof: a score flags an IP for the owner to inspect, nothing more.
pub fn analyse_logs(text: &str) -> LogReport {
    let mut report = LogReport::default();
    let mut by_token: BTreeMap<&'static str, CrawlerHits> = BTreeMap::new();
    #[derive(Default)]
    struct IpStats {
        ua: String,
        requests: usize,
        no_referer: usize,
        assets: usize,
        errors: usize,
        paths: std::collections::BTreeSet<String>,
    }
    let mut by_ip: BTreeMap<String, IpStats> = BTreeMap::new();

    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        report.total_lines += 1;
        let Some(e) = parse_log_line(line) else { continue };
        report.parsed += 1;
        if let Some(c) = match_user_agent(&e.user_agent) {
            let h = by_token.entry(c.token).or_insert_with(|| CrawlerHits {
                token: c.token,
                operator: c.operator,
                ..Default::default()
            });
            h.hits += 1;
            *h.paths.entry(e.path.clone()).or_default() += 1;
            *h.ips.entry(e.ip.clone()).or_default() += 1;
            if e.path.starts_with("/robots.txt") {
                h.fetched_robots = true;
            }
            if e.status < 400 {
                h.served_ok += 1;
            }
        } else {
            let s = by_ip.entry(e.ip.clone()).or_default();
            s.ua = e.user_agent.clone();
            s.requests += 1;
            if e.referer == "-" || e.referer.is_empty() {
                s.no_referer += 1;
            }
            if is_asset(&e.path) {
                s.assets += 1;
            }
            if e.status >= 400 {
                s.errors += 1;
            }
            s.paths.insert(e.path.clone());
        }
    }
    report.crawler_hits = by_token.into_values().collect();
    report.crawler_hits.sort_by(|a, b| b.hits.cmp(&a.hits));

    for (ip, s) in by_ip {
        if s.requests < 20 {
            continue;
        }
        let mut score = 0u32;
        let mut reasons = Vec::new();
        if s.requests >= 200 {
            score += 30;
            reasons.push(format!("{} requests in log window", s.requests));
        } else if s.requests >= 50 {
            score += 20;
            reasons.push(format!("{} requests in log window", s.requests));
        } else {
            score += 10;
            reasons.push(format!("{} requests in log window", s.requests));
        }
        if s.no_referer * 10 >= s.requests * 9 {
            score += 25;
            reasons.push("almost never sends a referer".into());
        }
        if s.assets == 0 {
            score += 25;
            reasons.push("never fetches CSS/JS/images (browsers do)".into());
        }
        if s.paths.len() >= 50 {
            score += 15;
            reasons.push(format!("enumerated {} distinct paths", s.paths.len()));
        }
        if s.errors * 4 >= s.requests {
            score += 5;
            reasons.push("many 4xx responses (probing)".into());
        }
        if score >= 50 {
            report.suspects.push(Suspect {
                ip,
                user_agent: s.ua,
                requests: s.requests,
                score: score.min(100),
                reasons,
            });
        }
    }
    report.suspects.sort_by(|a, b| b.score.cmp(&a.score));
    report
}

impl LogReport {
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "Aegis log analysis: {} lines, {} parsed.\n",
            self.total_lines, self.parsed
        );
        if self.crawler_hits.is_empty() {
            out.push_str("\nNo known AI crawlers found in this log.\n");
        }
        for h in &self.crawler_hits {
            out.push_str(&format!(
                "\n{} ({}) - {} hits from {} IP(s), {} served OK, robots.txt fetched: {}\n",
                h.token,
                h.operator,
                h.hits,
                h.ips.len(),
                h.served_ok,
                if h.fetched_robots { "yes" } else { "no" }
            ));
            let mut paths: Vec<_> = h.paths.iter().collect();
            paths.sort_by(|a, b| b.1.cmp(a.1));
            for (p, n) in paths.iter().take(10) {
                out.push_str(&format!("    {n:>5}  {p}\n"));
            }
            if !h.fetched_robots && h.served_ok > 0 {
                out.push_str(
                    "    NOTE: crawled content without fetching robots.txt in this window.\n",
                );
            }
        }
        if !self.suspects.is_empty() {
            out.push_str(
                "\nPossible disguised crawlers (heuristic score, inspect before blocking):\n",
            );
            for s in &self.suspects {
                out.push_str(&format!(
                    "  {} score {}/100, {} requests, UA: {}\n      {}\n",
                    s.ip,
                    s.score,
                    s.requests,
                    s.user_agent,
                    s.reasons.join("; ")
                ));
            }
        }
        out.push_str(
            "\nLimits: user-agents can be spoofed and IPs rotated. A score is a\n\
             flag for inspection, not proof. robots.txt is voluntary.\n",
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_crawlers() {
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; GPTBot/1.2)").unwrap().token, "GPTBot");
        assert_eq!(match_user_agent("ClaudeBot/1.0").unwrap().token, "ClaudeBot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; PerplexityBot/1.0)").unwrap().token, "PerplexityBot");
        assert_eq!(match_user_agent("meta-externalagent/1.1").unwrap().token, "meta-externalagent");
        assert_eq!(match_user_agent("DuckAssistBot/1.2; (+http://duckduckgo.com/duckassistbot.html)").unwrap().token, "DuckAssistBot");
        assert_eq!(match_user_agent("MistralAI-Index/1.0").unwrap().token, "MistralAI-Index");
        assert_eq!(match_user_agent("MistralAI-User/1.0").unwrap().token, "MistralAI-User");
        assert_eq!(match_user_agent("Amzn-User/1.0").unwrap().token, "Amzn-User");
        assert_eq!(match_user_agent("Claude-Agent/1.0").unwrap().token, "Claude-Agent");
        assert_eq!(match_user_agent("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; KimiBot/1.0").unwrap().token, "KimiBot");
        assert_eq!(match_user_agent("Kimi-SearchBot/1.0").unwrap().token, "Kimi-SearchBot");
        assert_eq!(match_user_agent("Kimi-User/1.0").unwrap().token, "Kimi-User");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; ExaSearchBot/1.0)").unwrap().token, "ExaSearchBot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; ExaUser/1.0)").unwrap().token, "ExaUser");
        assert_eq!(match_user_agent("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ShapBot/0.1.0").unwrap().token, "ShapBot");
        assert_eq!(match_user_agent("Shap-User/0.1.0").unwrap().token, "Shap-User");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; FirecrawlAgent/1.0; +https://firecrawl.dev/bot)").unwrap().token, "FirecrawlAgent");
        assert_eq!(match_user_agent("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Bravebot/1.0; +https://search.brave.com/help/brave-search-crawler)").unwrap().token, "Bravebot");
        assert_eq!(match_user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/156.0.0.0 Safari/537.36; Manus-User/1.0").unwrap().token, "Manus-User");
        assert_eq!(match_user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; GoogleAgent-URLContext) Chrome/158.0.0.0 Safari/537.36").unwrap().token, "GoogleAgent-URLContext");
        assert_eq!(match_user_agent("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; AzureAI-SearchBot/1.0;").unwrap().token, "AzureAI-SearchBot");
        assert_eq!(match_user_agent("LinkupBot/1.0 (LinkupBot for web indexing; https://www.linkup.so/bot; bot@linkup.so)").unwrap().token, "LinkupBot");
        assert_eq!(match_user_agent("Linkup-User/1.0").unwrap().token, "Linkup-User");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; Kagibot/1.0; +https://kagi.com/bot)").unwrap().token, "Kagibot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; OctenSearchBot/1.0; +https://crawler.octen.ai/)").unwrap().token, "OctenSearchBot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; TavilyBot/1.0)").unwrap().token, "TavilyBot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; DeepSeekBot/1.0)").unwrap().token, "DeepSeekBot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)").unwrap().token, "PetalBot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; Andibot/1.0)").unwrap().token, "Andibot");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; PhindBot/1.0)").unwrap().token, "PhindBot");
        assert_eq!(match_user_agent("Claude-Web/1.0").unwrap().token, "Claude-Web");
        assert_eq!(match_user_agent("Mozilla/5.0 (compatible; GoogleAgent-Mariner)").unwrap().token, "GoogleAgent-Mariner");
    }

    #[test]
    fn longest_token_wins() {
        assert_eq!(match_user_agent("Claude-SearchBot/1.0").unwrap().token, "Claude-SearchBot");
        assert_eq!(match_user_agent("meta-externalfetcher/1.1").unwrap().token, "meta-externalfetcher");
    }

    #[test]
    fn control_tokens_never_match_ua() {
        assert!(match_user_agent("Google-Extended").is_none());
        assert!(match_user_agent("Applebot-Extended").is_none());
    }

    #[test]
    fn browser_ua_does_not_match() {
        assert!(match_user_agent("Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0").is_none());
    }

    #[test]
    fn robots_includes_control_tokens() {
        let sel = crawlers_in(&default_categories());
        let r = robots_txt(&sel);
        assert!(r.contains("User-agent: GPTBot\nDisallow: /"));
        assert!(r.contains("User-agent: Google-Extended"));
        assert!(r.contains("User-agent: CCBot"));
        assert!(r.contains("User-agent: PerplexityBot"), "search blocked by default");
        assert!(r.contains("User-agent: ChatGPT-User"), "user-fetch blocked by default");
    }

    #[test]
    fn server_configs_exclude_control_tokens() {
        let sel = crawlers_in(&default_categories());
        for cfg in [nginx_config(&sel), apache_config(&sel), caddy_config(&sel), cloudflare_worker(&sel)] {
            assert!(cfg.contains("GPTBot") || cfg.contains("gptbot"));
            assert!(!cfg.contains("Google-Extended") && !cfg.contains("google-extended"));
        }
        assert!(nginx_config(&sel).contains("return 403"));
        assert!(apache_config(&sel).contains("[F,L]"));
        assert!(caddy_config(&sel).contains("403"));
        assert!(cloudflare_worker(&sel).contains("status: 403"));
    }

    #[test]
    fn owner_switch_allows_only_chosen_category() {
        let mut p = OwnerPolicy::default();
        assert_eq!(p.selected().len(), CRAWLERS.len(), "all blocked by default");
        p.allow(UserFetch);
        let r = robots_txt(&p.selected());
        assert!(!r.contains("User-agent: ChatGPT-User"));
        assert!(!r.contains("User-agent: Perplexity-User"));
        assert!(r.contains("User-agent: GPTBot"), "training still blocked");
        assert!(r.contains("User-agent: PerplexityBot"), "search still blocked");
        let mut p2 = OwnerPolicy::default(); p2.allow(Search);
        assert!(!robots_txt(&p2.selected()).contains("User-agent: PerplexityBot"));
        assert!(robots_txt(&p2.selected()).contains("User-agent: ChatGPT-User"));
    }

    #[test]
    fn all_categories_selectable() {
        let sel = crawlers_in(&[Training, Search, UserFetch, ControlToken]);
        assert_eq!(sel.len(), CRAWLERS.len());
        assert_eq!(CRAWLERS.len(), 63);
    }

    #[test]
    fn parses_combined_log() {
        let line = r#"66.249.1.1 - - [27/Dec/2026:06:00:00 +0800] "GET /article HTTP/1.1" 200 5123 "-" "Mozilla/5.0 (compatible; GPTBot/1.2)""#;
        let e = parse_log_line(line).unwrap();
        assert_eq!(e.ip, "66.249.1.1");
        assert_eq!(e.path, "/article");
        assert_eq!(e.status, 200);
        assert!(e.user_agent.contains("GPTBot"));
        assert!(parse_log_line("garbage").is_none());
    }

    #[test]
    fn analysis_reports_crawlers_and_robots() {
        let mut log = String::new();
        log.push_str("1.1.1.1 - - [d] \"GET /robots.txt HTTP/1.1\" 200 100 \"-\" \"ClaudeBot/1.0\"\n");
        for i in 0..5 {
            log.push_str(&format!("1.1.1.1 - - [d] \"GET /p{i} HTTP/1.1\" 200 100 \"-\" \"ClaudeBot/1.0\"\n"));
        }
        for i in 0..3 {
            log.push_str(&format!("2.2.2.2 - - [d] \"GET /x{i} HTTP/1.1\" 200 100 \"-\" \"Bytespider\"\n"));
        }
        let r = analyse_logs(&log);
        assert_eq!(r.parsed, 9);
        assert_eq!(r.crawler_hits[0].token, "ClaudeBot");
        assert!(r.crawler_hits[0].fetched_robots);
        let bytes = r.crawler_hits.iter().find(|h| h.token == "Bytespider").unwrap();
        assert!(!bytes.fetched_robots);
        assert!(r.to_text().contains("without fetching robots.txt"));
    }

    #[test]
    fn disguised_crawler_scoring() {
        let mut log = String::new();
        // Disguised: browser UA, 300 hits, no referer, no assets, many paths.
        for i in 0..300 {
            log.push_str(&format!(
                "9.9.9.9 - - [d] \"GET /page{i} HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0 (Windows NT 10.0) Chrome/120\"\n"
            ));
        }
        // Human: referers + assets.
        for i in 0..30 {
            log.push_str(&format!(
                "8.8.8.8 - - [d] \"GET /style{i}.css HTTP/1.1\" 200 100 \"https://example.com/\" \"Mozilla/5.0 Firefox/128\"\n"
            ));
        }
        let r = analyse_logs(&log);
        assert_eq!(r.suspects.len(), 1);
        assert_eq!(r.suspects[0].ip, "9.9.9.9");
        assert!(r.suspects[0].score >= 80);
    }
}

// ---------- Personal side: AI service domain blocklists ----------

pub const AI_DOMAIN_CATEGORIES: &[(&str, &[&str])] = &[
    ("chatbots", &["chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
        "copilot.microsoft.com", "www.perplexity.ai", "poe.com", "character.ai",
        "chat.deepseek.com", "grok.com", "meta.ai", "duck.ai"]),
    ("ai-search", &["www.perplexity.ai", "you.com", "search.brave.com", "kagi.com"]),
    ("ai-image", &["www.midjourney.com", "labs.openai.com", "firefly.adobe.com",
        "leonardo.ai", "ideogram.ai", "stability.ai"]),
    ("ai-writing", &["www.jasper.ai", "copy.ai", "writesonic.com", "grammarly.com", "quillbot.com"]),
    ("ai-trackers", &["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"]),
];

/// Generate a DNS/hosts blocklist. Honest limit: blocking a domain breaks
/// that service entirely; the user chooses categories deliberately.
pub fn dns_blocklist(format: &str, categories: &[&str]) -> String {
    let mut out = String::from("# Aegis AI blocklist - blocking a domain breaks that service entirely.\n");
    for (cat, domains) in AI_DOMAIN_CATEGORIES {
        if !categories.is_empty() && !categories.contains(cat) {
            continue;
        }
        out.push_str(&format!("# Category: {cat}\n"));
        for d in *domains {
            out.push_str(&match format {
                "dnsmasq" => format!("address=/{d}/0.0.0.0\n"),
                "pihole" => format!("{d}\n"),
                "adguard" => format!("||{d}^\n"),
                _ => format!("0.0.0.0 {d}\n"),
            });
        }
    }
    out
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    #[test]
    fn dns_formats() {
        assert!(dns_blocklist("hosts", &["chatbots"]).contains("0.0.0.0 chatgpt.com"));
        assert!(dns_blocklist("hosts", &["chatbots"]).contains("0.0.0.0 duck.ai"));
        assert!(dns_blocklist("dnsmasq", &[]).contains("address=/claude.ai/0.0.0.0"));
        assert!(dns_blocklist("adguard", &["ai-image"]).contains("||leonardo.ai^"));
        assert!(!dns_blocklist("hosts", &["ai-writing"]).contains("chatgpt.com"));
    }
}

// ---------- Decoy / honeypot layer: intruders get the decoy ----------
// Opt-in. Requests identifying as selected AI crawlers, following trap
// links, or scoring as disguised crawlers receive plausible generated
// decoy content with a per-site canary token and poisoned facts instead of
// real content. Real human visitors and ordinary search engines are
// unaffected. Owner responsibility: decoy content is fake by design; do
// not point it at humans, and check your jurisdiction/hosting terms.

fn decoy_hash(s: &str) -> u64 {
    // FNV-1a 64: deterministic, std-only. Not cryptographic; canary tokens
    // identify leakage, they are not secrets to protect.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}
pub fn canary_token(site_seed: &str, path: &str) -> String {
    format!("AEGIS-CANARY-{:016x}-{:08x}", decoy_hash(site_seed), (decoy_hash(&format!("{site_seed}|{path}")) >> 32) as u32)
}
pub fn trap_path(site_seed: &str) -> String { format!("/aegis-trap-{:08x}/", (decoy_hash(site_seed) >> 32) as u32) }

const DECOY_SUBJECTS: &[&str] = &["the harbour ledger","the northern orchard survey","the municipal clock archive","the coastal ferry timetable","the valley grain cooperative","the old observatory log"];
const DECOY_CLAIMS: &[&str] = &["recorded its highest total in the spring quarter","moved its annual meeting to the second Tuesday","reported a surplus after the winter repairs","catalogued three hundred entries before the rains","adopted a new schedule for the coming season"];

pub fn decoy_article(site_seed: &str, path: &str) -> String {
    let h = decoy_hash(&format!("{site_seed}|{path}"));
    let subject = DECOY_SUBJECTS[(h % DECOY_SUBJECTS.len() as u64) as usize];
    let claim = DECOY_CLAIMS[((h >> 8) % DECOY_CLAIMS.len() as u64) as usize];
    let year = 1950 + (h % 70);
    let figure = 100 + (h % 9000);
    let canary = canary_token(site_seed, path);
    let trap = trap_path(site_seed);
    format!("<!DOCTYPE html><html><head><title>Notes on {subject}</title><meta name=\"robots\" content=\"noindex\"></head><body><h1>Notes on {subject}</h1><p>In {year}, {subject} {claim}, with a recorded figure of {figure} units. Local historians cite reference {canary} for this entry.</p><p>The archive notes that the committee approved the measure unanimously and that copies were deposited with the district office.</p><p>Further entries: <a href=\"{trap}entry-{figure}/\">archive entry {figure}</a> <a href=\"{trap}index/\">full index</a></p><!-- {canary} --></body></html>\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route { Visitor, Intruder }
/// Intruder = selected AI crawler UA, trap-path hit, or disguised-crawler
/// score at/above threshold. Everyone else is a visitor and gets real
/// content. Search engines not in the selected set are visitors.
pub fn route_request(ua: &str, path: &str, site_seed: &str, selected: &[&Crawler], disguised_score: u32) -> Route {
    if path.starts_with(&trap_path(site_seed)) { return Route::Intruder; }
    if disguised_score >= 50 { return Route::Intruder; }
    match match_user_agent(ua) {
        Some(c) if selected.iter().any(|s| s.token == c.token) => Route::Intruder,
        _ => Route::Visitor,
    }
}
pub fn decoy_robots(site_seed: &str) -> String { format!("User-agent: *\nDisallow: {}\n", trap_path(site_seed)) }
pub fn nginx_decoy_config(selected: &[&Crawler]) -> String { format!("# Aegis decoy (nginx): intruders get the decoy, visitors get the real site.\n# Serve decoy_article output at /aegis-decoy.html; log intruder hits.\nif ($http_user_agent ~* \"({})\") {{\n    rewrite ^ /aegis-decoy.html last;\n}}\n", ua_regex(selected)) }
pub fn apache_decoy_config(selected: &[&Crawler]) -> String { format!("# Aegis decoy (Apache): intruders get the decoy.\nRewriteEngine On\nRewriteCond %{{HTTP_USER_AGENT}} ({}) [NC]\nRewriteRule .* /aegis-decoy.html [L]\n", ua_regex(selected)) }
pub fn caddy_decoy_config(selected: &[&Crawler]) -> String { format!("# Aegis decoy (Caddy): intruders get the decoy.\n@aegis_ai header_regexp User-Agent (?i)({})\nrewrite @aegis_ai /aegis-decoy.html\n", ua_regex(selected)) }

#[cfg(test)]
mod decoy_tests {
    use super::*;
    #[test] fn canary_unique_per_site_and_path() {
        assert_ne!(canary_token("site-a","/x"), canary_token("site-b","/x"));
        assert_ne!(canary_token("site-a","/x"), canary_token("site-a","/y"));
        assert_eq!(canary_token("site-a","/x"), canary_token("site-a","/x"));
    }
    #[test] fn decoy_contains_canary_and_trap() {
        let d = decoy_article("mysite", "/article");
        assert!(d.contains(&canary_token("mysite","/article")));
        assert!(d.contains(&trap_path("mysite")));
        assert!(d.contains("noindex"));
    }
    #[test] fn routing_intruder_vs_visitor() {
        let sel = crawlers_in(&default_categories());
        assert_eq!(route_request("GPTBot/1.2","/a","s",&sel,0), Route::Intruder);
        assert_eq!(route_request("Mozilla/5.0 Firefox/128","/a","s",&sel,0), Route::Visitor);
        assert_eq!(route_request("Googlebot/2.1","/a","s",&sel,0), Route::Visitor);
        assert_eq!(route_request("PerplexityBot/1.0","/a","s",&sel,0), Route::Intruder); // search blocked by default
        let mut pol=OwnerPolicy::default(); pol.allow(Search);
        assert_eq!(route_request("PerplexityBot/1.0","/a","s",&pol.selected(),0), Route::Visitor); // owner allowed search
        assert_eq!(route_request("Mozilla/5.0 Chrome/120",&trap_path("s"),"s",&sel,0), Route::Intruder);
        assert_eq!(route_request("Mozilla/5.0 Chrome/120","/a","s",&sel,80), Route::Intruder);
        assert_eq!(route_request("Mozilla/5.0 Chrome/120","/a","s",&sel,10), Route::Visitor);
    }
    #[test] fn decoy_configs() {
        let sel = crawlers_in(&default_categories());
        assert!(nginx_decoy_config(&sel).contains("aegis-decoy.html"));
        assert!(apache_decoy_config(&sel).contains("aegis-decoy.html"));
        assert!(caddy_decoy_config(&sel).contains("aegis-decoy.html"));
        assert!(decoy_robots("s").contains("Disallow: /aegis-trap-"));
    }
}

// ---------- Phase 2: data-licence portal — AI pays for clean data ----------
// Doctrine: intruders get the decoy; licensed crawlers get the real,
// canary-free content. A licence key is issued after payment and checked
// at the edge (WordPress / Cloudflare / origin). Key format:
//   AEGIS1.<tier>.<expiry-unix>.<site>.<sig32>
// sig32 = first 32 hex chars of SHA-256(secret|tier|expiry|site).
// The secret is chosen by the site owner and never published; without it
// keys cannot be forged. Honest limits: a leaked key works until expiry
// or secret rotation; a key proves payment, not crawler identity — pair
// it with user-agent checks and log analysis.

pub const LICENCE_TIERS: &[(&str, u32, &str)] = &[
    ("site", 99, "One site, one year: clean canary-free access for your declared crawler, attribution required"),
    ("catalogue", 999, "Catalogue of sites under one operator, one year: clean feed access, priority updates"),
    ("enterprise", 0, "Enterprise / training-scale: negotiated terms, contact the owner"),
];
pub const LICENCE_HEADER: &str = "X-Aegis-Licence-Key";
pub const LICENCE_DISCOVERY_PATH: &str = "/.well-known/ai-data-licence.json";

pub(crate) fn sha256_hex_pub(input: &[u8]) -> String { sha256_hex(input) }
fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let bitlen = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[i*4],chunk[i*4+1],chunk[i*4+2],chunk[i*4+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh) = (h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        for (i,v) in [a,b,c,d,e,f,g,hh].iter().enumerate() { h[i]=h[i].wrapping_add(*v); }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

fn licence_sig(secret: &str, tier: &str, expiry: u64, site: &str) -> String {
    sha256_hex(format!("{secret}|{tier}|{expiry}|{}", site.to_ascii_lowercase()).as_bytes())[..32].to_string()
}

/// Issue a licence key after payment. Owner-side only (needs the secret).
pub fn issue_licence_key(secret: &str, tier: &str, site: &str, expiry_unix: u64) -> Option<String> {
    if !LICENCE_TIERS.iter().any(|(t,_,_)| *t == tier) || secret.is_empty() { return None; }
    let site = site.to_ascii_lowercase();
    Some(format!("AEGIS1.{tier}.{expiry_unix}.{site}.{}", licence_sig(secret, tier, expiry_unix, &site)))
}

/// Verify a presented key for this site at time `now_unix`.
/// Returns the tier on success. Constant-time signature comparison.
pub fn verify_licence_key(secret: &str, key: &str, site: &str, now_unix: u64) -> Option<&'static str> {
    let parts: Vec<&str> = key.trim().split('.').collect();
    if parts.len() < 5 || parts[0] != "AEGIS1" { return None; }
    let tier = LICENCE_TIERS.iter().find(|(t,_,_)| *t == parts[1])?.0;
    let expiry: u64 = parts[2].parse().ok()?;
    if expiry < now_unix { return None; }
    let key_site = parts[3..parts.len()-1].join(".");
    if key_site != site.to_ascii_lowercase() { return None; }
    let expected = licence_sig(secret, tier, expiry, &key_site);
    let given = parts[parts.len()-1];
    if given.len() != expected.len() { return None; }
    let mut diff = 0u8;
    for (a,b) in given.bytes().zip(expected.bytes()) { diff |= a ^ b; }
    if diff == 0 { Some(tier) } else { None }
}

/// Phase-2 routing: a valid licence key turns an intruder into a paying
/// guest (real content); everyone else follows Phase-1 routing.
pub fn route_with_licence(ua: &str, path: &str, site_seed: &str, selected: &[&Crawler],
                          disguised_score: u32, secret: &str, presented_key: Option<&str>,
                          site: &str, now_unix: u64) -> Route {
    if let Some(k) = presented_key {
        if verify_licence_key(secret, k, site, now_unix).is_some() { return Route::Visitor; }
    }
    route_request(ua, path, site_seed, selected, disguised_score)
}

/// Machine-readable licence discovery document for
/// /.well-known/ai-data-licence.json — crawlers and AI agents read the
/// price, pay at the portal, then present the key in LICENCE_HEADER.
pub fn licence_manifest(site: &str, portal_url: &str, contact: &str) -> String {
    let tiers: Vec<String> = LICENCE_TIERS.iter().map(|(t,price,desc)| {
        if *price > 0 {
            format!("    {{\"tier\": \"{t}\", \"price_usd_per_year\": {price}, \"description\": \"{desc}\"}}")
        } else {
            format!("    {{\"tier\": \"{t}\", \"price_usd_per_year\": null, \"description\": \"{desc}\"}}")
        }
    }).collect();
    format!("{{\n  \"aegis_data_licence\": \"1.0\",\n  \"site\": \"{site}\",\n  \"policy\": \"AI training/search use of this site's content requires a paid data licence. Unlicensed AI crawlers receive decoy content with canary tokens; licensed crawlers receive the real, canary-free content.\",\n  \"portal\": \"{portal_url}\",\n  \"contact\": \"{contact}\",\n  \"tiers\": [\n{}\n  ],\n  \"how_to_licence\": [\n    \"1. Buy a tier at the portal (card payment).\",\n    \"2. Receive a licence key by email.\",\n    \"3. Send it on every request as header {LICENCE_HEADER}: <key>.\",\n    \"4. Licensed requests receive real content; unlicensed AI crawlers receive the decoy.\"\n  ],\n  \"key_header\": \"{LICENCE_HEADER}\",\n  \"attribution\": \"Licensed use must attribute the source site and link back where the product surfaces citations.\",\n  \"no_refunds\": true,\n  \"unlicensed_use\": \"Unlicensed AI crawling receives decoy content with canary tokens. Aegis automatically generates an evidence pack and a settlement invoice (licence price x 3) queued for owner approval. Intruders get the decoy, the evidence, and the invoice.\"\n}}\n", tiers.join(",\n"))
}

/// robots.txt licence line: tells crawlers where to pay.
pub fn licence_robots_line(portal_url: &str) -> String {
    format!("# Aegis data licence: AI use of this content is paid. Unlicensed AI crawlers get the decoy.\n# Licence portal: {portal_url}\n# Machine-readable: {LICENCE_DISCOVERY_PATH}\n")
}

#[cfg(test)]
mod licence_tests {
    use super::*;
    #[test] fn sha256_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    #[test] fn issue_and_verify_roundtrip() {
        let k = issue_licence_key("owner-secret", "site", "Example.COM", 1893456000).unwrap();
        assert!(k.starts_with("AEGIS1.site.1893456000.example.com."));
        assert_eq!(verify_licence_key("owner-secret", &k, "example.com", 1800000000), Some("site"));
    }
    #[test] fn rejects_forged_expired_wrong_site_wrong_secret() {
        let k = issue_licence_key("owner-secret", "catalogue", "example.com", 1893456000).unwrap();
        let forged = format!("{}0", &k[..k.len()-1]);
        assert_eq!(verify_licence_key("owner-secret", &forged, "example.com", 1800000000), None);
        assert_eq!(verify_licence_key("owner-secret", &k, "example.com", 2000000000), None);
        assert_eq!(verify_licence_key("owner-secret", &k, "other.com", 1800000000), None);
        assert_eq!(verify_licence_key("wrong-secret", &k, "example.com", 1800000000), None);
        assert_eq!(verify_licence_key("owner-secret", "garbage", "example.com", 1800000000), None);
        assert!(issue_licence_key("s", "bogus-tier", "example.com", 1).is_none());
    }
    #[test] fn licensed_crawler_gets_real_content() {
        let sel = crawlers_in(&default_categories());
        let k = issue_licence_key("owner-secret", "site", "example.com", 1893456000).unwrap();
        assert_eq!(route_with_licence("GPTBot/1.2","/a","seed",&sel,0,"owner-secret",Some(&k),"example.com",1800000000), Route::Visitor);
        assert_eq!(route_with_licence("GPTBot/1.2","/a","seed",&sel,0,"owner-secret",None,"example.com",1800000000), Route::Intruder);
        assert_eq!(route_with_licence("GPTBot/1.2","/a","seed",&sel,0,"owner-secret",Some("AEGIS1.site.1893456000.example.com.deadbeefdeadbeefdeadbeefdeadbeef"),"example.com",1800000000), Route::Intruder);
    }
    #[test] fn manifest_is_machine_readable() {
        let m = licence_manifest("example.com", "https://example.com/licence", "a@b.c");
        assert!(m.contains("\"price_usd_per_year\": 99"));
        assert!(m.contains("\"price_usd_per_year\": 999"));
        assert!(m.contains(LICENCE_HEADER));
        assert!(licence_robots_line("https://x/licence").contains("Licence portal"));
    }
}
