//! Phase 3: automated thief invoicing — intruders get the decoy, the
//! evidence, and the invoice.
//!
//! Doctrine (Americo, 2026-12-27): automate the invoice, with evidence.
//! A canary/trap/log incident becomes (1) a forensic evidence bundle with
//! a SHA-256 hash chain, (2) a numbered settlement/licence invoice, (3) a
//! polite draft email to the crawler operator, and (4) a small-claims
//! summary. Everything is generated automatically and QUEUED for the
//! owner's approval. Nothing here sends anything: a legal claim is never
//! auto-sent without the owner's explicit yes. Sending is one tap after
//! approval (see automation/aegis_watch.py).
//!
//! Honest legal limits: a canary proves inclusion of decoy content in a
//! dataset/model output; a log line proves a request was made with a
//! declared user-agent. Neither guarantees a court outcome. Identity is
//! labelled with confidence and a company is named only when the declared
//! user-agent matches a known crawler — user-agents can be spoofed, so
//! identity confidence is never "certain" from a UA alone. Jurisdiction,
//! limitation periods and small-claims limits vary; the settlement amount
//! is an offer to settle, not a court-awarded sum. This is not legal advice.

use crate::{match_user_agent, sha256_hex_pub, trap_path, LICENCE_TIERS};

/// Default settlement multiplier over the one-year licence price.
/// Stated openly on every invoice as a settlement offer.
pub const DEFAULT_SETTLEMENT_MULTIPLIER: u32 = 3;
/// Days from issue to due date on settlement invoices.
pub const INVOICE_DUE_DAYS: i64 = 14;
pub const PORTAL_URL: &str = "https://simoesctt.github.io/aegis-ai-blocker/licence.html";
/// Placeholder config points: paste the Singapore-Stripe Payment Link URLs
/// here (or pass --pay-link) when created. Until then invoices carry the
/// placeholder and the email draft says a payment link will be supplied —
/// no fake checkout is ever printed as if live.
pub const PAYMENT_LINK_PLACEHOLDER_SITE: &str = "{{PAYMENT_LINK_SITE_US99}}";
pub const PAYMENT_LINK_PLACEHOLDER_CATALOGUE: &str = "{{PAYMENT_LINK_CATALOGUE_US999}}";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unidentified,
}
impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
            Confidence::Unidentified => "unidentified",
        }
    }
}

/// One observed unlicensed-crawl incident. Every field is evidence as
/// observed; empty strings mean "not observed", never invented.
#[derive(Debug, Clone, Default)]
pub struct Incident {
    pub site: String,            // protected site, e.g. example.com
    pub owner: String,           // claimant, e.g. "Americo Simoes (OLYSSIPO)"
    pub contact_email: String,   // owner's contact for replies/payment
    pub timestamp: String,       // as logged, ISO-8601 preferred
    pub ip: String,
    pub user_agent: String,
    pub method: String,
    pub path: String,            // path requested (trap path if trap hit)
    pub status: u32,
    pub canary_id: String,       // AEGIS-CANARY-... if decoy was served/found
    pub canary_found_where: String, // e.g. "model output, 2026-12-27" if surfaced
    pub trap_hit: bool,          // followed a trap link no human was shown
    pub robots_disallowed: bool, // robots.txt disallowed this crawler/path
    pub licence_presented: bool, // a licence key was presented (valid or not)
    pub tier: String,            // "site" | "catalogue" (settlement basis)
    pub source_log_line: String, // verbatim log line, exhibit A
    pub notes: String,
}

#[derive(Debug, Clone)]
pub struct Identification {
    /// Named only when the declared UA matches a known crawler.
    pub operator: Option<String>,
    pub crawler_token: Option<String>,
    pub identity_confidence: Confidence,
    pub event_confidence: Confidence,
    pub basis: String,
}

/// Identify the operator from evidence only. A declared known-crawler UA
/// names the operator at MEDIUM identity confidence (UAs can be spoofed;
/// IP-range verification against the operator's published ranges, done by
/// the owner, can raise it). No known UA => unidentified, never guessed.
pub fn identify(inc: &Incident) -> Identification {
    let known = match_user_agent(&inc.user_agent);
    let event = if !inc.canary_id.is_empty() && !inc.canary_found_where.is_empty() {
        Confidence::High // canary surfaced downstream: inclusion proven
    } else if inc.trap_hit || !inc.canary_id.is_empty() {
        Confidence::High // trap link / decoy served: intruder event proven
    } else if known.is_some() {
        Confidence::Medium // declared crawler fetched content
    } else {
        Confidence::Low
    };
    match known {
        Some(c) => Identification {
            operator: Some(c.operator.to_string()),
            crawler_token: Some(c.token.to_string()),
            identity_confidence: Confidence::Medium,
            event_confidence: event,
            basis: format!(
                "Declared user-agent matches known crawler {} ({}). Identity is \
                 medium confidence from the user-agent alone because user-agents \
                 can be spoofed; verify the source IP {} against the operator's \
                 published crawler ranges before asserting identity in court.",
                c.token, c.operator, if inc.ip.is_empty() { "(not recorded)" } else { &inc.ip }
            ),
        },
        None => Identification {
            operator: None,
            crawler_token: None,
            identity_confidence: Confidence::Unidentified,
            event_confidence: event,
            basis: "User-agent does not match any known AI crawler. The operator \
                    is NOT identified and no company is named. Evidence is kept \
                    for pattern analysis; do not invoice a guessed identity."
                .to_string(),
        },
    }
}

pub fn tier_price_usd(tier: &str) -> Option<u32> {
    LICENCE_TIERS.iter().find(|(t, p, _)| *t == tier && *p > 0).map(|(_, p, _)| *p)
}

#[derive(Debug, Clone)]
pub struct Settlement {
    pub tier: String,
    pub licence_price_usd: u32,
    pub multiplier: u32,
    pub total_usd: u32,
}
pub fn settlement(tier: &str, multiplier: u32) -> Option<Settlement> {
    let price = tier_price_usd(tier)?;
    let m = multiplier.max(1);
    Some(Settlement { tier: tier.to_string(), licence_price_usd: price, multiplier: m, total_usd: price * m })
}

/// Terms breached, stated only where the incident evidence supports them.
pub fn terms_breached(inc: &Incident) -> Vec<String> {
    let mut v = vec![
        format!(
            "Aegis data-licence terms published at {PORTAL_URL} and in \
             /.well-known/ai-data-licence.json: AI training/search use of this \
             site's content requires a paid data licence; no licence was held \
             for this crawl."
        ),
    ];
    if inc.robots_disallowed {
        v.push("robots.txt disallowed this crawler/path and the request was made anyway.".into());
    }
    if inc.trap_hit {
        v.push("The crawler followed a trap link that is disallowed in robots.txt and never shown to human visitors.".into());
    }
    if !inc.canary_id.is_empty() {
        v.push(format!(
            "Decoy content carrying canary {} was served to the unlicensed crawler{}.",
            inc.canary_id,
            if inc.canary_found_where.is_empty() {
                String::new()
            } else {
                format!(" and the canary later surfaced in {}", inc.canary_found_where)
            }
        ));
    }
    if inc.licence_presented {
        v.push("A licence key was presented but was not valid for this site/tier at the time (forged, expired, wrong site, or revoked).".into());
    }
    v
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}
fn json_esc(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Canonical string hashed into the chain. Field order is fixed; changing
/// any evidence field changes the hash.
pub fn incident_canonical(inc: &Incident) -> String {
    [
        inc.site.as_str(), &inc.owner, &inc.timestamp, &inc.ip, &inc.user_agent,
        &inc.method, &inc.path, &inc.status.to_string(), &inc.canary_id,
        &inc.canary_found_where, &inc.trap_hit.to_string(),
        &inc.robots_disallowed.to_string(), &inc.licence_presented.to_string(),
        &inc.tier, &inc.source_log_line,
    ]
    .join("|")
}

/// Hash-chained evidence record: hash = SHA-256(prev_hash | canonical).
/// Chain a directory of incidents by feeding each record's hash as the
/// next record's prev_hash; tampering with any earlier record breaks
/// every later hash.
pub fn evidence_hash(prev_hash: &str, inc: &Incident) -> String {
    sha256_hex_pub(format!("{prev_hash}|{}", incident_canonical(inc)).as_bytes())
}
pub fn verify_evidence_hash(prev_hash: &str, inc: &Incident, claimed: &str) -> bool {
    evidence_hash(prev_hash, inc) == claimed
}

/// Dedupe fingerprint: same site+IP+UA+path+canary = same incident,
/// regardless of repeat hits in the log window.
pub fn incident_fingerprint(inc: &Incident) -> String {
    sha256_hex_pub(
        format!("{}|{}|{}|{}|{}", inc.site, inc.ip, inc.user_agent, inc.path, inc.canary_id).as_bytes(),
    )[..16]
        .to_string()
}

pub struct EvidencePack {
    pub identification: Identification,
    pub settlement: Settlement,
    pub hash: String,
    pub prev_hash: String,
    pub json: String,
    pub html: String,
    pub small_claims: String,
}

pub fn evidence_pack(inc: &Incident, prev_hash: &str, multiplier: u32) -> Option<EvidencePack> {
    let id = identify(inc);
    let st = settlement(if inc.tier.is_empty() { "site" } else { &inc.tier }, multiplier)?;
    let hash = evidence_hash(prev_hash, inc);
    let terms = terms_breached(inc);
    let operator = id.operator.clone().unwrap_or_else(|| "Unidentified operator".into());
    let terms_json: Vec<String> = terms.iter().map(|t| format!("    \"{}\"", json_esc(t))).collect();
    let json = format!(
        "{{\n  \"aegis_evidence_pack\": \"1.0\",\n  \"generated_by\": \"Aegis Phase 3 (automated thief invoicing)\",\n  \"site\": \"{}\",\n  \"claimant\": \"{}\",\n  \"contact_email\": \"{}\",\n  \"incident\": {{\n    \"timestamp\": \"{}\",\n    \"ip\": \"{}\",\n    \"user_agent\": \"{}\",\n    \"method\": \"{}\",\n    \"path\": \"{}\",\n    \"status\": {},\n    \"canary_id\": \"{}\",\n    \"canary_found_where\": \"{}\",\n    \"trap_hit\": {},\n    \"robots_disallowed\": {},\n    \"licence_presented\": {},\n    \"source_log_line\": \"{}\",\n    \"notes\": \"{}\"\n  }},\n  \"identification\": {{\n    \"operator\": {},\n    \"crawler_token\": {},\n    \"identity_confidence\": \"{}\",\n    \"event_confidence\": \"{}\",\n    \"basis\": \"{}\"\n  }},\n  \"terms_breached\": [\n{}\n  ],\n  \"settlement_offer\": {{\n    \"tier\": \"{}\",\n    \"licence_price_usd_per_year\": {},\n    \"multiplier\": {},\n    \"total_usd\": {},\n    \"basis\": \"Settlement offer: one-year {} licence price x {}. An offer to settle, not a court-awarded sum.\"\n  }},\n  \"hash_chain\": {{\n    \"algorithm\": \"SHA-256(prev_hash | canonical_incident)\",\n    \"prev_hash\": \"{}\",\n    \"hash\": \"{}\",\n    \"canonical\": \"{}\"\n  }},\n  \"honest_limits\": \"A canary proves inclusion of decoy content; a log line proves a request with a declared user-agent. Identity from a user-agent alone is medium confidence (spoofable). Court outcome is not guaranteed; jurisdiction and small-claims limits vary. Not legal advice.\"\n}}\n",
        json_esc(&inc.site), json_esc(&inc.owner), json_esc(&inc.contact_email),
        json_esc(&inc.timestamp), json_esc(&inc.ip), json_esc(&inc.user_agent),
        json_esc(&inc.method), json_esc(&inc.path), inc.status,
        json_esc(&inc.canary_id), json_esc(&inc.canary_found_where),
        inc.trap_hit, inc.robots_disallowed, inc.licence_presented,
        json_esc(&inc.source_log_line), json_esc(&inc.notes),
        id.operator.as_ref().map(|o| format!("\"{}\"", json_esc(o))).unwrap_or_else(|| "null".into()),
        id.crawler_token.as_ref().map(|o| format!("\"{}\"", json_esc(o))).unwrap_or_else(|| "null".into()),
        id.identity_confidence.label(), id.event_confidence.label(), json_esc(&id.basis),
        terms_json.join(",\n"),
        st.tier, st.licence_price_usd, st.multiplier, st.total_usd, st.tier, st.multiplier,
        json_esc(prev_hash), hash, json_esc(&incident_canonical(inc)),
    );
    let terms_html: Vec<String> = terms.iter().map(|t| format!("<li>{}</li>", esc(t))).collect();
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<title>Aegis Evidence Pack — {} — {}</title>\n<style>body{{font-family:Georgia,serif;max-width:820px;margin:2rem auto;padding:0 1rem;color:#14110a}}h1{{color:#8a6d1a}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #999;padding:.4rem;text-align:left}}code{{word-break:break-all}}@media print{{body{{margin:0}}a{{color:#000;text-decoration:none}}}}</style></head><body>\n<h1>Aegis Evidence Pack</h1>\n<p><strong>Intruders get the decoy, the evidence, and the invoice.</strong></p>\n<table>\n<tr><th>Protected site</th><td>{}</td></tr>\n<tr><th>Claimant</th><td>{} ({})</td></tr>\n<tr><th>Operator (as identified)</th><td>{} — identity confidence: {}; event confidence: {}</td></tr>\n<tr><th>Timestamp</th><td>{}</td></tr>\n<tr><th>Source IP</th><td>{}</td></tr>\n<tr><th>User-agent</th><td><code>{}</code></td></tr>\n<tr><th>Request</th><td>{} {} → {}</td></tr>\n<tr><th>Canary</th><td><code>{}</code>{}</td></tr>\n<tr><th>Trap hit</th><td>{}</td></tr>\n<tr><th>robots.txt disallowed</th><td>{}</td></tr>\n</table>\n<h2>Identification basis</h2><p>{}</p>\n<h2>Terms breached</h2><ul>{}</ul>\n<h2>Exhibit A — source log line (verbatim)</h2><p><code>{}</code></p>\n<h2>Settlement offer</h2><p>One-year {} data licence US${} × {} = <strong>US${}</strong>. An offer to settle, not a court-awarded sum. Licence portal: <a href=\"{PORTAL_URL}\">{PORTAL_URL}</a></p>\n<h2>Hash chain</h2><p>Algorithm: SHA-256(prev_hash | canonical incident)<br>prev_hash: <code>{}</code><br>hash: <code>{}</code></p>\n<p><em>Honest limits: a canary proves inclusion of decoy content; a log line proves a request with a declared user-agent. Identity from a user-agent alone is medium confidence (spoofable). Court outcome is not guaranteed; jurisdiction and small-claims limits vary. Not legal advice.</em></p>\n</body></html>\n",
        esc(&inc.site), esc(&operator), esc(&inc.site), esc(&inc.owner), esc(&inc.contact_email),
        esc(&operator), id.identity_confidence.label(), id.event_confidence.label(),
        esc(&inc.timestamp), esc(&inc.ip), esc(&inc.user_agent), esc(&inc.method),
        esc(&inc.path), inc.status, esc(if inc.canary_id.is_empty() { "(none)" } else { &inc.canary_id }),
        if inc.canary_found_where.is_empty() { String::new() } else { format!(" — surfaced in {}", esc(&inc.canary_found_where)) },
        inc.trap_hit, inc.robots_disallowed, esc(&id.basis), terms_html.join(""),
        esc(&inc.source_log_line), st.tier, st.licence_price_usd, st.multiplier, st.total_usd,
        esc(prev_hash), hash,
    );
    let small_claims = format!(
        "SMALL-CLAIMS SUMMARY (Aegis Phase 3 — draft for owner review, not legal advice)\n\
         Claimant: {} ({})\n\
         Respondent: {} (identity confidence: {}; verify IP {} against the operator's published crawler ranges before filing)\n\
         Site: {}\n\
         Facts: On {} a request from {} with user-agent \"{}\" fetched {} (status {}). {}\n\
         Terms: AI use of the site's content requires a paid data licence ({}); no licence was held. {}\n\
         Amount sought: US${} (one-year {} licence US${} x {} settlement multiplier), or such sum as the court awards.\n\
         Exhibits: A. verbatim log line; B. evidence pack JSON/HTML with SHA-256 hash chain (hash {}); C. robots.txt and /.well-known/ai-data-licence.json as published; D. canary record {}.\n\
         Honest limits: canary proves inclusion, log proves the request; identity from UA alone is medium confidence; jurisdiction, limitation and small-claims caps vary; outcome not guaranteed.\n",
        inc.owner, inc.contact_email, operator, id.identity_confidence.label(), inc.ip,
        inc.site, inc.timestamp, inc.ip, inc.user_agent, inc.path, inc.status,
        if inc.trap_hit { "The path was a trap link disallowed in robots.txt and never shown to humans." } else { "" },
        PORTAL_URL, terms.join(" "), st.total_usd, st.tier, st.licence_price_usd,
        st.multiplier, hash,
        if inc.canary_id.is_empty() { "(none)".into() } else { inc.canary_id.clone() },
    );
    Some(EvidencePack { identification: id, settlement: st, hash, prev_hash: prev_hash.to_string(), json, html, small_claims })
}

/// Public contact route for a crawler operator, from the operator's own
/// crawler documentation. Only well-established documentation URLs are
/// listed; anything else says verify — no email address is invented.
pub fn operator_contact_route(operator: &str) -> &'static str {
    match operator {
        "OpenAI" => "OpenAI crawler documentation: https://platform.openai.com/docs/bots (use the contact/legal route given there)",
        "Anthropic" => "Anthropic crawler guidance via https://support.anthropic.com (use the contact route given there)",
        "Common Crawl" => "Common Crawl CCBot page: https://commoncrawl.org/ccbot (use the contact route given there)",
        "Meta" => "Meta web crawlers documentation: https://developers.facebook.com/docs/sharing/webmasters/web-crawlers",
        "Amazon" => "Amazonbot documentation: https://developer.amazon.com/amazonbot",
        "Apple" => "Applebot documentation: https://support.apple.com/en-us/111900",
        "Perplexity" => "Perplexity bots documentation: https://docs.perplexity.ai/guides/bots",
        "Microsoft" => "Bing webmaster tools: https://www.bing.com/webmasters",
        _ => "Verify the operator's abuse/legal contact from its official crawler documentation before sending; do not guess an address.",
    }
}

// Civil-date helpers (Howard Hinnant's algorithms), std-only.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
pub fn add_days_iso(iso_date: &str, days: i64) -> Option<String> {
    let p: Vec<&str> = iso_date.get(..10)?.split('-').collect();
    if p.len() != 3 { return None; }
    let (y, m, d) = (p[0].parse().ok()?, p[1].parse().ok()?, p[2].parse().ok()?);
    let (y2, m2, d2) = civil_from_days(days_from_civil(y, m, d) + days);
    Some(format!("{y2:04}-{m2:02}-{d2:02}"))
}

pub struct Invoice {
    pub number: String,
    pub issue_date: String,
    pub due_date: String,
    pub total_usd: u32,
    pub payment_link: String,
    pub text: String,
    pub html: String,
    pub json: String,
}

/// Numbered settlement/licence invoice. `seq` is the owner's sequence
/// number (watcher persists it); `payment_link` is config — pass the
/// Stripe Payment Link when created, else the placeholder is printed and
/// flagged as not-yet-live in the draft email.
pub fn invoice(inc: &Incident, pack: &EvidencePack, seq: u32, issue_date: &str, payment_link: &str) -> Invoice {
    let st = &pack.settlement;
    let compact: String = issue_date.chars().filter(|c| c.is_ascii_digit()).take(8).collect();
    let number = format!("AEGIS-INV-{compact}-{seq:04}");
    let due = add_days_iso(issue_date, INVOICE_DUE_DAYS).unwrap_or_else(|| issue_date.to_string());
    let link = if payment_link.is_empty() {
        if st.tier == "catalogue" { PAYMENT_LINK_PLACEHOLDER_CATALOGUE } else { PAYMENT_LINK_PLACEHOLDER_SITE }.to_string()
    } else {
        payment_link.to_string()
    };
    let operator = pack.identification.operator.clone().unwrap_or_else(|| "Unidentified operator".into());
    let text = format!(
        "INVOICE {number} — Aegis data-licence settlement\n\
         Issuer: {} ({})\nBilled to: {} (crawler: {}; identity confidence: {})\n\
         Site: {}\nIssue date: {issue_date}\nDue date: {due} ({INVOICE_DUE_DAYS} days)\n\n\
         Line items:\n  1. One-year {} data licence for {} — US${}\n  \
         2. Settlement premium for unlicensed use ({}x licence price in total, evidence attached) — US${}\n\
         Total due: US${}\n\n\
         Evidence: Aegis evidence pack, hash {} (prev {}), incident {} {} {} \"{}\".\n\
         Pay here: {link}\nLicence portal: {PORTAL_URL}\n\
         On payment you receive a licence key for clean, canary-free access; \
         unlicensed crawling continues to receive the decoy. No refunds.\n\
         This invoice is a settlement offer, not a court judgment. If you \
         dispute identity or the facts, reply with evidence and it will be reviewed.\n",
        inc.owner, inc.contact_email, operator,
        pack.identification.crawler_token.clone().unwrap_or_else(|| "unknown".into()),
        pack.identification.identity_confidence.label(), inc.site, st.tier, inc.site,
        st.licence_price_usd, st.multiplier, st.total_usd - st.licence_price_usd,
        st.total_usd, pack.hash, pack.prev_hash, inc.timestamp, inc.ip, inc.path,
        inc.user_agent,
    );
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Invoice {} — US${}</title>\n<style>body{{font-family:Georgia,serif;max-width:820px;margin:2rem auto;padding:0 1rem}}h1{{color:#8a6d1a}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #999;padding:.4rem;text-align:left}}@media print{{body{{margin:0}}}}</style></head><body>\n<h1>Invoice {}</h1>\n<p>Issuer: {} ({})<br>Billed to: {} (identity confidence: {})<br>Site: {}<br>Issued: {} · Due: {}</p>\n<table><tr><th>Item</th><th>Amount</th></tr>\n<tr><td>One-year {} data licence for {}</td><td>US${}</td></tr>\n<tr><td>Settlement premium for unlicensed use ({}× total, evidence attached)</td><td>US${}</td></tr>\n<tr><th>Total due</th><th>US${}</th></tr></table>\n<p>Evidence pack hash: <code>{}</code></p>\n<p>Pay here: <a href=\"{}\">{}</a> · Licence portal: <a href=\"{PORTAL_URL}\">{PORTAL_URL}</a></p>\n<p>On payment you receive a licence key for clean, canary-free access. No refunds. This invoice is a settlement offer, not a court judgment; dispute with evidence and it will be reviewed.</p>\n</body></html>\n",
        number, st.total_usd, number, esc(&inc.owner), esc(&inc.contact_email), esc(&operator),
        pack.identification.identity_confidence.label(), esc(&inc.site), issue_date, due,
        st.tier, esc(&inc.site), st.licence_price_usd, st.multiplier,
        st.total_usd - st.licence_price_usd, st.total_usd, pack.hash, esc(&link), esc(&link),
    );
    let json = format!(
        "{{\n  \"invoice\": \"{number}\",\n  \"issuer\": \"{}\",\n  \"billed_to\": \"{}\",\n  \"identity_confidence\": \"{}\",\n  \"site\": \"{}\",\n  \"issue_date\": \"{issue_date}\",\n  \"due_date\": \"{due}\",\n  \"tier\": \"{}\",\n  \"licence_price_usd\": {},\n  \"multiplier\": {},\n  \"total_usd\": {},\n  \"payment_link\": \"{}\",\n  \"evidence_hash\": \"{}\",\n  \"status\": \"PENDING_OWNER_APPROVAL\"\n}}\n",
        json_esc(&inc.owner), json_esc(&operator),
        pack.identification.identity_confidence.label(), json_esc(&inc.site),
        st.tier, st.licence_price_usd, st.multiplier, st.total_usd,
        json_esc(&link), pack.hash,
    );
    Invoice { number, issue_date: issue_date.to_string(), due_date: due, total_usd: st.total_usd, payment_link: link, text, html, json }
}

/// Polite, factual draft email. Queued for owner approval — NEVER sent
/// automatically. No threats beyond a lawful small-claims option.
pub fn email_draft(inc: &Incident, pack: &EvidencePack, inv: &Invoice) -> String {
    let operator = pack.identification.operator.clone().unwrap_or_else(|| "Unidentified operator".into());
    let route = operator_contact_route(&operator);
    let placeholder_note = if inv.payment_link.starts_with("{{") {
        "\n[OWNER NOTE — remove before sending: payment link placeholder not yet replaced with the live Stripe link.]\n"
    } else { "" };
    format!(
        "STATUS: DRAFT — PENDING OWNER APPROVAL. Do not send without the owner's explicit yes.\n\
         To: [{} abuse/legal contact — {}]\n\
         From: {}\n\
         Subject: Unlicensed AI crawl of {} — evidence pack and settlement invoice {} (US${})\n\
         Attachments: evidence pack (JSON + HTML), invoice {} (HTML/text), small-claims summary.\n{placeholder_note}\n\
         Dear {} team,\n\n\
         We operate {}, protected by Aegis. AI use of the site's content requires a \
         paid data licence, published at {PORTAL_URL} and in \
         /.well-known/ai-data-licence.json. Our records show an unlicensed crawl:\n\n\
         - When: {}\n- From: {} with user-agent \"{}\"\n- Request: {} {} (status {})\n{}\
         - Identification confidence: {} (declared user-agent; please tell us if this was not your crawler)\n\n\
         The attached evidence pack records the incident with a SHA-256 hash chain \
         (hash {}). Intruders get the decoy, the evidence, and the invoice: \
         unlicensed crawlers receive decoy content carrying canary tokens, and a \
         canary surfacing in a dataset proves inclusion.\n\n\
         To settle, please pay invoice {} for US${} by {}: {}\n\
         That is the one-year {} licence (US${}) at a {}x settlement multiplier, \
         stated openly as a settlement offer. On payment you receive a licence key \
         for clean, canary-free access with attribution. No refunds.\n\n\
         If you dispute the facts or identity, reply with evidence and we will review \
         it promptly. If we cannot resolve it, we may pursue the amount through \
         small-claims or other lawful process in an applicable jurisdiction.\n\n\
         Regards,\n{} ({})\n",
        operator, route, inc.contact_email, inc.site, inv.number, inv.total_usd, inv.number,
        operator, inc.site, inc.timestamp, inc.ip, inc.user_agent, inc.method, inc.path,
        inc.status,
        if inc.canary_id.is_empty() { String::new() } else { format!("- Canary served: {}{}\n", inc.canary_id, if inc.canary_found_where.is_empty() { String::new() } else { format!(" (later surfaced in {})", inc.canary_found_where) }) },
        pack.identification.identity_confidence.label(), pack.hash, inv.number, inv.total_usd,
        inv.due_date, inv.payment_link, pack.settlement.tier, pack.settlement.licence_price_usd,
        pack.settlement.multiplier, inc.owner, inc.contact_email,
    )
}

/// Extract invoiceable incidents from combined-format log text: known AI
/// crawler hits served content, and any trap-path hit. Humans and search
/// engines not in the known list are ignored. Deduped by fingerprint.
pub fn incidents_from_log(text: &str, site: &str, owner: &str, contact: &str, site_seed: &str) -> Vec<Incident> {
    let trap = trap_path(site_seed);
    let mut out: Vec<Incident> = Vec::new();
    for line in text.lines() {
        let Some(e) = crate::parse_log_line(line) else { continue };
        let known = match_user_agent(&e.user_agent);
        let trap_hit = e.path.starts_with(&trap) || e.path.contains("/aegis-trap-");
        if known.is_none() && !trap_hit { continue; }
        if e.path.starts_with("/robots.txt") { continue; } // fetching rules is good behaviour
        // Timestamp inside [..] in combined format.
        let ts = line.split('[').nth(1).and_then(|s| s.split(']').next()).unwrap_or("").to_string();
        let inc = Incident {
            site: site.to_string(), owner: owner.to_string(), contact_email: contact.to_string(),
            timestamp: ts, ip: e.ip, user_agent: e.user_agent, method: e.method,
            path: e.path, status: e.status, trap_hit,
            robots_disallowed: known.map(|c| c.category == crate::Category::Training).unwrap_or(false) || trap_hit,
            tier: "site".to_string(), source_log_line: line.to_string(),
            ..Default::default()
        };
        let fp = incident_fingerprint(&inc);
        if !out.iter().any(|i| incident_fingerprint(i) == fp) { out.push(inc); }
    }
    out
}

/// Minimal flat-JSON object parser for incident files (string/bool/number
/// values only) — std-only, no serde. Unknown keys ignored.
pub fn incident_from_json(text: &str) -> Incident {
    let get_str = |key: &str| -> String {
        let pat = format!("\"{key}\"");
        let Some(pos) = text.find(&pat) else { return String::new() };
        let rest = &text[pos + pat.len()..];
        let Some(colon) = rest.find(':') else { return String::new() };
        let rest = rest[colon + 1..].trim_start();
        if !rest.starts_with('"') { return String::new() };
        let mut out = String::new();
        let mut chars = rest[1..].chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some(other) => out.push(other),
                    None => break,
                },
                c => out.push(c),
            }
        }
        out
    };
    let get_bool = |key: &str| -> bool {
        let pat = format!("\"{key}\"");
        text.find(&pat)
            .and_then(|pos| text[pos + pat.len()..].find(':').map(|c| text[pos + pat.len() + c + 1..].trim_start().starts_with("true")))
            .unwrap_or(false)
    };
    let get_num = |key: &str| -> u32 {
        let pat = format!("\"{key}\"");
        text.find(&pat)
            .and_then(|pos| text[pos + pat.len()..].find(':').map(|c| {
                text[pos + pat.len() + c + 1..].trim_start().chars().take_while(|ch| ch.is_ascii_digit()).collect::<String>()
            }))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    };
    Incident {
        site: get_str("site"), owner: { let o = get_str("owner"); if o.is_empty() { get_str("claimant") } else { o } }, contact_email: get_str("contact_email"),
        timestamp: get_str("timestamp"), ip: get_str("ip"), user_agent: get_str("user_agent"),
        method: get_str("method"), path: get_str("path"), status: get_num("status"),
        canary_id: get_str("canary_id"), canary_found_where: get_str("canary_found_where"),
        trap_hit: get_bool("trap_hit"), robots_disallowed: get_bool("robots_disallowed"),
        licence_presented: get_bool("licence_presented"),
        tier: { let t = get_str("tier"); if t.is_empty() { "site".into() } else { t } },
        source_log_line: get_str("source_log_line"), notes: get_str("notes"),
    }
}

pub fn incident_to_json(inc: &Incident) -> String {
    format!(
        "{{\"site\":\"{}\",\"owner\":\"{}\",\"contact_email\":\"{}\",\"timestamp\":\"{}\",\"ip\":\"{}\",\"user_agent\":\"{}\",\"method\":\"{}\",\"path\":\"{}\",\"status\":{},\"canary_id\":\"{}\",\"canary_found_where\":\"{}\",\"trap_hit\":{},\"robots_disallowed\":{},\"licence_presented\":{},\"tier\":\"{}\",\"source_log_line\":\"{}\",\"notes\":\"{}\"}}",
        json_esc(&inc.site), json_esc(&inc.owner), json_esc(&inc.contact_email),
        json_esc(&inc.timestamp), json_esc(&inc.ip), json_esc(&inc.user_agent),
        json_esc(&inc.method), json_esc(&inc.path), inc.status, json_esc(&inc.canary_id),
        json_esc(&inc.canary_found_where), inc.trap_hit, inc.robots_disallowed,
        inc.licence_presented, json_esc(&inc.tier), json_esc(&inc.source_log_line),
        json_esc(&inc.notes),
    )
}

#[cfg(test)]
mod phase3_tests {
    use super::*;

    fn sample() -> Incident {
        Incident {
            site: "example.com".into(), owner: "Americo Simoes (OLYSSIPO)".into(),
            contact_email: "amexsimoes@gmail.com".into(),
            timestamp: "2026-12-27T06:01:00+08:00".into(), ip: "203.0.113.7".into(),
            user_agent: "Mozilla/5.0 (compatible; GPTBot/1.2)".into(),
            method: "GET".into(), path: "/article".into(), status: 200,
            canary_id: crate::canary_token("example.com", "/article"),
            trap_hit: false, robots_disallowed: true, tier: "site".into(),
            source_log_line: "203.0.113.7 - - [27/Dec/2026:06:01:00 +0800] \"GET /article HTTP/1.1\" 200 5000 \"-\" \"GPTBot/1.2\"".into(),
            ..Default::default()
        }
    }

    #[test]
    fn identifies_known_crawler_medium_confidence() {
        let id = identify(&sample());
        assert_eq!(id.operator.as_deref(), Some("OpenAI"));
        assert_eq!(id.identity_confidence, Confidence::Medium);
        assert_eq!(id.event_confidence, Confidence::High); // canary served
    }

    #[test]
    fn never_names_company_for_unknown_ua() {
        let mut inc = sample();
        inc.user_agent = "Mozilla/5.0 Firefox/128".into();
        inc.canary_id.clear();
        let id = identify(&inc);
        assert!(id.operator.is_none());
        assert_eq!(id.identity_confidence, Confidence::Unidentified);
        let pack = evidence_pack(&inc, "GENESIS", 3).unwrap();
        assert!(pack.json.contains("\"operator\": null"));
        assert!(pack.html.contains("Unidentified operator"));
    }

    #[test]
    fn settlement_math() {
        assert_eq!(settlement("site", 3).unwrap().total_usd, 297);
        assert_eq!(settlement("catalogue", 3).unwrap().total_usd, 2997);
        assert_eq!(settlement("site", 1).unwrap().total_usd, 99);
        assert!(settlement("enterprise", 3).is_none());
        assert!(settlement("bogus", 3).is_none());
    }

    #[test]
    fn hash_chain_verifies_and_detects_tamper() {
        let inc = sample();
        let pack = evidence_pack(&inc, "GENESIS", 3).unwrap();
        assert!(verify_evidence_hash("GENESIS", &inc, &pack.hash));
        let mut tampered = inc.clone();
        tampered.ip = "198.51.100.9".into();
        assert!(!verify_evidence_hash("GENESIS", &tampered, &pack.hash));
        // Chaining: second pack uses first hash as prev.
        let pack2 = evidence_pack(&inc, &pack.hash, 3).unwrap();
        assert_ne!(pack.hash, pack2.hash);
        assert!(verify_evidence_hash(&pack.hash, &inc, &pack2.hash));
    }

    #[test]
    fn invoice_number_due_date_and_placeholder() {
        let inc = sample();
        let pack = evidence_pack(&inc, "GENESIS", 3).unwrap();
        let inv = invoice(&inc, &pack, 7, "2026-12-27", "");
        assert_eq!(inv.number, "AEGIS-INV-20261227-0007");
        assert_eq!(inv.due_date, "2027-01-10");
        assert_eq!(inv.total_usd, 297);
        assert_eq!(inv.payment_link, PAYMENT_LINK_PLACEHOLDER_SITE);
        assert!(inv.text.contains("US$297"));
        assert!(inv.json.contains("PENDING_OWNER_APPROVAL"));
        let inv2 = invoice(&inc, &pack, 8, "2026-12-27", "https://buy.stripe.com/test123");
        assert_eq!(inv2.payment_link, "https://buy.stripe.com/test123");
    }

    #[test]
    fn date_arithmetic() {
        assert_eq!(add_days_iso("2026-12-27", 14).unwrap(), "2027-01-10");
        assert_eq!(add_days_iso("2028-02-28", 1).unwrap(), "2028-02-29"); // leap
        assert_eq!(add_days_iso("2026-01-31", 1).unwrap(), "2026-02-01");
        assert!(add_days_iso("garbage", 1).is_none());
    }

    #[test]
    fn email_draft_is_queued_not_sent_and_polite() {
        let inc = sample();
        let pack = evidence_pack(&inc, "GENESIS", 3).unwrap();
        let inv = invoice(&inc, &pack, 1, "2026-12-27", "");
        let draft = email_draft(&inc, &pack, &inv);
        assert!(draft.contains("PENDING OWNER APPROVAL"));
        assert!(draft.contains("small-claims"));
        assert!(draft.contains("US$297"));
        assert!(draft.contains("platform.openai.com/docs/bots"));
        assert!(draft.contains("OWNER NOTE")); // placeholder flagged
    }

    #[test]
    fn incidents_from_log_dedupes_and_skips_humans_and_robots() {
        let log = "\
203.0.113.7 - - [27/Dec/2026:06:00:00 +0800] \"GET /robots.txt HTTP/1.1\" 200 100 \"-\" \"GPTBot/1.2\"\n\
203.0.113.7 - - [27/Dec/2026:06:01:00 +0800] \"GET /article HTTP/1.1\" 200 5000 \"-\" \"GPTBot/1.2\"\n\
203.0.113.7 - - [27/Dec/2026:06:02:00 +0800] \"GET /article HTTP/1.1\" 200 5000 \"-\" \"GPTBot/1.2\"\n\
198.51.100.2 - - [27/Dec/2026:06:03:00 +0800] \"GET /article HTTP/1.1\" 200 5000 \"-\" \"Mozilla/5.0 Firefox/128\"\n\
192.0.2.9 - - [27/Dec/2026:06:04:00 +0800] \"GET /aegis-trap-deadbeef/index/ HTTP/1.1\" 200 900 \"-\" \"Mozilla/5.0 Chrome/120\"\n";
        let incs = incidents_from_log(log, "example.com", "Americo Simoes (OLYSSIPO)", "amexsimoes@gmail.com", "example.com");
        assert_eq!(incs.len(), 2, "GPTBot article (deduped) + trap hit");
        assert!(incs.iter().any(|i| i.trap_hit));
        assert!(incs.iter().any(|i| i.user_agent.contains("GPTBot")));
    }

    #[test]
    fn incident_json_roundtrip() {
        let inc = sample();
        let back = incident_from_json(&incident_to_json(&inc));
        assert_eq!(back.site, inc.site);
        assert_eq!(back.user_agent, inc.user_agent);
        assert_eq!(back.status, 200);
        assert!(back.robots_disallowed);
        assert_eq!(back.canary_id, inc.canary_id);
        assert_eq!(incident_fingerprint(&back), incident_fingerprint(&inc));
    }

    #[test]
    fn evidence_pack_contents() {
        let inc = sample();
        let pack = evidence_pack(&inc, "GENESIS", 3).unwrap();
        assert!(pack.json.contains("\"total_usd\": 297"));
        assert!(pack.json.contains("hash_chain"));
        assert!(pack.html.contains("@media print"));
        assert!(pack.html.contains("Intruders get the decoy, the evidence, and the invoice."));
        assert!(pack.small_claims.contains("SMALL-CLAIMS SUMMARY"));
        assert!(pack.small_claims.contains("US$297"));
    }
}
