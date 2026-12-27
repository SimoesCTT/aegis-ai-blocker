# Aegis Phase 2 — Data-Licence Portal (design + operations)

Doctrine (Americo, 2026-12-27): sell, never give. Intruders get the decoy;
AI pays for clean data; in the future AI will have to pay to get data at all.

## What shipped
- Portal page: docs/licence.html → https://simoesctt.github.io/aegis-ai-blocker/licence.html
  Tiers: Site US$99/year, Catalogue US$999/year, Enterprise negotiated. No refunds.
- Discovery: docs/.well-known/ai-data-licence.json (+ per-site serving in
  WordPress and Cloudflare), robots.txt licence line, agent/MCP manifest
  docs/ai-data-licence-mcp.json, <link rel="alternate"> on landing + portal.
- Keys: AEGIS1.<tier>.<expiry-unix>.<site>.<sig32>,
  sig32 = SHA-256(secret|tier|expiry|site)[0:32]. Owner secret never published.
  Verified identically in Rust core, WordPress PHP and Cloudflare JS
  (shared test vector, secret "test-secret").
- Routing: valid key → real content (paying guest); no/invalid key →
  Phase-1 routing (decoy/403 for selected AI crawlers, real site for humans).
- CLI: aegis licence-issue / licence-verify / licence-manifest.

## Payment route — ACTION REQUIRED (parent/Americo)
Stripe connector only reaches the old olyssipocoffee.net account; the live
Singapore account (acct_1Un11n65hFU3rFNe, Aegis US$29 link) is browser-only.
Create two Payment Links there and paste URLs into PAYMENT_LINKS in
docs/licence.html (single config point), then push:
1. "Aegis Data Licence — Site (1 year)" US$99, recurring yearly or one-time,
   description incl. "Licence key issued by email after payment. No refunds.",
   collect email + crawler user-agent/site as custom fields if available.
2. "Aegis Data Licence — Catalogue (1 year)" US$999, same terms.
Until then portal buttons open a prefilled licence-request email — a working
request route, no fake checkout, no sales claimed.

## Issuing a key after payment
1. Owner picks/keeps a long licence secret per site (WP setting / CF
   LICENCE_SECRET env / origin config). Never publish it.
2. `aegis licence-issue <secret> site <domain> 365` → email key to buyer.
3. Buyer sends header `X-Aegis-Licence-Key: <key>` on every request.
4. Revoke: rotate the secret (all keys die) or let expiry lapse.

## Honest limits
Key proves payment, not identity; leaked keys work until expiry/rotation;
robots.txt voluntary; edge enforcement + canaries raise cost and prove theft.
No sales yet — portal is live, demand unproven.
