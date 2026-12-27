# Aegis Phase 3 — Automated Thief Invoicing (design + operations)

Doctrine (Americo, 2026-12-27): "we should automate it..automatically
sends off invoices to the thieves with evidence" — with one safety rule
stated plainly: **automation generates and queues; it never auto-sends a
legal claim.** Sending requires the owner's explicit yes. Approval is one
tap. Intruders get the decoy, the evidence, and the invoice.

## What shipped
- Rust core `src/phase3.rs` (std-only): incident model, confidence-labelled
  identification, evidence pack (JSON + print/PDF-ready HTML), SHA-256 hash
  chain, settlement invoice (numbered, due 14 days), draft email,
  small-claims summary, log→incident extraction with dedupe, flat-JSON
  incident parsing. 10 new unit tests (30 total).
- CLI: `aegis incidents-from-log <log> <domain> [owner] [contact] [seed]`,
  `aegis evidence-pack <incident.json|-> <outdir> [seq] [issue-date]
  [pay-link] [prev-hash] [multiplier]`, `aegis evidence-verify <evidence.json>`.
- Automation `automation/aegis_watch.py`: `scan` (cron-ready; logs and/or
  incidents dir; dedupe fingerprints; persisted invoice sequence + hash-chain
  head in `<queue>/state.json`), `list`, `approve` (produces send-ready
  `.eml`, still does not send), `reject`. 4 Python tests.
- GUI: Logs tab → "Phase 3: evidence + invoice (first intruder)".
- Portal/landing/README/store copy updated; licence manifest now states
  the unlicensed-use settlement terms machine-readably.

## Money math (stated openly on every invoice)
Settlement offer = one-year licence price × multiplier (default 3):
Site US$99 → US$297; Catalogue US$999 → US$2,997. Line items split licence
price + settlement premium. It is an offer to settle, not a court-awarded
sum. Payment link is a config point: pass `--pay-link-site` /
`--pay-link-catalogue` to the watcher (or the CLI arg). The one-year
licence Stripe links are live on the portal (Site US$99
https://buy.stripe.com/9B6cMY1Uj5xT0xj8TNbbG0F, Catalogue US$999
https://buy.stripe.com/28E5kw7eDd0l3Jv2vpbbG0G), but a settlement invoice
totals 3x, so it needs its own US$297 / US$2,997 payment link — do not
point a settlement invoice at the US$99 link. Until settlement links
exist, invoices carry
`{{PAYMENT_LINK_SITE_US99}}` / `{{PAYMENT_LINK_CATALOGUE_US999}}` and the
draft email flags it in an owner note — no fake checkout.

## Identification honesty
Company named only when the declared user-agent matches a known crawler,
at MEDIUM identity confidence (UAs are spoofable; verify source IP against
the operator's published ranges before filing). Event confidence is HIGH
for trap hits / canary served / canary surfaced downstream, MEDIUM for a
declared-crawler fetch. Unknown scrapers: "Unidentified operator", kept for
pattern analysis, never invoiced on a guess. Contact route comes from the
operator's own crawler documentation; no email address is invented —
verify the abuse/legal address before sending.

## Run it
```sh
cargo build --release
./target/release/aegis incidents-from-log /var/log/nginx/access.log example.com
python3 automation/aegis_watch.py scan --log /var/log/nginx/access.log \
    --site example.com --queue ~/aegis-queue --aegis ./target/release/aegis
python3 automation/aegis_watch.py list --queue ~/aegis-queue
python3 automation/aegis_watch.py approve --queue ~/aegis-queue <entry-id>
# cron (hourly scan; approval stays manual):
# 17 * * * * /path/aegis_watch.py scan --log /var/log/nginx/access.log --site example.com --queue ~/aegis-queue >> ~/aegis-queue/watch.log 2>&1
```

## Honest legal limits
A canary proves inclusion of decoy content in a dataset/model output; a
log line proves a request with a declared user-agent. Neither guarantees a
court outcome. Jurisdiction, limitation periods, and small-claims caps
vary (Singapore small claims, for example, has its own limits and filing
route — check before filing). This tooling is not legal advice. No sales
or settlements claimed — Phase 3 is live, demand unproven.
