#!/usr/bin/env python3
"""Aegis Phase 3 automation: intruders get the decoy, the evidence, and
the invoice — automatically generated, queued for owner approval.

Watches access logs and/or an incidents directory, dedupes repeat hits,
and for each NEW unlicensed-crawl incident generates an evidence pack +
settlement invoice + draft email (via the `aegis` CLI) into a queue
directory with status PENDING_OWNER_APPROVAL.

SAFETY RULE, hard-coded: this script NEVER sends email or any legal
claim. Sending requires the owner's explicit yes (`approve` command
marks a queue entry approved and produces a send-ready .eml draft;
actually sending it is the owner's one tap in their mail client).
A legal claim auto-sent without approval would be reckless; automation
does the paperwork, the owner pulls the trigger.

Usage:
  aegis_watch.py scan --log access.log --site example.com \
      --queue ~/aegis-queue [--incidents-dir dir] [--aegis ./aegis] \
      [--owner "Americo Simoes (OLYSSIPO)"] [--contact amexsimoes@gmail.com] \
      [--seed example.com] [--pay-link-site URL] [--pay-link-catalogue URL] \
      [--multiplier 3] [--issue-date YYYY-MM-DD]
  aegis_watch.py list --queue ~/aegis-queue
  aegis_watch.py approve --queue ~/aegis-queue <entry-id> [--to abuse@example.com]
  aegis_watch.py reject  --queue ~/aegis-queue <entry-id>

Cron example (hourly scan; approval stays manual):
  17 * * * * /path/aegis_watch.py scan --log /var/log/nginx/access.log \
      --site example.com --queue ~/aegis-queue >> ~/aegis-queue/watch.log 2>&1

State (dedupe fingerprints, invoice sequence, hash-chain head) lives in
<queue>/state.json. Each new pack chains onto the previous pack's hash.
Stdlib only.
"""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys


def fingerprint(inc):
    raw = "|".join(str(inc.get(k, "")) for k in
                   ("site", "ip", "user_agent", "path", "canary_id"))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def load_state(queue):
    path = os.path.join(queue, "state.json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {"seen": {}, "seq": 0, "chain_head": "GENESIS"}


def save_state(queue, state):
    os.makedirs(queue, exist_ok=True)
    tmp = os.path.join(queue, "state.json.tmp")
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, os.path.join(queue, "state.json"))


def incidents_from_log(aegis, log, site, owner, contact, seed):
    out = subprocess.run(
        [aegis, "incidents-from-log", log, site, owner, contact, seed],
        capture_output=True, text=True, check=True)
    return [json.loads(line) for line in out.stdout.splitlines() if line.strip()]


def incidents_from_dir(path):
    incs = []
    if path and os.path.isdir(path):
        for name in sorted(os.listdir(path)):
            if name.endswith(".json"):
                with open(os.path.join(path, name)) as f:
                    incs.append(json.load(f))
    return incs


def scan(args):
    os.makedirs(args.queue, exist_ok=True)
    state = load_state(args.queue)
    incidents = []
    if args.log:
        incidents += incidents_from_log(args.aegis, args.log, args.site,
                                        args.owner, args.contact, args.seed or args.site)
    incidents += incidents_from_dir(args.incidents_dir)
    issue = args.issue_date or datetime.date.today().isoformat()
    created = []
    for inc in incidents:
        fp = fingerprint(inc)
        if fp in state["seen"]:
            continue  # dedupe: repeat hits of same incident
        state["seq"] += 1
        seq = state["seq"]
        entry_id = f"{issue}-{seq:04d}-{fp[:8]}"
        entry_dir = os.path.join(args.queue, entry_id)
        os.makedirs(entry_dir, exist_ok=True)
        inc_path = os.path.join(entry_dir, "incident.json")
        with open(inc_path, "w") as f:
            json.dump(inc, f, indent=2)
        pay = (args.pay_link_catalogue if inc.get("tier") == "catalogue"
               else args.pay_link_site) or ""
        out = subprocess.run(
            [args.aegis, "evidence-pack", inc_path, entry_dir, str(seq), issue,
             pay, state["chain_head"], str(args.multiplier)],
            capture_output=True, text=True)
        if out.returncode != 0:
            print(f"FAILED {entry_id}: {out.stderr.strip()}", file=sys.stderr)
            state["seq"] -= 1
            continue
        with open(os.path.join(entry_dir, "evidence.json")) as f:
            pack = json.load(f)
        state["chain_head"] = pack["hash_chain"]["hash"]
        state["seen"][fp] = entry_id
        created.append(entry_id)
        print(out.stdout.strip())
        print(f"QUEUED {entry_id} -> {entry_dir} (PENDING_OWNER_APPROVAL, nothing sent)")
    save_state(args.queue, state)
    print(f"Scan complete: {len(incidents)} incident(s) seen, "
          f"{len(created)} new pack(s) queued, "
          f"{len(incidents) - len(created)} duplicate/known skipped.")
    return created


def list_queue(args):
    if not os.path.isdir(args.queue):
        print("Queue is empty (no directory).")
        return
    for name in sorted(os.listdir(args.queue)):
        status = os.path.join(args.queue, name, "STATUS.txt")
        if os.path.isdir(os.path.join(args.queue, name)) and os.path.exists(status):
            with open(status) as f:
                first = f.readline().strip()
            inv = ""
            inv_path = os.path.join(args.queue, name, "invoice.json")
            if os.path.exists(inv_path):
                with open(inv_path) as f:
                    d = json.load(f)
                inv = f" {d['invoice']} US${d['total_usd']} to {d['billed_to']}"
            print(f"{name}  [{first}]{inv}")


def set_status(args, status):
    entry_dir = os.path.join(args.queue, args.entry)
    if not os.path.isdir(entry_dir):
        print(f"No such queue entry: {args.entry}", file=sys.stderr)
        sys.exit(1)
    with open(os.path.join(entry_dir, "STATUS.txt"), "w") as f:
        f.write(status + "\n")
    print(f"{args.entry}: {status}")
    return entry_dir


def approve(args):
    """Owner said yes. Produce a send-ready .eml draft. Still does NOT
    send: the owner sends it with one tap from their mail client."""
    entry_dir = set_status(args, "APPROVED_BY_OWNER — send-ready draft produced; owner sends")
    with open(os.path.join(entry_dir, "email-draft.txt")) as f:
        draft = f.read()
    # Strip the status/owner-note lines from the send-ready copy.
    lines = [ln for ln in draft.splitlines()
             if not ln.startswith("STATUS:") and "OWNER NOTE" not in ln]
    body = "\n".join(lines).strip() + "\n"
    eml = os.path.join(entry_dir, "send-ready.eml")
    with open(eml, "w") as f:
        if args.to:
            f.write(f"To: {args.to}\n")
        f.write(body)
    print(f"Send-ready draft: {eml}")
    print("Attach evidence.html, evidence.json, invoice.html, small-claims.txt "
          "from the same directory, verify the recipient address from the "
          "operator's official crawler documentation, then send.")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--log")
    s.add_argument("--incidents-dir")
    s.add_argument("--site", required=True)
    s.add_argument("--queue", required=True)
    s.add_argument("--aegis", default="aegis")
    s.add_argument("--owner", default="Americo Simoes (OLYSSIPO)")
    s.add_argument("--contact", default="amexsimoes@gmail.com")
    s.add_argument("--seed")
    s.add_argument("--pay-link-site", default="")
    s.add_argument("--pay-link-catalogue", default="")
    s.add_argument("--multiplier", type=int, default=3)
    s.add_argument("--issue-date")
    for name in ("list", "approve", "reject"):
        p = sub.add_parser(name)
        p.add_argument("--queue", required=True)
        if name != "list":
            p.add_argument("entry")
        if name == "approve":
            p.add_argument("--to", default="")
    args = ap.parse_args()
    if args.cmd == "scan":
        scan(args)
    elif args.cmd == "list":
        list_queue(args)
    elif args.cmd == "approve":
        approve(args)
    elif args.cmd == "reject":
        set_status(args, "REJECTED_BY_OWNER — do not send")


if __name__ == "__main__":
    main()
