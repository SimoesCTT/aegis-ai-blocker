#!/usr/bin/env python3
"""Tests for aegis_watch.py. Run: python3 -m unittest test_aegis_watch -v
Uses the built aegis binary at ../target/release/aegis if present."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import aegis_watch as w

AEGIS = os.path.join(HERE, "..", "target", "release", "aegis")
LOG = """\
203.0.113.7 - - [27/Dec/2026:06:00:00 +0800] "GET /robots.txt HTTP/1.1" 200 100 "-" "GPTBot/1.2"
203.0.113.7 - - [27/Dec/2026:06:01:00 +0800] "GET /article HTTP/1.1" 200 5000 "-" "GPTBot/1.2"
203.0.113.7 - - [27/Dec/2026:06:02:00 +0800] "GET /article HTTP/1.1" 200 5000 "-" "GPTBot/1.2"
198.51.100.2 - - [27/Dec/2026:06:03:00 +0800] "GET /article HTTP/1.1" 200 5000 "-" "Mozilla/5.0 Firefox/128"
"""


class Args:
    pass


@unittest.skipUnless(os.path.exists(AEGIS), "aegis binary not built")
class WatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.queue = os.path.join(self.tmp, "queue")
        self.log = os.path.join(self.tmp, "access.log")
        with open(self.log, "w") as f:
            f.write(LOG)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def scan_args(self):
        a = Args()
        a.log, a.incidents_dir = self.log, None
        a.site, a.queue, a.aegis = "example.com", self.queue, AEGIS
        a.owner, a.contact, a.seed = "Americo Simoes (OLYSSIPO)", "amexsimoes@gmail.com", None
        a.pay_link_site = a.pay_link_catalogue = ""
        a.multiplier, a.issue_date = 3, "2026-12-27"
        return a

    def test_scan_queues_once_and_dedupes(self):
        created = w.scan(self.scan_args())
        self.assertEqual(len(created), 1)  # GPTBot article, deduped; human+robots skipped
        entry = os.path.join(self.queue, created[0])
        for name in ("evidence.json", "evidence.html", "invoice.json",
                     "invoice.html", "invoice.txt", "email-draft.txt",
                     "small-claims.txt", "STATUS.txt", "incident.json"):
            self.assertTrue(os.path.exists(os.path.join(entry, name)), name)
        with open(os.path.join(entry, "STATUS.txt")) as f:
            self.assertIn("PENDING_OWNER_APPROVAL", f.read())
        with open(os.path.join(entry, "invoice.json")) as f:
            inv = json.load(f)
        self.assertEqual(inv["total_usd"], 297)
        self.assertEqual(inv["billed_to"], "OpenAI")
        # Rescan: nothing new.
        self.assertEqual(w.scan(self.scan_args()), [])

    def test_hash_chain_advances(self):
        w.scan(self.scan_args())
        state = w.load_state(self.queue)
        self.assertNotEqual(state["chain_head"], "GENESIS")
        self.assertEqual(state["seq"], 1)

    def test_approve_produces_send_ready_but_sends_nothing(self):
        created = w.scan(self.scan_args())
        a = Args()
        a.queue, a.entry, a.to = self.queue, created[0], ""
        w.approve(a)
        entry = os.path.join(self.queue, created[0])
        self.assertTrue(os.path.exists(os.path.join(entry, "send-ready.eml")))
        with open(os.path.join(entry, "send-ready.eml")) as f:
            eml = f.read()
        self.assertNotIn("PENDING OWNER APPROVAL", eml)
        self.assertIn("US$297", eml)
        with open(os.path.join(entry, "STATUS.txt")) as f:
            self.assertIn("APPROVED_BY_OWNER", f.read())

    def test_fingerprint_stable(self):
        inc = {"site": "a.com", "ip": "1.2.3.4", "user_agent": "GPTBot",
               "path": "/x", "canary_id": ""}
        self.assertEqual(w.fingerprint(inc), w.fingerprint(dict(inc)))


if __name__ == "__main__":
    unittest.main()
