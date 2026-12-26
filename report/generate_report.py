#!/usr/bin/env python3
"""Aegis AI Crawler Report generator.
Usage: python3 report/generate_report.py access.log > report.md
Uses the aegis CLI analyser. Never invents data: output is only what the
log contains. Sample reports must be labelled SAMPLE."""
import subprocess, sys, os
log = sys.argv[1] if len(sys.argv) > 1 else "-"
aegis = os.environ.get("AEGIS_BIN", os.path.join(os.path.dirname(__file__), "..", "target", "release", "aegis"))
out = subprocess.run([aegis, "analyse", log], capture_output=True, text=True)
print("# Aegis AI Crawler Report")
print()
print("Source log:", log)
print()
print("```")
print(out.stdout.strip())
print("```")
print()
print("Method: known AI crawlers matched by user-agent; disguised-crawler")
print("scores are heuristics (volume, referer, assets, path enumeration),")
print("not proof. robots.txt is voluntary.")
