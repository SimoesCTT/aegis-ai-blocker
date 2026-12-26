# Aegis AI Crawler Report — SAMPLE

**SAMPLE REPORT from synthetic test data, clearly labelled. Not real
traffic.** No real access logs were available in the workspace, so this
sample was generated from `examples/sample-access.log` (3 synthetic lines)
to prove the pipeline. Real monthly reports use the same generator on real
logs; sample data is never presented as real.

```
Aegis log analysis: 3 lines, 3 parsed.

ClaudeBot (Anthropic) - 2 hits from 1 IP(s), 2 served OK, robots.txt fetched: yes
Bytespider (ByteDance) - 1 hits from 1 IP(s), 1 served OK, robots.txt fetched: no
    NOTE: crawled content without fetching robots.txt in this window.
```

## Monthly report process

1. Collect access logs (own sites + volunteers who opt in).
2. Run `python3 report/generate_report.py access.log > YYYY-MM-report.md`.
3. Publish aggregate crawler shares, robots-obedience notes, disguised-
   crawler flags. No personal data, no raw IPs of human visitors.
4. Update the crawler list when operators rename/add agents.
