# Aegis browser extension (Chrome MV3 + Firefox)

Hides Google AI Overviews, Bing Copilot blocks, AI chat widgets and AI
upsell banners; optional toggle blocks AI service domains entirely.
Per-category toggles in the popup, blocked-element counter, storage
permission only, no tracking, no network calls.

Test: `node extension/test-extension.mjs` (logic + manifest validation).

Packages: `aegis-extension-chrome.zip`, `aegis-extension-firefox.zip` in the
release. Load unpacked for personal use today. Store submission needs
Americo's Chrome Web Store developer account (US$5 one-time) and Firefox
AMO account — prepared, not submitted, not claimed listed.

Honest limit: selectors are heuristics and sites change markup. Aegis hides
known AI blocks and labelled AI upsells; it cannot detect all AI-generated
content and cannot remove AI inside closed apps.
