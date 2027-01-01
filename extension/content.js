
// Aegis content-script logic: pure functions, unit-tested with node.
// Honest limit: selectors are heuristics. Sites change markup; Aegis hides
// known AI blocks and labelled AI upsells, it cannot detect all AI content.
const AEGIS_RULES = [
  { id: 'google-ai-overview', category: 'search-ai', hosts: ['google.'],
    selectors: ['[data-attrid="SGEAnswer"]', '.YzCcne', '#eKIzJc', 'div[data-lhs] .YzCcne'],
    textMarkers: ['AI Overview'] },
  { id: 'bing-copilot', category: 'search-ai', hosts: ['bing.com'],
    selectors: ['#b_sydConvCont', '.copilot-answer', '[data-testid="copilot-answer"]'],
    textMarkers: ['Copilot'] },
  { id: 'ai-chat-widgets', category: 'widgets', hosts: [],
    selectors: ['[class*="ai-chat"]', '[id*="ai-chat"]', '[class*="chatbot-widget"]',
                '[class*="intercom"]', '[id*="drift-widget"]', '[class*="crisp-client"]'],
    textMarkers: [] },
  { id: 'ai-upsell', category: 'upsell', hosts: [],
    selectors: ['[class*="ai-upsell"]', '[data-ai-banner]', '[class*="copilot-banner"]'],
    textMarkers: ['Try AI', 'Ask AI', 'AI-powered', 'Powered by AI', 'Chat with AI'] },
];
const AI_DOMAINS = ['chatgpt.com','claude.ai','gemini.google.com','copilot.microsoft.com',
  'perplexity.ai','duck.ai','kimi.com','exa.ai','parallel.ai','manus.im','firecrawl.dev','kagi.com','linkup.so','octen.ai','tavily.com','poe.com','character.ai','midjourney.com','leonardo.ai','ideogram.ai'];
function hostMatches(host, patterns) {
  if (!patterns.length) return true;
  return patterns.some(p => host.includes(p));
}
function rulesForHost(host, settings) {
  return AEGIS_RULES.filter(r => settings[r.category] && hostMatches(host, r.hosts));
}
function isAiDomain(host) {
  return AI_DOMAINS.some(d => host === d || host.endsWith('.' + d));
}
function textMarkerHit(text, markers) {
  const t = (text || '').slice(0, 200);
  return markers.some(m => t.includes(m));
}
if (typeof module !== 'undefined') {
  module.exports = { AEGIS_RULES, AI_DOMAINS, rulesForHost, isAiDomain, textMarkerHit, hostMatches };
}

// Browser side: hide matching elements, count them, report to popup.
(function () {
  if (typeof document === 'undefined') return;
  const api = (typeof browser !== 'undefined') ? browser : chrome;
  const defaults = { 'search-ai': true, 'widgets': true, 'upsell': true, 'ai-domains': false };
  api.storage.sync.get(defaults, (settings) => {
    if (settings['ai-domains'] && isAiDomain(location.hostname)) {
      document.documentElement.innerHTML =
        '<body style="background:#0a0907;color:#d4af37;font-family:Georgia,serif;text-align:center;padding:4rem">' +
        '<h1>AEGIS</h1><p>This AI service domain is blocked by your Aegis settings.</p></body>';
      api.storage.local.get({ blocked: 0 }, v => api.storage.local.set({ blocked: v.blocked + 1 }));
      return;
    }
    let hidden = 0;
    const hide = (el) => { if (el && el.style.display !== 'none') { el.style.display = 'none'; hidden++; } };
    const sweep = () => {
      for (const rule of rulesForHost(location.hostname, settings)) {
        for (const sel of rule.selectors) {
          try { document.querySelectorAll(sel).forEach(hide); } catch (e) {}
        }
        if (rule.textMarkers.length) {
          document.querySelectorAll('div,section,aside').forEach(el => {
            if (el.children.length < 8 && textMarkerHit(el.textContent, rule.textMarkers)) hide(el);
          });
        }
      }
      if (hidden) api.storage.local.get({ blocked: 0 }, v => api.storage.local.set({ blocked: v.blocked + hidden }));
      hidden = 0;
    };
    sweep();
    new MutationObserver(() => sweep()).observe(document.documentElement, { childList: true, subtree: true });
  });
})();
