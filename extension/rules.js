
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
