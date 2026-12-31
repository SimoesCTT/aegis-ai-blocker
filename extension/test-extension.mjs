import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const { rulesForHost, isAiDomain, textMarkerHit, AEGIS_RULES } = require('./rules.js');
import fs from 'fs';
let fail = 0;
const check = (n, c) => { console.log((c ? 'PASS' : 'FAIL') + ' ' + n); if (!c) fail++; };
const all = { 'search-ai': true, 'widgets': true, 'upsell': true, 'ai-domains': false };
check('google gets overview rule', rulesForHost('www.google.com', all).some(r => r.id === 'google-ai-overview'));
check('bing gets copilot rule', rulesForHost('www.bing.com', all).some(r => r.id === 'bing-copilot'));
check('random site no search rule', !rulesForHost('example.com', all).some(r => r.category === 'search-ai'));
check('widgets everywhere', rulesForHost('example.com', all).some(r => r.id === 'ai-chat-widgets'));
check('toggle off removes rule', !rulesForHost('www.google.com', { ...all, 'search-ai': false }).some(r => r.id === 'google-ai-overview'));
check('ai domain exact', isAiDomain('chatgpt.com'));
check('ai domain subdomain', isAiDomain('www.perplexity.ai'));
check('non-ai domain', !isAiDomain('example.com'));
check('kimi ai domain', isAiDomain('www.kimi.com'));
check('exa ai domain', isAiDomain('exa.ai'));
check('parallel ai domain', isAiDomain('parallel.ai'));
check('manus ai domain', isAiDomain('manus.im'));
check('firecrawl ai domain', isAiDomain('www.firecrawl.dev'));
check('text marker', textMarkerHit('Try AI writing today', ['Try AI']));
check('rules have selectors', AEGIS_RULES.every(r => r.selectors.length > 0));
for (const f of ['manifest.json', 'manifest.firefox.json']) {
  const m = JSON.parse(fs.readFileSync(new URL('./' + f, import.meta.url)));
  check(f + ' MV3 + name + content script', m.manifest_version === 3 && m.name.includes('Aegis') && m.content_scripts[0].js.includes('content.js'));
}
console.log(fail === 0 ? 'ALL PASS' : fail + ' FAILURES');
process.exit(fail ? 1 : 0);
