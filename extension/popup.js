const api = (typeof browser !== 'undefined') ? browser : chrome;
const defaults = { 'search-ai': true, 'widgets': true, 'upsell': true, 'ai-domains': false };
api.storage.sync.get(defaults, (s) => {
  for (const k of Object.keys(defaults)) {
    const el = document.getElementById(k);
    el.checked = !!s[k];
    el.addEventListener('change', () => api.storage.sync.set({ [k]: el.checked }));
  }
});
api.storage.local.get({ blocked: 0 }, v => {
  document.getElementById('count').textContent = v.blocked + ' elements blocked so far.';
});
