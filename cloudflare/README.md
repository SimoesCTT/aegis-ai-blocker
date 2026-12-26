# Aegis Cloudflare Worker

Blocks declared AI training crawler user-agents with HTTP 403 and serves an
Aegis robots.txt. Test: `node cloudflare/test-worker.mjs`.

Deploy (Americo-only step, needs his Cloudflare account):
`npm install -g wrangler && wrangler login && wrangler deploy`, then add a
route for the domain in the Cloudflare dashboard. Not deployed by Finch.
