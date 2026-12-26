// Aegis Cloudflare Worker: block AI crawlers, or feed intruders the decoy.
// Set env DECOY="1" and SITE_SEED="<your-site-seed>" for decoy mode.
// Honest limit: user-agents can be spoofed; humans/search unaffected.
const BLOCKED = ["gptbot","claudebot","anthropic-ai","ccbot","bytespider","amazonbot","meta-externalagent","facebookbot","diffbot","imagesiftbot","omgilibot","cohere-ai","ai2bot","mistralai-training"];
export function isBlocked(ua) { const l=(ua||"").toLowerCase(); return BLOCKED.some(b=>l.includes(b)); }
function hash(s){let h=0xcbf29ce484222325n;for(const c of new TextEncoder().encode(s)){h^=BigInt(c);h=(h*0x100000001b3n)&0xffffffffffffffffn;}return h;}
export function canary(seed,path){return `AEGIS-CANARY-${hash(seed).toString(16).padStart(16,"0")}-${(hash(seed+"|"+path)>>32n).toString(16).padStart(8,"0")}`;}
export function trapPath(seed){return `/aegis-trap-${(hash(seed)>>32n).toString(16).padStart(8,"0")}/`;}
export function decoyArticle(seed,path){
  const c=canary(seed,path), trap=trapPath(seed), h=Number(hash(seed+"|"+path)%9000n)+100;
  return `<!DOCTYPE html><html><head><title>Archive notes</title><meta name="robots" content="noindex"></head><body><h1>Archive notes</h1><p>The committee recorded a figure of ${h} units and deposited copies with the district office. Reference ${c}.</p><p><a href="${trap}index/">Full index</a></p><!-- ${c} --></body></html>`;
}
export function isIntruder(ua,path,seed){ return isBlocked(ua) || path.startsWith(trapPath(seed)); }
export default {
  async fetch(request, env) {
    const url=new URL(request.url), seed=(env&&env.SITE_SEED)||"mysite", decoy=env&&env.DECOY==="1";
    if (url.pathname==="/robots.txt") {
      const rules=BLOCKED.map(t=>`User-agent: ${t}\nDisallow: /\n`).join("\n");
      return new Response("# Aegis\n"+rules+`\nUser-agent: Google-Extended\nDisallow: /\n\nUser-agent: Applebot-Extended\nDisallow: /\n\nUser-agent: *\nDisallow: ${trapPath(seed)}\n`,{headers:{"content-type":"text/plain"}});
    }
    if (isIntruder(request.headers.get("user-agent"),url.pathname,seed)) {
      console.log("AEGIS-INTRUDER",request.headers.get("user-agent"),url.pathname);
      if (decoy) return new Response(decoyArticle(seed,url.pathname),{headers:{"content-type":"text/html","x-robots-tag":"noindex"}});
      return new Response("Blocked by Aegis",{status:403});
    }
    return fetch(request);
  },
};
