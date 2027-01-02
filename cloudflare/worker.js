// Aegis Cloudflare Worker: block AI crawlers, or feed intruders the decoy.
// Set env DECOY="1" and SITE_SEED="<your-site-seed>" for decoy mode.
// Phase 2 data licence: set LICENCE_SECRET="<owner secret>" and optionally
// LICENCE_PORTAL="<portal url>". Licensed crawlers send header
// X-Aegis-Licence-Key and get the real site; unlicensed AI gets the decoy.
// Discovery at /.well-known/ai-data-licence.json
// Honest limit: user-agents can be spoofed; humans/search unaffected.
// Owner switch: all categories blocked by default. Owner opens one only
// by choice: env ALLOW_TRAINING="1" / ALLOW_SEARCH="1" / ALLOW_USER_FETCH="1"
// (e.g. allow user-fetch for assistant-sent visitors, training stays blocked).
export const CATEGORIES = {training:["gptbot", "claudebot", "anthropic-ai", "ccbot", "bytespider", "amazonbot", "meta-externalagent", "facebookbot", "diffbot", "imagesiftbot", "omgilibot", "cohere-ai", "ai2bot", "mistralai-training", "googleother", "google-cloudvertexbot", "kimibot","deepseekbot","claude-web"],search:["oai-searchbot", "claude-searchbot", "perplexitybot", "amzn-searchbot", "meta-webindexer", "youbot", "timpibot", "applebot", "bingbot", "duckassistbot", "mistralai-index", "kimi-searchbot", "exasearchbot", "shapbot", "bravebot", "azureai-searchbot","linkupbot","kagibot","octensearchbot","petalbot","andibot"],"user-fetch":["chatgpt-user", "claude-user", "perplexity-user", "meta-externalfetcher", "google-agent", "mistralai-user", "amzn-user", "claude-agent", "oai-adsbot", "google-gemininotebook", "kimi-user", "exauser", "shap-user", "firecrawlagent", "manus-user", "googleagent-urlcontext","linkup-user","tavilybot","phindbot","googleagent-mariner"]};
export function blockedTokens(env) {
  const allow = {"training":env&&env.ALLOW_TRAINING==="1","search":env&&env.ALLOW_SEARCH==="1","user-fetch":env&&((env.ALLOW_USER_FETCH==="1")||(env.ALLOW_FETCH==="1"))};
  return Object.entries(CATEGORIES).filter(([c])=>!allow[c]).flatMap(([,t])=>t);
}
const BLOCKED = blockedTokens(null);
export function isBlocked(ua,env) { const l=(ua||"").toLowerCase(); return blockedTokens(env).some(b=>l.includes(b)); }
function hash(s){let h=0xcbf29ce484222325n;for(const c of new TextEncoder().encode(s)){h^=BigInt(c);h=(h*0x100000001b3n)&0xffffffffffffffffn;}return h;}
export function canary(seed,path){return `AEGIS-CANARY-${hash(seed).toString(16).padStart(16,"0")}-${(hash(seed+"|"+path)>>32n).toString(16).padStart(8,"0")}`;}
export function trapPath(seed){return `/aegis-trap-${(hash(seed)>>32n).toString(16).padStart(8,"0")}/`;}
export function decoyArticle(seed,path){
  const c=canary(seed,path), trap=trapPath(seed), h=Number(hash(seed+"|"+path)%9000n)+100;
  return `<!DOCTYPE html><html><head><title>Archive notes</title><meta name="robots" content="noindex"></head><body><h1>Archive notes</h1><p>The committee recorded a figure of ${h} units and deposited copies with the district office. Reference ${c}.</p><p><a href="${trap}index/">Full index</a></p><!-- ${c} --></body></html>`;
}
export function isIntruder(ua,path,seed,env){ return isBlocked(ua,env) || path.startsWith(trapPath(seed)); }

// Pure-JS SHA-256 (sync, no deps) for licence-key verification.
export function sha256Hex(ascii) {
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bytes=[...new TextEncoder().encode(ascii)]; const bitlen=bytes.length*8;
  bytes.push(0x80); while(bytes.length%64!==56)bytes.push(0);
  for(let i=7;i>=0;i--)bytes.push(Math.floor(bitlen/2**(i*8))%256);
  const rr=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let off=0;off<bytes.length;off+=64){
    const w=new Array(64);
    for(let i=0;i<16;i++)w[i]=(bytes[off+i*4]<<24)|(bytes[off+i*4+1]<<16)|(bytes[off+i*4+2]<<8)|bytes[off+i*4+3];
    for(let i=16;i<64;i++){const s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>>3);const s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)|0;}
    let[a,b,c,d,e,f,g,hh]=h;
    for(let i=0;i<64;i++){const s1=rr(e,6)^rr(e,11)^rr(e,25);const ch=(e&f)^(~e&g);const t1=(hh+s1+ch+K[i]+w[i])|0;const s0=rr(a,2)^rr(a,13)^rr(a,22);const maj=(a&b)^(a&c)^(b&c);const t2=(s0+maj)|0;hh=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
    h=h.map((v,i)=>(v+[a,b,c,d,e,f,g,hh][i])|0);
  }
  return h.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");
}
export const LICENCE_TIERS={site:99,catalogue:999,enterprise:null};
export function verifyLicenceKey(secret,key,site,nowSec){
  if(!secret||!key)return null;
  const parts=key.trim().split(".");
  if(parts.length<5||parts[0]!=="AEGIS1")return null;
  const tier=parts[1]; if(!(tier in LICENCE_TIERS))return null;
  const expiry=parseInt(parts[2],10);
  if(!expiry||expiry<(nowSec??Math.floor(Date.now()/1000)))return null;
  const keySite=parts.slice(3,-1).join(".");
  if(keySite!==site.toLowerCase())return null;
  const expected=sha256Hex(`${secret}|${tier}|${expiry}|${keySite}`).slice(0,32);
  const given=parts[parts.length-1];
  if(given.length!==expected.length)return null;
  let diff=0; for(let i=0;i<given.length;i++)diff|=given.charCodeAt(i)^expected.charCodeAt(i);
  return diff===0?tier:null;
}
export function licenceManifest(site,portal,contact){
  return {aegis_data_licence:"1.0",site,policy:"AI training/search use requires a paid data licence. Unlicensed AI crawlers receive decoy content with canary tokens; licensed crawlers receive real, canary-free content.",portal,contact,
    tiers:[{tier:"site",price_usd_per_year:99},{tier:"catalogue",price_usd_per_year:999},{tier:"enterprise",price_usd_per_year:null}],
    key_header:"X-Aegis-Licence-Key",no_refunds:true};
}

export default {
  async fetch(request, env) {
    const url=new URL(request.url), seed=(env&&env.SITE_SEED)||"mysite", decoy=env&&env.DECOY==="1";
    const portal=(env&&env.LICENCE_PORTAL)||"https://simoesctt.github.io/aegis-ai-blocker/licence.html";
    if (url.pathname==="/.well-known/ai-data-licence.json") {
      return new Response(JSON.stringify(licenceManifest(url.hostname,portal,(env&&env.LICENCE_CONTACT)||"amexsimoes@gmail.com"),null,2),{headers:{"content-type":"application/json"}});
    }
    const licensed = verifyLicenceKey(env&&env.LICENCE_SECRET, request.headers.get("x-aegis-licence-key"), url.hostname);
    if (licensed) return fetch(request); // paying guest: real content
    if (url.pathname==="/robots.txt") {
      const rules=blockedTokens(env).map(t=>`User-agent: ${t}\nDisallow: /\n`).join("\n");
      const control=(env&&env.ALLOW_TRAINING==="1")?"":`\nUser-agent: Google-Extended\nDisallow: /\n\nUser-agent: Applebot-Extended\nDisallow: /\n\nUser-agent: __usage_ai-training\nDisallow: /\n`; return new Response("# Aegis\n"+rules+control+`\nUser-agent: *\nDisallow: ${trapPath(seed)}\n# Aegis data licence: AI use of this content is paid. Unlicensed AI crawlers get the decoy.\n# Licence portal: ${portal}\n# Machine-readable: /.well-known/ai-data-licence.json\n`,{headers:{"content-type":"text/plain"}});
    }
    if (isIntruder(request.headers.get("user-agent"),url.pathname,seed,env)) {
      console.log("AEGIS-INTRUDER",request.headers.get("user-agent"),url.pathname);
      if (decoy) return new Response(decoyArticle(seed,url.pathname),{headers:{"content-type":"text/html","x-robots-tag":"noindex"}});
      return new Response("Blocked by Aegis",{status:403});
    }
    return fetch(request);
  },
};
