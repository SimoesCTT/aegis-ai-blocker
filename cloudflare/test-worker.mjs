import { isBlocked, canary, trapPath, decoyArticle, isIntruder, sha256Hex, verifyLicenceKey, licenceManifest } from './worker.js';
let fail = 0;
const check = (n, c) => { console.log((c ? 'PASS' : 'FAIL') + ' ' + n); if (!c) fail++; };
check('GPTBot blocked', isBlocked('Mozilla/5.0 (compatible; GPTBot/1.2)'));
check('ClaudeBot blocked', isBlocked('ClaudeBot/1.0'));
check('Bytespider blocked', isBlocked('Bytespider'));
check('browser allowed', !isBlocked('Mozilla/5.0 Firefox/128'));
check('empty allowed', !isBlocked(''));
check('search bot allowed by default', !isBlocked('PerplexityBot/1.0'));
check('KimiBot blocked', isBlocked('KimiBot/1.0'));
check('Kimi-SearchBot allowed by default', !isBlocked('Kimi-SearchBot/1.0'));
check('ExaSearchBot allowed by default', !isBlocked('ExaSearchBot/1.0'));
check('ShapBot allowed by default', !isBlocked('ShapBot/0.1.0'));
check('canary unique per site', canary('a','/x')!==canary('b','/x'));
check('decoy has canary+trap', decoyArticle('a','/x').includes(canary('a','/x')) && decoyArticle('a','/x').includes(trapPath('a')));
check('trap path intruder', isIntruder('Mozilla/5.0 Firefox', trapPath('a')+'index/','a'));
check('human visitor', !isIntruder('Mozilla/5.0 Firefox','/article','a'));
check('googlebot visitor', !isIntruder('Googlebot/2.1','/article','a'));

check('sha256 abc vector', sha256Hex('abc')==='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
// Cross-platform vector: same key Rust CLI and PHP verify (secret test-secret)
const KEY='AEGIS1.site.1893456000.example.com.2a8c19e545e2f9393b8fdafa3fd9c432';
check('licence valid', verifyLicenceKey('test-secret',KEY,'example.com',1800000000)==='site');
check('licence forged rejected', verifyLicenceKey('test-secret',KEY.slice(0,-1)+'0','example.com',1800000000)===null);
check('licence expired rejected', verifyLicenceKey('test-secret',KEY,'example.com',2000000000)===null);
check('licence wrong site rejected', verifyLicenceKey('test-secret',KEY,'other.com',1800000000)===null);
check('manifest tiers', licenceManifest('example.com','https://x','a@b.c').tiers[0].price_usd_per_year===99);
console.log(fail === 0 ? 'ALL PASS' : fail + ' FAILURES');
process.exit(fail ? 1 : 0);
