<?php
// Unit-style checks with WordPress stubs. Run: php wordpress/test-aegis.php
define('ABSPATH', '/tmp/');
$GLOBALS['opts'] = array();
function get_option($k, $d = false) { return $GLOBALS['opts'][$k] ?? $d; }
function update_option($k, $v, $a = true) { $GLOBALS['opts'][$k] = $v; return true; }
function add_filter() {}
function add_action() {}
function is_admin() { return false; }
function sanitize_text_field($s) { return trim($s); }
function wp_unslash($s) { return $s; }
function status_header($c) { $GLOBALS['status'] = $c; }
function nocache_headers() {}
function esc_html($s){return htmlspecialchars($s,ENT_QUOTES);}
function esc_url($s){return $s;}
function wp_generate_password($n,$x){return 'test-seed-123';}
function esc_attr($s){return htmlspecialchars($s,ENT_QUOTES);}
function wp_json_encode($a){return json_encode($a);}
require __DIR__ . '/aegis-ai-blocker/aegis-ai-blocker.php';

$fail = 0;
function check($name, $cond) { global $fail; echo ($cond ? "PASS" : "FAIL") . " $name\n"; if (!$cond) $fail++; }

check('63 crawlers', count(aegis_crawlers()) === 63);
check('GPTBot match', aegis_match_user_agent('Mozilla/5.0 (compatible; GPTBot/1.2)') === 'GPTBot');
check('longest wins', aegis_match_user_agent('Claude-SearchBot/1.0') === 'Claude-SearchBot');
check('control token no match', aegis_match_user_agent('Applebot-Extended') === null);
check('browser no match', aegis_match_user_agent('Mozilla/5.0 Firefox/128') === null);
$sel = aegis_selected_tokens(aegis_default_options());
check('default blocks GPTBot', in_array('GPTBot', $sel, true));
check('default includes Google-Extended', in_array('Google-Extended', $sel, true));
check('default blocks PerplexityBot', in_array('PerplexityBot', $sel, true));
check('default blocks ChatGPT-User', in_array('ChatGPT-User', $sel, true));
$allow_fetch = aegis_default_options(); $allow_fetch['block_fetch'] = 0;
$sel_allow = aegis_selected_tokens($allow_fetch);
check('owner allow user-fetch', !in_array('ChatGPT-User', $sel_allow, true) && in_array('GPTBot', $sel_allow, true) && in_array('PerplexityBot', $sel_allow, true));
$robots = aegis_robots_txt("User-agent: *\nDisallow: /wp-admin/\n");
check('robots has GPTBot rule', strpos($robots, "User-agent: GPTBot\nDisallow: /") !== false);
check('robots keeps existing', strpos($robots, '/wp-admin/') !== false);
$GLOBALS['opts']['aegis_options'] = array('block_training' => 1, 'block_search' => 1, 'block_fetch' => 1, 'enforce_403' => 1);
$sel2 = aegis_selected_tokens(aegis_options());
check('all selected = 63', count($sel2) === 63);
check('KimiBot match', aegis_match_user_agent('KimiBot/1.0') === 'KimiBot');
check('Kimi-SearchBot not KimiBot', aegis_match_user_agent('Kimi-SearchBot/1.0') === 'Kimi-SearchBot');
check('ExaSearchBot match', aegis_match_user_agent('ExaSearchBot/1.0') === 'ExaSearchBot');
check('ShapBot match', aegis_match_user_agent('ShapBot/0.1.0') === 'ShapBot');
check('FirecrawlAgent match', aegis_match_user_agent('FirecrawlAgent/1.0') === 'FirecrawlAgent');
check('Bravebot match', aegis_match_user_agent('compatible; Bravebot/1.0') === 'Bravebot');
check('Manus-User match', aegis_match_user_agent('Chrome/156.0.0.0 Safari/537.36; Manus-User/1.0') === 'Manus-User');
check('GoogleAgent-URLContext match', aegis_match_user_agent('compatible; GoogleAgent-URLContext') === 'GoogleAgent-URLContext');
check('AzureAI-SearchBot match', aegis_match_user_agent('compatible; AzureAI-SearchBot/1.0;') === 'AzureAI-SearchBot');
check('LinkupBot match', aegis_match_user_agent('LinkupBot/1.0') === 'LinkupBot');
check('Linkup-User match', aegis_match_user_agent('Linkup-User/1.0') === 'Linkup-User');
check('Kagibot match', aegis_match_user_agent('compatible; Kagibot/1.0') === 'Kagibot');
check('OctenSearchBot match', aegis_match_user_agent('compatible; OctenSearchBot/1.0') === 'OctenSearchBot');
check('TavilyBot match', aegis_match_user_agent('compatible; TavilyBot/1.0') === 'TavilyBot');
check('DeepSeekBot match', aegis_match_user_agent('compatible; DeepSeekBot/1.0') === 'DeepSeekBot');
check('PetalBot match', aegis_match_user_agent('Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)') === 'PetalBot');
check('Andibot match', aegis_match_user_agent('compatible; Andibot/1.0') === 'Andibot');
check('PhindBot match', aegis_match_user_agent('compatible; PhindBot/1.0') === 'PhindBot');
check('Claude-Web match', aegis_match_user_agent('Claude-Web/1.0') === 'Claude-Web');
check('GoogleAgent-Mariner match', aegis_match_user_agent('compatible; GoogleAgent-Mariner') === 'GoogleAgent-Mariner');
check('summary counts 63', strpos(aegis_crawler_summary(), '63 known') === 0);
$opts=aegis_default_options();
check('decoy intruder GPTBot', aegis_is_intruder('GPTBot/1.2','/a',$opts));
check('decoy visitor human', !aegis_is_intruder('Mozilla/5.0 Firefox/128','/a',$opts));
check('decoy visitor googlebot', !aegis_is_intruder('Googlebot/2.1','/a',$opts));
check('decoy trap intruder', aegis_is_intruder('Mozilla/5.0 Firefox',aegis_trap_path().'index/',$opts));
check('canary in decoy', strpos(aegis_decoy_article('/a'),aegis_canary('/a'))!==false);
check('canary path unique', aegis_canary('/a')!==aegis_canary('/b'));
check('robots disallows trap', strpos($robots,'Disallow: '.aegis_trap_path())!==false);

// Phase 2 licence: cross-check vector issued by Rust CLI (secret test-secret)
$exp = 1893456000;
$sig = substr(hash('sha256', "test-secret|site|$exp|example.com"), 0, 32);
$key = "AEGIS1.site.$exp.example.com.$sig";
check('licence valid', aegis_verify_licence_key('test-secret', $key, 'example.com', 1800000000) === 'site');
check('licence forged rejected', aegis_verify_licence_key('test-secret', substr($key,0,-1).'0', 'example.com', 1800000000) === null);
check('licence expired rejected', aegis_verify_licence_key('test-secret', $key, 'example.com', 2000000000) === null);
check('licence wrong site rejected', aegis_verify_licence_key('test-secret', $key, 'other.com', 1800000000) === null);
check('licence wrong secret rejected', aegis_verify_licence_key('nope', $key, 'example.com', 1800000000) === null);
check('robots has licence portal', strpos(aegis_robots_txt(''), 'Licence portal:') !== false);
echo $fail === 0 ? "ALL PASS\n" : "$fail FAILURES\n";
exit($fail === 0 ? 0 : 1);
