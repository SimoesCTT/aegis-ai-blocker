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
require __DIR__ . '/aegis-ai-blocker/aegis-ai-blocker.php';

$fail = 0;
function check($name, $cond) { global $fail; echo ($cond ? "PASS" : "FAIL") . " $name\n"; if (!$cond) $fail++; }

check('30 crawlers', count(aegis_crawlers()) === 30);
check('GPTBot match', aegis_match_user_agent('Mozilla/5.0 (compatible; GPTBot/1.2)') === 'GPTBot');
check('longest wins', aegis_match_user_agent('Claude-SearchBot/1.0') === 'Claude-SearchBot');
check('control token no match', aegis_match_user_agent('Applebot-Extended') === null);
check('browser no match', aegis_match_user_agent('Mozilla/5.0 Firefox/128') === null);
$sel = aegis_selected_tokens(aegis_default_options());
check('default blocks GPTBot', in_array('GPTBot', $sel, true));
check('default includes Google-Extended', in_array('Google-Extended', $sel, true));
check('default keeps PerplexityBot', !in_array('PerplexityBot', $sel, true));
$robots = aegis_robots_txt("User-agent: *\nDisallow: /wp-admin/\n");
check('robots has GPTBot rule', strpos($robots, "User-agent: GPTBot\nDisallow: /") !== false);
check('robots keeps existing', strpos($robots, '/wp-admin/') !== false);
$GLOBALS['opts']['aegis_options'] = array('block_training' => 1, 'block_search' => 1, 'block_fetch' => 1, 'enforce_403' => 1);
$sel2 = aegis_selected_tokens(aegis_options());
check('all selected = 30', count($sel2) === 30);
$opts=aegis_default_options();
check('decoy intruder GPTBot', aegis_is_intruder('GPTBot/1.2','/a',$opts));
check('decoy visitor human', !aegis_is_intruder('Mozilla/5.0 Firefox/128','/a',$opts));
check('decoy visitor googlebot', !aegis_is_intruder('Googlebot/2.1','/a',$opts));
check('decoy trap intruder', aegis_is_intruder('Mozilla/5.0 Firefox',aegis_trap_path().'index/',$opts));
check('canary in decoy', strpos(aegis_decoy_article('/a'),aegis_canary('/a'))!==false);
check('canary path unique', aegis_canary('/a')!==aegis_canary('/b'));
check('robots disallows trap', strpos($robots,'Disallow: '.aegis_trap_path())!==false);
echo $fail === 0 ? "ALL PASS\n" : "$fail FAILURES\n";
exit($fail === 0 ? 0 : 1);
