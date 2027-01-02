<?php
/**
 * Plugin Name: Aegis All-in-One AI Blocker
 * Plugin URI: https://simoesctt.github.io/aegis-ai-blocker/
 * Description: All-in-one AI blocker: robots.txt, optional 403, and opt-in decoy mode — intruders get generated decoy content with canary tokens, humans get the real site.
 * Version: 1.1.7
 * Author: Americo Simoes (OLYSSIPO)
 * Author URI: https://payhip.com/SimoesCTT
 * License: Source-Available Licence 1.0
 * Text Domain: aegis-ai-blocker
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Known AI crawlers: token => [operator, category].
 * Categories: training, search, user-fetch, control (robots.txt only).
 */
function aegis_crawlers() {
    return array(
        'GPTBot' => array('OpenAI', 'training'),
        'OAI-SearchBot' => array('OpenAI', 'search'),
        'ChatGPT-User' => array('OpenAI', 'user-fetch'),
        'ClaudeBot' => array('Anthropic', 'training'),
        'Claude-SearchBot' => array('Anthropic', 'search'),
        'Claude-User' => array('Anthropic', 'user-fetch'),
        'anthropic-ai' => array('Anthropic', 'training'),
        'CCBot' => array('Common Crawl', 'training'),
        'Google-Extended' => array('Google', 'control'),
        'Applebot-Extended' => array('Apple', 'control'),
        'PerplexityBot' => array('Perplexity', 'search'),
        'Perplexity-User' => array('Perplexity', 'user-fetch'),
        'Bytespider' => array('ByteDance', 'training'),
        'Amazonbot' => array('Amazon', 'training'),
        'Amzn-SearchBot' => array('Amazon', 'search'),
        'meta-externalagent' => array('Meta', 'training'),
        'meta-externalfetcher' => array('Meta', 'user-fetch'),
        'meta-webindexer' => array('Meta', 'search'),
        'FacebookBot' => array('Meta', 'training'),
        'Diffbot' => array('Diffbot', 'training'),
        'ImagesiftBot' => array('ImageSift', 'training'),
        'Omgilibot' => array('Omgili', 'training'),
        'cohere-ai' => array('Cohere', 'training'),
        'YouBot' => array('You.com', 'search'),
        'AI2Bot' => array('Allen Institute for AI', 'training'),
        'Timpibot' => array('Timpi', 'search'),
        'MistralAI-Training' => array('Mistral AI', 'training'),
        'Google-Agent' => array('Google', 'user-fetch'),
        'Applebot' => array('Apple', 'search'),
        'bingbot' => array('Microsoft', 'search'),
        'DuckAssistBot' => array('DuckDuckGo', 'search'),
        'MistralAI-Index' => array('Mistral AI', 'search'),
        'MistralAI-User' => array('Mistral AI', 'user-fetch'),
        'Amzn-User' => array('Amazon', 'user-fetch'),
        'Claude-Agent' => array('Anthropic', 'user-fetch'),
        'OAI-AdsBot' => array('OpenAI', 'user-fetch'),
        'GoogleOther' => array('Google', 'training'),
        'Google-CloudVertexBot' => array('Google', 'training'),
        'Google-GeminiNotebook' => array('Google', 'user-fetch'),
        '__usage_ai-training' => array('IETF aipref draft', 'control'),
        'KimiBot' => array('Moonshot AI', 'training'),
        'Kimi-SearchBot' => array('Moonshot AI', 'search'),
        'Kimi-User' => array('Moonshot AI', 'user-fetch'),
        'ExaSearchBot' => array('Exa', 'search'),
        'ExaUser' => array('Exa', 'user-fetch'),
        'ShapBot' => array('Parallel Web Systems', 'search'),
        'Shap-User' => array('Parallel Web Systems', 'user-fetch'),
        'FirecrawlAgent' => array('Firecrawl', 'user-fetch'),
        'Bravebot' => array('Brave', 'search'),
        'Manus-User' => array('Manus', 'user-fetch'),
        'GoogleAgent-URLContext' => array('Google', 'user-fetch'),
        'AzureAI-SearchBot' => array('Microsoft (attributed)', 'search'),
        'LinkupBot' => array('Linkup', 'search'),
        'Linkup-User' => array('Linkup', 'user-fetch'),
        'Kagibot' => array('Kagi', 'search'),
        'OctenSearchBot' => array('Octen', 'search'),
        'TavilyBot' => array('Tavily (reported)', 'user-fetch'),
        'DeepSeekBot' => array('DeepSeek (reported)', 'training'),
        'PetalBot' => array('Huawei', 'search'),
        'Andibot' => array('Andi (reported)', 'search'),
        'PhindBot' => array('Phind (reported)', 'user-fetch'),
        'Claude-Web' => array('Anthropic (reported legacy)', 'training'),
        'GoogleAgent-Mariner' => array('Google (reported)', 'user-fetch'),
    );
}

/** Plain-English coverage summary for the settings page. */
function aegis_crawler_summary() {
    $counts = array('training' => 0, 'search' => 0, 'user-fetch' => 0, 'control' => 0);
    foreach (aegis_crawlers() as $info) {
        if (isset($counts[$info[1]])) $counts[$info[1]]++;
    }
    $total = array_sum($counts);
    return sprintf('%d known AI crawlers/tokens (%d training, %d AI search, %d user-fetch, %d control tokens).',
        $total, $counts['training'], $counts['search'], $counts['user-fetch'], $counts['control']);
}

function aegis_default_options() {
    return array(
        'block_training' => 1,
        'block_search' => 1,
        'block_fetch' => 1,
        'enforce_403' => 0,
        'decoy_mode' => 0,
        'licence_secret' => '',
        'licence_portal_url' => 'https://simoesctt.github.io/aegis-ai-blocker/licence.html',
    );
}

function aegis_options() {
    $opts = get_option('aegis_options', array());
    return array_merge(aegis_default_options(), is_array($opts) ? $opts : array());
}

/** Tokens selected by the current settings (control tokens always in robots.txt). */
function aegis_selected_tokens($opts) {
    $tokens = array();
    foreach (aegis_crawlers() as $token => $info) {
        $cat = $info[1];
        if ($cat === 'control'
            || ($cat === 'training' && !empty($opts['block_training']))
            || ($cat === 'search' && !empty($opts['block_search']))
            || ($cat === 'user-fetch' && !empty($opts['block_fetch']))) {
            $tokens[] = $token;
        }
    }
    return $tokens;
}

/** Match a user-agent to a known crawler token, longest token wins. */
function aegis_match_user_agent($ua) {
    $lower = strtolower((string) $ua);
    $best = null;
    foreach (aegis_crawlers() as $token => $info) {
        if ($info[1] === 'control') {
            continue; // control tokens never appear in a user-agent
        }
        // "Applebot-Extended" is a control token, not the Applebot crawler.
        if (strpos($lower, 'applebot-extended') !== false && $token === 'Applebot') {
            continue;
        }
        if (strpos($lower, strtolower($token)) !== false) {
            if ($best === null || strlen($token) > strlen($best)) {
                $best = $token;
            }
        }
    }
    return $best;
}

/** Append Aegis rules to the virtual robots.txt. */
function aegis_robots_txt($output) {
    $tokens = aegis_selected_tokens(aegis_options());
    $output .= "\n# Aegis All-in-One AI Blocker (OLYSSIPO) - robots.txt is voluntary;\n";
    $output .= "# honest crawlers obey it, determined scrapers may not.\n";
    foreach ($tokens as $token) {
        $output .= "User-agent: {$token}\nDisallow: /\n\n";
    }
    $output .= "User-agent: *\nDisallow: " . aegis_trap_path() . "\n";
    $portal = aegis_options()['licence_portal_url'];
    $output .= "# Aegis data licence: AI use of this content is paid. Unlicensed AI crawlers get the decoy.\n";
    $output .= "# Licence portal: {$portal}\n# Machine-readable: /.well-known/ai-data-licence.json\n";
    return $output;
}
add_filter('robots_txt', 'aegis_robots_txt', 20);

/** Decoy layer: intruders get the decoy, visitors get the real site. */
function aegis_site_seed() {
    $seed = get_option('aegis_site_seed', '');
    if (!$seed) { $seed = wp_generate_password(24, false); update_option('aegis_site_seed', $seed, false); }
    return $seed;
}
function aegis_hash($s) { return hash('fnv1a64', $s); }
function aegis_canary($path) { $seed = aegis_site_seed(); return 'AEGIS-CANARY-' . aegis_hash($seed) . '-' . substr(aegis_hash($seed . '|' . $path), 0, 8); }
function aegis_trap_path() { return '/aegis-trap-' . substr(aegis_hash(aegis_site_seed()), 0, 8) . '/'; }
function aegis_decoy_article($path) {
    $canary = aegis_canary($path); $trap = aegis_trap_path();
    $figure = 100 + (hexdec(substr(aegis_hash(aegis_site_seed() . '|' . $path), 0, 6)) % 9000);
    return '<!DOCTYPE html><html><head><title>Archive notes</title><meta name="robots" content="noindex"></head><body>'
        . '<h1>Archive notes</h1><p>The committee recorded a figure of ' . $figure . ' units and deposited copies with the district office. Reference ' . esc_html($canary) . '.</p>'
        . '<p><a href="' . esc_url($trap . 'index/') . '">Full index</a></p><!-- ' . esc_html($canary) . ' --></body></html>';
}
function aegis_is_intruder($ua, $path, $opts) {
    if (strpos($path, aegis_trap_path()) === 0) { return true; }
    $token = aegis_match_user_agent($ua);
    return $token !== null && in_array($token, aegis_selected_tokens($opts), true);
}


/** Phase 2: data licence. Licensed crawlers (valid X-Aegis-Licence-Key)
 *  get the real content; unlicensed AI crawlers get the decoy / 403.
 *  Key: AEGIS1.<tier>.<expiry>.<site>.<sig32>, sig = SHA-256(secret|tier|expiry|site)[0:32]. */
function aegis_licence_tiers() { return array('site' => 99, 'catalogue' => 999, 'enterprise' => 0); }
function aegis_verify_licence_key($secret, $key, $site, $now = null) {
    if (!$secret || !$key) { return null; }
    $parts = explode('.', trim($key));
    if (count($parts) < 5 || $parts[0] !== 'AEGIS1') { return null; }
    $tier = $parts[1];
    if (!array_key_exists($tier, aegis_licence_tiers())) { return null; }
    $expiry = (int) $parts[2];
    if ($expiry < ($now === null ? time() : $now)) { return null; }
    $key_site = implode('.', array_slice($parts, 3, -1));
    if ($key_site !== strtolower($site)) { return null; }
    $expected = substr(hash('sha256', $secret . '|' . $tier . '|' . $expiry . '|' . $key_site), 0, 32);
    return hash_equals($expected, end($parts)) ? $tier : null;
}
function aegis_presented_licence_tier($opts) {
    $key = isset($_SERVER['HTTP_X_AEGIS_LICENCE_KEY']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_X_AEGIS_LICENCE_KEY'])) : '';
    $site = isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])) : '';
    return aegis_verify_licence_key($opts['licence_secret'] ?? '', $key, $site);
}
/** Serve /.well-known/ai-data-licence.json for crawler/agent discovery. */
function aegis_serve_licence_manifest() {
    $path = isset($_SERVER['REQUEST_URI']) ? strtok(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])), '?') : '';
    if ($path !== '/.well-known/ai-data-licence.json') { return; }
    $opts = aegis_options();
    $site = isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])) : '';
    header('Content-Type: application/json');
    echo wp_json_encode(array(
        'aegis_data_licence' => '1.0', 'site' => $site,
        'policy' => 'AI training/search use requires a paid data licence. Unlicensed AI crawlers receive decoy content with canary tokens; licensed crawlers receive real, canary-free content.',
        'portal' => $opts['licence_portal_url'], 'contact' => get_option('admin_email'),
        'tiers' => array(
            array('tier' => 'site', 'price_usd_per_year' => 99),
            array('tier' => 'catalogue', 'price_usd_per_year' => 999),
            array('tier' => 'enterprise', 'price_usd_per_year' => null),
        ),
        'key_header' => 'X-Aegis-Licence-Key', 'no_refunds' => true,
    ));
    exit;
}
add_action('init', 'aegis_serve_licence_manifest', 0);

/** Optional hard block: 403 for selected crawler user-agents, with counting. */
function aegis_maybe_block() {
    if (is_admin()) {
        return;
    }
    $opts = aegis_options();
    if (empty($opts['enforce_403']) && empty($opts['decoy_mode'])) {
        return;
    }
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $path = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
    $token = aegis_match_user_agent($ua);
    if (aegis_presented_licence_tier($opts) !== null) { return; } // paying guest: real content
    if (!aegis_is_intruder($ua, $path, $opts)) {
        return;
    }
    if ($token === null) { $token = 'trap-path'; }
    $counts = get_option('aegis_blocked_counts', array());
    if (!is_array($counts)) {
        $counts = array();
    }
    $counts[$token] = isset($counts[$token]) ? (int) $counts[$token] + 1 : 1;
    update_option('aegis_blocked_counts', $counts, false);
    nocache_headers();
    if (!empty($opts['decoy_mode'])) {
        header('Content-Type: text/html; charset=UTF-8');
        header('X-Robots-Tag: noindex');
        echo aegis_decoy_article($path); // phpcs:ignore -- generated decoy, escaped inside
        exit;
    }
    status_header(403);
    echo 'Blocked by Aegis All-in-One AI Blocker.';
    exit;
}
add_action('init', 'aegis_maybe_block', 1);

/** Settings page. */
function aegis_register_settings() {
    register_setting('aegis', 'aegis_options', array('sanitize_callback' => 'aegis_sanitize_options'));
    add_options_page('Aegis All-in-One AI Blocker', 'Aegis AI Blocker', 'manage_options', 'aegis-ai-blocker', 'aegis_settings_page');
}
add_action('admin_menu', 'aegis_register_settings');

function aegis_sanitize_options($input) {
    $out = aegis_default_options();
    foreach (array_keys($out) as $key) {
        if ($key === 'licence_secret' || $key === 'licence_portal_url') {
            $out[$key] = isset($input[$key]) ? sanitize_text_field($input[$key]) : $out[$key];
        } else {
            $out[$key] = !empty($input[$key]) ? 1 : 0;
        }
    }
    return $out;
}

function aegis_settings_page() {
    if (!current_user_can('manage_options')) {
        return;
    }
    $opts = aegis_options();
    $counts = get_option('aegis_blocked_counts', array());
    ?>
    <div class="wrap">
      <h1>Aegis All-in-One AI Blocker</h1>
      <p><strong><?php echo esc_html(aegis_crawler_summary()); ?></strong>
      Newest additions: PetalBot (Huawei), Andibot, PhindBot, Claude-Web and
      GoogleAgent-Mariner — the last four are reported tokens their operators
      do not document, so a hit is a clue, not proof of who sent it.</p>
      <p>Owner switch: training, search and user-fetch are all blocked by default. Uncheck a category only where you choose to let it in, for example allow user-fetch for assistant-sent visitors while training stays blocked. The owner decides, not the crawler. <strong>Honest limit:</strong>
      robots.txt is voluntary — honest crawlers obey it, determined scrapers may
      ignore it or spoof a browser user-agent. The 403 option enforces the block
      for declared crawler user-agents.</p>
      <form method="post" action="options.php">
        <?php settings_fields('aegis'); ?>
        <table class="form-table">
          <tr><th>Block training crawlers</th>
            <td><input type="checkbox" name="aegis_options[block_training]" value="1" <?php checked($opts['block_training']); ?> />
            GPTBot, ClaudeBot, CCBot, Bytespider and more (recommended)</td></tr>
          <tr><th>Block AI search crawlers</th>
            <td><input type="checkbox" name="aegis_options[block_search]" value="1" <?php checked($opts['block_search']); ?> />
            OAI-SearchBot, PerplexityBot... (costs AI citations)</td></tr>
          <tr><th>Block user-fetch agents</th>
            <td><input type="checkbox" name="aegis_options[block_fetch]" value="1" <?php checked($opts['block_fetch']); ?> />
            ChatGPT-User, Perplexity-User...</td></tr>
          <tr><th>Decoy mode (opt-in)</th>
            <td><input type="checkbox" name="aegis_options[decoy_mode]" value="1" <?php checked($opts['decoy_mode']); ?> />
            Intruders get the decoy: selected AI crawlers and trap-link followers receive generated decoy content with a per-site canary token instead of your real content. Human visitors and ordinary search engines are unaffected. Decoy content is fake by design — owner responsibility.</td></tr>
          <tr><th>Enforce with 403</th>
            <td><input type="checkbox" name="aegis_options[enforce_403]" value="1" <?php checked($opts['enforce_403']); ?> />
            Return HTTP 403 to selected crawler user-agents and count blocked hits</td></tr>
          <tr><th>Data-licence secret</th>
            <td><input type="password" name="aegis_options[licence_secret]" value="<?php echo esc_attr($opts['licence_secret']); ?>" size="40" />
            Phase 2: choose a long secret, never publish it. Issue keys after payment with
            <code>aegis licence-issue &lt;secret&gt; site your-domain 365</code>. Licensed crawlers sending
            <code>X-Aegis-Licence-Key</code> get the real site; unlicensed AI crawlers get the decoy.
            Discovery: <code>/.well-known/ai-data-licence.json</code></td></tr>
          <tr><th>Licence portal URL</th>
            <td><input type="text" name="aegis_options[licence_portal_url]" value="<?php echo esc_attr($opts['licence_portal_url']); ?>" size="60" /></td></tr>
        </table>
        <?php submit_button(); ?>
      </form>
      <h2>Blocked hits (403 mode)</h2>
      <?php if (empty($counts)) : ?>
        <p>No blocked hits recorded yet.</p>
      <?php else : ?>
        <table class="widefat striped"><thead><tr><th>Crawler</th><th>Blocked hits</th></tr></thead><tbody>
        <?php foreach ($counts as $token => $n) : ?>
          <tr><td><?php echo esc_html($token); ?></td><td><?php echo esc_html((int) $n); ?></td></tr>
        <?php endforeach; ?>
        </tbody></table>
      <?php endif; ?>
      <p>Full desktop GUI + log analyser: <a href="https://simoesctt.github.io/aegis-ai-blocker/">Aegis Pro</a>.</p>
    </div>
    <?php
}
