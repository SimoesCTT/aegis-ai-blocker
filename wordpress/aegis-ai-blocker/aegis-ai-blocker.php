<?php
/**
 * Plugin Name: Aegis All-in-One AI Blocker
 * Plugin URI: https://simoesctt.github.io/aegis-ai-blocker/
 * Description: Block AI training crawlers (GPTBot, ClaudeBot, CCBot, Bytespider and more) via robots.txt and optional 403 responses, with a blocked-hits counter in your dashboard.
 * Version: 1.0.0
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
    );
}

function aegis_default_options() {
    return array(
        'block_training' => 1,
        'block_search' => 0,
        'block_fetch' => 0,
        'enforce_403' => 0,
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
    return $output;
}
add_filter('robots_txt', 'aegis_robots_txt', 20);

/** Optional hard block: 403 for selected crawler user-agents, with counting. */
function aegis_maybe_block() {
    if (is_admin()) {
        return;
    }
    $opts = aegis_options();
    if (empty($opts['enforce_403'])) {
        return;
    }
    $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
    $token = aegis_match_user_agent($ua);
    if ($token === null || !in_array($token, aegis_selected_tokens($opts), true)) {
        return;
    }
    $counts = get_option('aegis_blocked_counts', array());
    if (!is_array($counts)) {
        $counts = array();
    }
    $counts[$token] = isset($counts[$token]) ? (int) $counts[$token] + 1 : 1;
    update_option('aegis_blocked_counts', $counts, false);
    status_header(403);
    nocache_headers();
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
        $out[$key] = !empty($input[$key]) ? 1 : 0;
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
      <p>Block AI training crawlers from your site. <strong>Honest limit:</strong>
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
          <tr><th>Enforce with 403</th>
            <td><input type="checkbox" name="aegis_options[enforce_403]" value="1" <?php checked($opts['enforce_403']); ?> />
            Return HTTP 403 to selected crawler user-agents and count blocked hits</td></tr>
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
