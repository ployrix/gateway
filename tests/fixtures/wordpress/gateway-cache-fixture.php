<?php
/**
 * Plugin Name: Ployrix Gateway cache protocol (test fixture)
 * Description: A small must-use plugin that speaks the Ployrix Gateway's documented response-cache protocol (docs/CONFIGURATION.md, route `cache`): cache tags, purges, private copies for signed-in visitors. Used by scripts/wp-cache-e2e.sh and scripts/bench-wordpress.sh. A test fixture, not a production cache plugin.
 * Version: 1
 * License: Apache-2.0
 *
 * What it sends (only headers the gateway documents):
 *   X-Ployrix-Cache-Tags     on front-end pages: `post-<id>` for a single
 *                            post or page, `listing` for every other page
 *                            (home, archives, feeds, sitemaps, 404s), and
 *                            `user-<id>` for a signed-in visitor's page.
 *   X-Ployrix-Cache-Control  `private, max-age=N` on a signed-in visitor's
 *                            front-end page: the gateway may keep a copy for
 *                            that visitor only (route option `private`).
 *   X-Ployrix-Cache-Purge    on the response of the request that changed
 *                            something: `post-<id>`, `listing` and the
 *                            post's path when a post is published, edited,
 *                            unpublished or trashed or gets a comment;
 *                            `user-<id>` when a profile changes; `private`
 *                            when a visitor signs out (drops that visitor's
 *                            private copies); `*` for site-wide changes
 *                            (theme, title, menus, permalinks).
 * The gateway removes all three headers before a response reaches a client.
 */

if (!defined('ABSPATH')) {
    exit;
}

/** Seconds a signed-in visitor's private copy may live (the gateway caps it). */
const PGWF_PRIVATE_MAX_AGE = 300;

/** Items to purge, collected during this request. */
$GLOBALS['pgwf_purge'] = [];

/**
 * Adds purge items and (re)sends the header with everything collected so
 * far. Changes happen before WordPress sends its own headers (REST, admin
 * forms, sign-out), so the header goes out with the same response.
 */
function pgwf_purge(array $items): void
{
    foreach ($items as $item) {
        $item = trim((string) $item);
        // Items are comma-separated in the header: a path with a comma or a
        // control character cannot be one item, so it is left out.
        if ($item === '' || preg_match('/[,\x00-\x20\x7f]/', $item)) {
            continue;
        }
        $GLOBALS['pgwf_purge'][$item] = true;
    }
    if (!headers_sent() && $GLOBALS['pgwf_purge']) {
        header('X-Ployrix-Cache-Purge: ' . implode(', ', array_keys($GLOBALS['pgwf_purge'])), true);
    }
}

/** Path (and query) of a URL on this site, or null. */
function pgwf_path(string $url): ?string
{
    $parts = wp_parse_url($url);
    if (!is_array($parts) || empty($parts['path'])) {
        return null;
    }
    $path = $parts['path'];
    if (isset($parts['query']) && $parts['query'] !== '') {
        $path .= '?' . $parts['query'];
    }
    return $path[0] === '/' ? $path : null;
}

/** Everything that shows a post: its own page and the listings. */
function pgwf_purge_post(int $post_id): void
{
    $post = get_post($post_id);
    if (!$post || wp_is_post_revision($post) || wp_is_post_autosave($post)) {
        return;
    }
    $type = get_post_type_object($post->post_type);
    if (!$type || !$type->public) {
        return;
    }
    $items = ['post-' . $post->ID, 'listing'];
    $link = get_permalink($post);
    if ($link) {
        $path = pgwf_path($link);
        if ($path !== null) {
            $items[] = $path;
        }
    }
    pgwf_purge($items);
}

/** True for a request whose answer could be a cached front-end page. */
function pgwf_is_front_page_request(): bool
{
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if ($method !== 'GET' && $method !== 'HEAD') {
        return false;
    }
    if (is_admin() || wp_doing_ajax() || wp_doing_cron() || (defined('REST_REQUEST') && REST_REQUEST)) {
        return false;
    }
    return !is_preview();
}

// Tags and private copies on front-end pages.
add_action('template_redirect', static function (): void {
    if (headers_sent() || !pgwf_is_front_page_request()) {
        return;
    }
    $tags = [];
    if (is_singular()) {
        $id = (int) get_queried_object_id();
        if ($id > 0) {
            $tags[] = 'post-' . $id;
        }
    } else {
        $tags[] = 'listing';
    }
    if (is_user_logged_in()) {
        $user = get_current_user_id();
        $tags[] = 'user-' . $user;
        header('X-Ployrix-Cache-Control: private, max-age=' . PGWF_PRIVATE_MAX_AGE);
    }
    if ($tags) {
        header('X-Ployrix-Cache-Tags: ' . implode(',', $tags));
    }
}, 0);

// Core's sitemaps (the gateway's warm-up reads /wp-sitemap.xml) are served
// on template_redirect at the default priority, after the hook above, so
// they are tagged `listing` like the other lists of posts.

// Content changes.
add_action('transition_post_status', static function (string $new, string $old, WP_Post $post): void {
    if ($new === 'publish' || $old === 'publish') {
        pgwf_purge_post($post->ID);
    }
}, 10, 3);
add_action('before_delete_post', static function (int $post_id): void {
    if (get_post_status($post_id) === 'publish') {
        pgwf_purge_post($post_id);
    }
});
add_action('wp_insert_comment', static function (int $id, WP_Comment $comment): void {
    if ((string) $comment->comment_approved === '1') {
        pgwf_purge_post((int) $comment->comment_post_ID);
    }
}, 10, 2);
add_action('transition_comment_status', static function (string $new, string $old, WP_Comment $comment): void {
    if ($new === 'approved' || $old === 'approved') {
        pgwf_purge_post((int) $comment->comment_post_ID);
    }
}, 10, 3);

// A visitor's own pages (their name, the admin bar).
add_action('profile_update', static function (int $user_id): void {
    pgwf_purge(['user-' . $user_id]);
});
add_action('wp_logout', static function (): void {
    // The request still carries the old cookies: `private` drops the private
    // copies of exactly that visitor.
    pgwf_purge(['private']);
});

// Site-wide changes.
foreach (['switch_theme', 'customize_save_after', 'wp_update_nav_menu'] as $hook) {
    add_action($hook, static function (): void {
        pgwf_purge(['*']);
    });
}
foreach (['blogname', 'blogdescription', 'permalink_structure', 'show_on_front', 'page_on_front', 'posts_per_page'] as $option) {
    add_action('update_option_' . $option, static function (): void {
        pgwf_purge(['*']);
    });
}

// Test aid: the host the page was rendered for, so a test can tell one
// host's cached page from another's. Escaped; never a header.
add_action('wp_footer', static function (): void {
    $host = isset($_SERVER['HTTP_HOST']) ? (string) $_SERVER['HTTP_HOST'] : '';
    echo "\n<!-- gateway-fixture-host: " . esc_html($host) . " -->\n";
});
