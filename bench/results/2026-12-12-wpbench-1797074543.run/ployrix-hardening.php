<?php
/*
 * Plugin Name: Ployrix hardening
 * Description: Written and removed by Ployrix (WordPress hardening and updates). Edits here are replaced.
 */
if (!defined('ABSPATH')) { exit; }
define('PLOYRIX_PAGE_CACHE', true);
if (defined('PLOYRIX_HARDEN_FILE_EDITING') && !defined('DISALLOW_FILE_EDIT')) {
    define('DISALLOW_FILE_EDIT', true);
}
if (defined('PLOYRIX_HARDEN_VERSION')) {
    add_filter('the_generator', '__return_empty_string');
    remove_action('wp_head', 'wp_generator');
    $ployrix_strip_ver = function ($src) {
        global $wp_version;
        if (is_string($src) && is_string($wp_version) && strpos($src, 'ver=' . $wp_version) !== false) {
            return remove_query_arg('ver', $src);
        }
        return $src;
    };
    add_filter('style_loader_src', $ployrix_strip_ver, 9999);
    add_filter('script_loader_src', $ployrix_strip_ver, 9999);
}
if (defined('PLOYRIX_NO_AUTO_UPDATES')) {
    add_filter('automatic_updater_disabled', '__return_true');
}
if (defined('PLOYRIX_NO_MAIL')) {
    add_filter('pre_wp_mail', '__return_false');
}
if (defined('PLOYRIX_PAGE_CACHE')) {
    // The gateway honours the purge header only on this site's own
    // responses; nothing here makes a request or holds a secret.
    $ployrix_pc_items = array();
    $ployrix_pc_add = function ($items) use (&$ployrix_pc_items) {
        foreach ((array) $items as $item) {
            if (is_string($item) && preg_match('/^(\*|private|home|archive|feed|(post|term|user)-[0-9]+)\z/', $item)) {
                $ployrix_pc_items[$item] = true;
            }
        }
        if (isset($ployrix_pc_items['*']) || count($ployrix_pc_items) > 200) {
            $ployrix_pc_items = array('*' => true);
        }
        if ($ployrix_pc_items && !headers_sent()) {
            header('X-Ployrix-Cache-Purge: ' . implode(',', array_keys($ployrix_pc_items)), true);
        }
    };
    $ployrix_pc_post = function ($post_id) use ($ployrix_pc_add) {
        $post_id = (int) $post_id;
        if ($post_id <= 0) {
            return;
        }
        $items = array('post-' . $post_id, 'home', 'archive', 'feed');
        $type = get_post_type($post_id);
        $taxes = is_string($type) ? get_object_taxonomies($type) : array();
        if (is_array($taxes) && $taxes) {
            $ids = wp_get_object_terms($post_id, $taxes, array('fields' => 'ids'));
            if (is_array($ids)) {
                foreach (array_slice($ids, 0, 50) as $term_id) {
                    $items[] = 'term-' . (int) $term_id;
                }
            }
        }
        $ployrix_pc_add($items);
    };
    $ployrix_pc_skip = function ($post_id, $post) {
        if (wp_is_post_revision($post_id) || wp_is_post_autosave($post_id)) {
            return true;
        }
        return is_object($post) && ($post->post_type === 'revision' || $post->post_status === 'auto-draft');
    };
    add_action('save_post', function ($post_id, $post = null) use ($ployrix_pc_post, $ployrix_pc_skip) {
        if ($ployrix_pc_skip($post_id, $post) || (is_object($post) && $post->post_status !== 'publish')) {
            return;
        }
        $ployrix_pc_post($post_id);
    }, 10, 2);
    add_action('transition_post_status', function ($new, $old, $post = null) use ($ployrix_pc_post, $ployrix_pc_skip) {
        if (!is_object($post) || $ployrix_pc_skip($post->ID, $post)) {
            return;
        }
        if ($new === 'publish' || $old === 'publish') {
            $ployrix_pc_post($post->ID);
        }
    }, 10, 3);
    add_action('trashed_post', function ($post_id) use ($ployrix_pc_post) {
        $ployrix_pc_post($post_id);
    }, 10, 1);
    add_action('before_delete_post', function ($post_id, $post = null) use ($ployrix_pc_post, $ployrix_pc_skip) {
        if (!$ployrix_pc_skip($post_id, $post)) {
            $ployrix_pc_post($post_id);
        }
    }, 10, 2);
    add_action('deleted_post', function ($post_id, $post = null) use ($ployrix_pc_post, $ployrix_pc_skip) {
        if (!$ployrix_pc_skip($post_id, $post)) {
            $ployrix_pc_post($post_id);
        }
    }, 10, 2);
    $ployrix_pc_term = function ($term_id) use ($ployrix_pc_add) {
        $ployrix_pc_add(array('term-' . (int) $term_id, 'archive', 'home'));
    };
    add_action('edit_term', $ployrix_pc_term, 10, 1);
    add_action('delete_term', $ployrix_pc_term, 10, 1);
    $ployrix_pc_comment = function ($comment_id) use ($ployrix_pc_add) {
        $comment = get_comment((int) $comment_id);
        if ($comment && isset($comment->comment_post_ID)) {
            $ployrix_pc_add(array('post-' . (int) $comment->comment_post_ID));
        }
    };
    add_action('comment_post', function ($comment_id, $approved = null) use ($ployrix_pc_comment) {
        if ((string) $approved === '1') {
            $ployrix_pc_comment($comment_id);
        }
    }, 10, 2);
    add_action('edit_comment', $ployrix_pc_comment, 10, 1);
    add_action('wp_set_comment_status', $ployrix_pc_comment, 10, 1);
    foreach (array('wp_update_nav_menu', 'switch_theme', 'customize_save_after') as $ployrix_pc_hook) {
        add_action($ployrix_pc_hook, function () use ($ployrix_pc_add) {
            $ployrix_pc_add(array('*'));
        }, 10, 0);
    }
    add_action('updated_option', function ($option) use ($ployrix_pc_add) {
        $site_wide = array('blogname', 'blogdescription', 'sidebars_widgets', 'permalink_structure', 'show_on_front', 'page_on_front');
        if (is_string($option) && in_array($option, $site_wide, true)) {
            $ployrix_pc_add(array('*'));
        }
    }, 10, 1);
    add_filter('rest_post_dispatch', function ($result) use (&$ployrix_pc_items) {
        if ($ployrix_pc_items && $result instanceof WP_HTTP_Response) {
            $result->header('X-Ployrix-Cache-Purge', implode(',', array_keys($ployrix_pc_items)), true);
        }
        return $result;
    }, 10, 1);
    add_action('template_redirect', function () {
        $method = isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : '';
        if (($method !== 'GET' && $method !== 'HEAD') || headers_sent()) {
            return;
        }
        if (is_admin() || is_preview() || is_customize_preview() || wp_doing_ajax() || wp_doing_cron()
            || defined('REST_REQUEST') || defined('XMLRPC_REQUEST')) {
            return;
        }
        $logged_in = is_user_logged_in();
        if ($logged_in) {
            // Shop pages with a cart, checkout or account stay out of the
            // private tier.
            foreach (array('is_cart', 'is_checkout', 'is_account_page') as $ployrix_pc_fn) {
                if (function_exists($ployrix_pc_fn) && call_user_func($ployrix_pc_fn)) {
                    return;
                }
            }
        }
        $tags = array('site');
        if ($logged_in) {
            // A visitor's page is tagged with them, so a change of their
            // role or account drops exactly their pages.
            $ployrix_pc_uid = (int) get_current_user_id();
            if ($ployrix_pc_uid > 0) {
                $tags[] = 'user-' . $ployrix_pc_uid;
            }
        }
        if (is_front_page() || is_home()) {
            $tags[] = 'home';
        }
        if (is_singular()) {
            $id = (int) get_queried_object_id();
            if ($id > 0) {
                $tags[] = 'post-' . $id;
            }
        }
        if (is_category() || is_tag() || is_tax()) {
            $id = (int) get_queried_object_id();
            if ($id > 0) {
                $tags[] = 'term-' . $id;
            }
        }
        if (is_archive() || is_home()) {
            $tags[] = 'archive';
        }
        if (is_feed()) {
            $tags[] = 'feed';
        }
        header('X-Ployrix-Cache-Tags: ' . implode(',', array_unique($tags)), true);
        if ($logged_in) {
            // The gateway keeps this page for this visitor alone (memory
            // only, keyed by all their cookies) when its route allows a
            // private tier; otherwise the header is dropped.
            header('X-Ployrix-Cache-Control: private, max-age=600', true);
        }
    }, 99, 0);
    // The visitor's own private pages go when they sign out or change
    // their password or profile.
    $ployrix_pc_private = function () use ($ployrix_pc_add) {
        $ployrix_pc_add(array('private'));
    };
    add_action('wp_logout', $ployrix_pc_private, 10, 0);
    add_action('password_reset', $ployrix_pc_private, 10, 0);
    add_action('after_password_reset', $ployrix_pc_private, 10, 0);
    add_action('profile_update', function ($user_id) use ($ployrix_pc_add) {
        $user_id = (int) $user_id;
        if ($user_id > 0) {
            $ployrix_pc_add(array('user-' . $user_id));
        }
        if ($user_id === (int) get_current_user_id()) {
            $ployrix_pc_add(array('private'));
        }
    }, 10, 1);
    // A change of someone's role, or their removal, drops their pages.
    $ployrix_pc_user = function ($user_id) use ($ployrix_pc_add) {
        $user_id = (int) $user_id;
        if ($user_id > 0) {
            $ployrix_pc_add(array('user-' . $user_id));
        }
    };
    foreach (array('set_user_role', 'add_user_role', 'remove_user_role', 'deleted_user') as $ployrix_pc_hook) {
        add_action($ployrix_pc_hook, $ployrix_pc_user, 10, 1);
    }
    // WordPress has no hook for "log out everywhere" (the session tokens
    // change in user meta); such a sign-out ends at the page's own lifetime
    // (10 minutes at most) unless the user also hits wp_logout here.
}
