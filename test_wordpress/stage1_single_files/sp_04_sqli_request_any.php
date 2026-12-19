<?php
/**
 * Plugin Name: Stage1 SP 04 - $_REQUEST inside a REST callback
 * Description: Vulnerable GET/POST REST endpoint concatenating $_REQUEST into SQL (CWE-89).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_sp_sqli_any_register_routes(): void
{
    register_rest_route('stage1/v1', '/sp-sqli-any', [
        'methods'             => ['GET', 'POST'],
        'callback'            => 's1_sp_sqli_any_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_sp_sqli_any_register_routes');

function s1_sp_sqli_any_handler(WP_REST_Request $request)
{
    global $wpdb;

    // Bypasses WP_REST_Request validation entirely by reading the superglobal.
    $item = isset($_REQUEST['item']) ? $_REQUEST['item'] : '';

    // VULNERABLE: raw concatenation into a scalar query.
    $count = $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_name = '" . $item . "'");

    return rest_ensure_response(['count' => (int) $count]);
}
