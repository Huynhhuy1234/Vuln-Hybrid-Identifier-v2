<?php
/**
 * Plugin Name: Stage1 HN 01 - Prepared SQL
 * Description: Safe REST endpoint using $wpdb->prepare with a %d placeholder (safe CWE-89).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_hn_sqli_register_routes(): void
{
    register_rest_route('stage1/v1', '/hn-sqli', [
        'methods'             => 'GET',
        'callback'            => 's1_hn_sqli_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_hn_sqli_register_routes');

function s1_hn_sqli_handler(WP_REST_Request $request)
{
    global $wpdb;

    $id = $request->get_param('id');

    // SAFE: value is bound through a %d placeholder.
    $rows = $wpdb->get_results(
        $wpdb->prepare("SELECT ID, post_title FROM {$wpdb->posts} WHERE ID = %d", $id)
    );

    return rest_ensure_response($rows);
}
