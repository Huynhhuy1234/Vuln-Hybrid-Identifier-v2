<?php
/**
 * Plugin Name: Stage1 SP 01 - Misused $wpdb->prepare
 * Description: Vulnerable REST endpoint concatenating input into prepare()'s query (CWE-89).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_sp_sqli_prepare_register_routes(): void
{
    register_rest_route('stage1/v1', '/sp-sqli-prepare', [
        'methods'             => 'GET',
        'callback'            => 's1_sp_sqli_prepare_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_sp_sqli_prepare_register_routes');

function s1_sp_sqli_prepare_handler(WP_REST_Request $request)
{
    global $wpdb;

    $title = $request->get_param('title');

    // VULNERABLE: prepare() is called, but the tainted value is part of the query template.
    $sql  = $wpdb->prepare("SELECT ID, post_title FROM {$wpdb->posts} WHERE post_title = '" . $title . "'");
    $rows = $wpdb->get_results($sql);

    return rest_ensure_response($rows);
}
