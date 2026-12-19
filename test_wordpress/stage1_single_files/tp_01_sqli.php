<?php
/**
 * Plugin Name: Stage1 TP 01 - SQL Injection
 * Description: Vulnerable REST endpoint concatenating a request param into SQL (CWE-89).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_tp_sqli_register_routes(): void
{
    register_rest_route('stage1/v1', '/tp-sqli', [
        'methods'             => 'GET',
        'callback'            => 's1_tp_sqli_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_tp_sqli_register_routes');

function s1_tp_sqli_handler(WP_REST_Request $request)
{
    global $wpdb;

    $id = $request->get_param('id');

    // VULNERABLE: raw concatenation of user input into the SQL statement.
    $rows = $wpdb->get_results("SELECT ID, post_title FROM {$wpdb->posts} WHERE ID = " . $id);

    return rest_ensure_response($rows);
}
