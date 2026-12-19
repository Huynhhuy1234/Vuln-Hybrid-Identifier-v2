<?php
/**
 * Plugin Name: Stage1 SP 03 - esc_html in a script context
 * Description: Vulnerable REST endpoint using esc_html inside a <script> block (CWE-79).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_sp_xss_script_register_routes(): void
{
    register_rest_route('stage1/v1', '/sp-xss-script', [
        'methods'             => 'GET',
        'callback'            => 's1_sp_xss_script_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_sp_xss_script_register_routes');

function s1_sp_xss_script_handler(WP_REST_Request $request)
{
    $term = esc_html($request->get_param('term'));

    header('Content-Type: text/html; charset=utf-8');
    // VULNERABLE: esc_html does not escape backslashes/newlines for a JS string context.
    echo '<script>var q = "' . $term . '";</script>';
    echo '<div id="results"></div>';
    exit;
}
