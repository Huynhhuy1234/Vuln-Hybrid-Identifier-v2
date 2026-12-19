<?php
/**
 * Plugin Name: Stage1 HN 02 - Escaped HTML output
 * Description: Safe REST endpoint escaping a request param with esc_html (safe CWE-79).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_hn_xss_register_routes(): void
{
    register_rest_route('stage1/v1', '/hn-xss', [
        'methods'             => 'GET',
        'callback'            => 's1_hn_xss_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_hn_xss_register_routes');

function s1_hn_xss_handler(WP_REST_Request $request)
{
    $name = $request->get_param('name');

    header('Content-Type: text/html; charset=utf-8');
    // SAFE: esc_html in an HTML body context.
    echo '<div class="greeting">Hello, ' . esc_html($name) . '</div>';
    exit;
}
