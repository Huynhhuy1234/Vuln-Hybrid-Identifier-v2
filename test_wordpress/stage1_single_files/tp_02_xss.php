<?php
/**
 * Plugin Name: Stage1 TP 02 - Reflected XSS
 * Description: Vulnerable REST endpoint echoing a request param into HTML (CWE-79).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_tp_xss_register_routes(): void
{
    register_rest_route('stage1/v1', '/tp-xss', [
        'methods'             => 'GET',
        'callback'            => 's1_tp_xss_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_tp_xss_register_routes');

function s1_tp_xss_handler(WP_REST_Request $request)
{
    $name = $request->get_param('name');

    header('Content-Type: text/html; charset=utf-8');
    // VULNERABLE: unescaped user input reflected into HTML.
    echo '<div class="greeting">Hello, ' . $name . '</div>';
    exit;
}
