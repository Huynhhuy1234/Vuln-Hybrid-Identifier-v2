<?php
/**
 * Plugin Name: Stage1 SP 02 - sanitize_text_field is not an HTML escaper
 * Description: Vulnerable REST endpoint relying on sanitize_text_field for HTML output (CWE-79).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_sp_xss_passthrough_register_routes(): void
{
    register_rest_route('stage1/v1', '/sp-xss-passthrough', [
        'methods'             => 'GET',
        'callback'            => 's1_sp_xss_passthrough_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_sp_xss_passthrough_register_routes');

function s1_sp_xss_passthrough_handler(WP_REST_Request $request)
{
    $q = sanitize_text_field(wp_unslash($request->get_param('q')));

    header('Content-Type: text/html; charset=utf-8');
    // VULNERABLE: sanitized text is placed in an attribute without esc_attr (quotes survive).
    echo '<input type="search" name="q" value="' . $q . '">';
    echo '<p>Results for: ' . $q . '</p>';
    exit;
}
