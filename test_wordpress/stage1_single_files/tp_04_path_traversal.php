<?php
/**
 * Plugin Name: Stage1 TP 04 - Path Traversal
 * Description: Vulnerable REST endpoint reading an arbitrary file path (CWE-22).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_tp_path_register_routes(): void
{
    register_rest_route('stage1/v1', '/tp-path', [
        'methods'             => 'GET',
        'callback'            => 's1_tp_path_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_tp_path_register_routes');

function s1_tp_path_handler(WP_REST_Request $request)
{
    $file = $request->get_param('file');

    // VULNERABLE: "../" sequences escape the uploads directory.
    $content = file_get_contents('/var/www/html/wp-content/uploads/' . $file);

    return rest_ensure_response(['content' => $content === false ? '' : $content]);
}
