<?php
/**
 * Plugin Name: Stage1 HN 04 - basename + allowlist
 * Description: Safe REST endpoint restricting file reads to an allowlist (safe CWE-22).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_hn_path_register_routes(): void
{
    register_rest_route('stage1/v1', '/hn-path', [
        'methods'             => 'GET',
        'callback'            => 's1_hn_path_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_hn_path_register_routes');

function s1_hn_path_handler(WP_REST_Request $request)
{
    $allowed = ['readme.txt', 'changelog.txt', 'license.txt'];
    $file    = basename((string) $request->get_param('file'));

    // SAFE: strict allowlist after stripping directory components.
    if (!in_array($file, $allowed, true)) {
        return new WP_Error('s1_bad_file', 'File not allowed', ['status' => 403]);
    }

    $content = file_get_contents('/var/www/html/wp-content/uploads/' . $file);

    return rest_ensure_response(['content' => $content === false ? '' : $content]);
}
