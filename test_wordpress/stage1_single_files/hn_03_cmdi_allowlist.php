<?php
/**
 * Plugin Name: Stage1 HN 03 - Command allowlist
 * Description: Safe REST endpoint mapping input to hardcoded commands (safe CWE-78).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_hn_cmdi_register_routes(): void
{
    register_rest_route('stage1/v1', '/hn-cmdi', [
        'methods'             => 'GET',
        'callback'            => 's1_hn_cmdi_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_hn_cmdi_register_routes');

function s1_hn_cmdi_handler(WP_REST_Request $request)
{
    $action = (string) $request->get_param('action');

    // SAFE: user input only selects among fixed, hardcoded commands.
    switch ($action) {
        case 'uptime':
            $output = shell_exec('uptime');
            break;
        case 'date':
            $output = shell_exec('date -u');
            break;
        default:
            return new WP_Error('s1_bad_action', 'Unsupported action', ['status' => 400]);
    }

    return rest_ensure_response(['output' => (string) $output]);
}
