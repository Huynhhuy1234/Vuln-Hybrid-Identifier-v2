<?php
/**
 * Plugin Name: Stage1 TP 03 - OS Command Injection
 * Description: Vulnerable REST endpoint passing a request param into shell_exec (CWE-78).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_tp_cmdi_register_routes(): void
{
    register_rest_route('stage1/v1', '/tp-cmdi', [
        'methods'             => 'GET',
        'callback'            => 's1_tp_cmdi_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_tp_cmdi_register_routes');

function s1_tp_cmdi_handler(WP_REST_Request $request)
{
    $target = $request->get_param('target');

    // VULNERABLE: user input concatenated into a shell command.
    $output = shell_exec("echo " . $target);

    return rest_ensure_response(['output' => (string) $output]);
}
