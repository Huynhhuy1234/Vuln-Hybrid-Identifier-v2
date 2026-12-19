<?php
/**
 * Plugin Name: Stage1 EDGE 01 - Dynamic dispatch
 * Description: REST endpoint calling a variable function on tainted input (incomplete taint).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_edge_dynamic_register_routes(): void
{
    register_rest_route('stage1/v1', '/edge-dynamic', [
        'methods'             => 'GET',
        'callback'            => 's1_edge_dynamic_handler',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 's1_edge_dynamic_register_routes');

function s1_edge_dynamic_handler(WP_REST_Request $request)
{
    $input    = (string) $request->get_param('input');
    $mode     = (string) $request->get_param('mode');
    $handlers = ['upper' => 'strtoupper', 'lower' => 'strtolower', 'trim' => 'trim'];
    $handler  = $handlers[$mode] ?? 'trim';

    // Dynamic variable-function call: static taint cannot resolve the callee.
    $result = $handler($input);

    header('Content-Type: text/html; charset=utf-8');
    echo '<div class="result">' . $result . '</div>';
    exit;
}
