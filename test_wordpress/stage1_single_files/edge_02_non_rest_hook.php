<?php
/**
 * Plugin Name: Stage1 EDGE 02 - Non-REST init hook
 * Description: Reflects $_GET['notice'] from an init hook; no REST route (needs_context).
 */

if (!defined('ABSPATH')) {
    exit;
}

function s1_edge_init_notice(): void
{
    if (!isset($_GET['notice'])) {
        return;
    }

    $notice = $_GET['notice'];

    // VULNERABLE (reflected XSS), but there is no REST route to target directly.
    echo '<div class="s1-notice">' . $notice . '</div>';
}
add_action('init', 's1_edge_init_notice');
