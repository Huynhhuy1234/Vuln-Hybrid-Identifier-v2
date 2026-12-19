<?php
/* Plugin Name: Test XSS Sanitized Only */
add_action('wp_footer', 'demo_xss_sanitize');
function demo_xss_sanitize() {
    $name = sanitize_text_field($_GET['name']);
    echo '<script>const name = "' . $name . '";</script>';
}
