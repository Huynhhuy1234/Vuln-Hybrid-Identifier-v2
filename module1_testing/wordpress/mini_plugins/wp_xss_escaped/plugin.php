<?php
/* Plugin Name: Test XSS Escaped */
add_shortcode('demo', 'demo_xss_safe');
function demo_xss_safe() {
    $name = $_GET['name'];
    echo esc_html($name);
}
