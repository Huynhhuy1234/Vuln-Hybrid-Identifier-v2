<?php
/* Plugin Name: Test XSS Direct */
add_shortcode('demo', 'demo_xss');
function demo_xss() {
    $name = $_GET['name'];
    echo $name;
}
