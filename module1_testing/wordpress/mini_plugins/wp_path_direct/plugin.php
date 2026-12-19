<?php
/* Plugin Name: Test Path Direct */
add_shortcode('file', 'demo_path');
function demo_path() {
    $file = $_GET['file'];
    readfile($file);
}
