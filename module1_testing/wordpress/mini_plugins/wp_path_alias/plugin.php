<?php
/* Plugin Name: Test Path Alias */
add_action('init', 'demo_path_alias');
function demo_path_alias() {
    $a = $_REQUEST['file'];
    $b = $a;
    file_get_contents($b);
}
