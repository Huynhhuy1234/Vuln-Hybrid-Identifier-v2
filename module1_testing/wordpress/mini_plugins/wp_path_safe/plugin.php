<?php
/* Plugin Name: Test Path Safe */
add_shortcode('file', 'demo_path_safe');
function demo_path_safe() {
    $name = basename((string) $_GET['file']);
    $base = realpath(__DIR__ . '/public');
    if ($base !== false) {
        $target = realpath($base . DIRECTORY_SEPARATOR . $name);
        if ($target !== false && strpos($target, $base . DIRECTORY_SEPARATOR) === 0) {
            readfile($target);
        }
    }
}
