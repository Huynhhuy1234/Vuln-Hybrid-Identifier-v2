<?php
/* Plugin Name: Test Command Concat */
add_action('admin_init', 'demo_cmd_concat');
function demo_cmd_concat() {
    $task = $_POST['task'];
    exec('echo ' . $task);
}
