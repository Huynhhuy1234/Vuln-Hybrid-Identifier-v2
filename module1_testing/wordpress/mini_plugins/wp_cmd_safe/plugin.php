<?php
/* Plugin Name: Test Command Safe */
add_action('admin_init', 'demo_cmd_safe');
function demo_cmd_safe() {
    $task = $_GET['task'];
    system('whoami');
}
