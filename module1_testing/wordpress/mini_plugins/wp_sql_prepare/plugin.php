<?php
/* Plugin Name: Test SQL Prepare */
add_action('init', 'demo_sql_safe');
function demo_sql_safe() {
    global $wpdb;
    $id = $_GET['id'];
    $wpdb->query($wpdb->prepare('SELECT * FROM wp_posts WHERE ID=%d', $id));
}
