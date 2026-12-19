<?php
/* Plugin Name: Test SQL Concatenation */
add_action('init', 'demo_sql');
function demo_sql() {
    global $wpdb;
    $id = $_GET['id'];
    $wpdb->query('SELECT * FROM wp_posts WHERE ID=' . $id);
}
