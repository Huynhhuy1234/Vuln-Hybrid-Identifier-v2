<?php
/* Plugin Name: Test SQL Alias */
add_action('init', 'demo_sql_alias');
function demo_sql_alias() {
    global $wpdb;
    $id = $_POST['id'];
    $sql = 'SELECT * FROM wp_posts WHERE ID=' . $id;
    $wpdb->query($sql);
}
