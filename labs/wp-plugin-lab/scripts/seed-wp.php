<?php
/**
 * Build-time WordPress + SQLite database seeder for wp-plugin-lab.
 * Seeds core tables, pretty permalinks, sample categories, and published posts.
 */

$_SERVER['HTTP_HOST']       = '127.0.0.1:8080';
$_SERVER['SERVER_NAME']     = '127.0.0.1';
$_SERVER['REQUEST_URI']     = '/';
$_SERVER['REQUEST_PROTOCOL'] = 'HTTP/1.1';
$_SERVER['REQUEST_METHOD']  = 'GET';

define('WP_INSTALLING', true);

require_once '/var/www/html/wp-load.php';
require_once '/var/www/html/wp-admin/includes/upgrade.php';
require_once '/var/www/html/wp-admin/includes/taxonomy.php';

wp_install(
    'WP Plugin Lab',
    'admin',
    'admin@example.local',
    false,
    '',
    'LabAdminPass123!'
);

update_option('permalink_structure', '/%postname%/');
update_option('blog_public', 0);

$cat_ids = [];
foreach (['Security', 'Engineering', 'Tutorials'] as $cat_name) {
    $cat_id = wp_create_category($cat_name);
    if (!is_wp_error($cat_id) && $cat_id > 0) {
        $cat_ids[] = (int) $cat_id;
    }
}

$posts = [
    [
        'post_title'    => 'Web Security Basics',
        'post_content'  => 'Sample security article seeded for WordPress plugin testing.',
        'post_status'   => 'publish',
        'post_type'     => 'post',
        'post_author'   => 1,
        'post_category' => array_slice($cat_ids, 0, 1),
    ],
    [
        'post_title'    => 'Clean Systems Architecture',
        'post_content'  => 'Sample engineering article seeded for WordPress plugin testing.',
        'post_status'   => 'publish',
        'post_type'     => 'post',
        'post_author'   => 1,
        'post_category' => array_slice($cat_ids, 1, 1),
    ],
    [
        'post_title'    => 'Plugin Integration Guide',
        'post_content'  => 'Sample tutorial post seeded for category and widget plugins.',
        'post_status'   => 'publish',
        'post_type'     => 'post',
        'post_author'   => 1,
        'post_category' => array_slice($cat_ids, 2, 1),
    ],
];

foreach ($posts as $post) {
    $post_id = wp_insert_post($post, true);
    if (is_wp_error($post_id)) {
        fwrite(STDERR, 'Failed to seed post: ' . $post_id->get_error_message() . "\n");
        exit(1);
    }
}

fwrite(STDOUT, "Seeded wp-plugin-lab SQLite DB with categories and published posts.\n");
