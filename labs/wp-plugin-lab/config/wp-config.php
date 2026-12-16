<?php
/**
 * WordPress configuration for the read-only SQLite configurable plugin lab.
 */

$wp_db_backend = strtolower(getenv('WP_DB_BACKEND') ?: 'sqlite');
if ($wp_db_backend === 'mysql') {
    define('DB_NAME', getenv('WP_DB_NAME') ?: 'wp_plugin_lab');
    define('DB_USER', getenv('WP_DB_USER') ?: 'lab');
    define('DB_PASSWORD', getenv('WP_DB_PASSWORD') ?: 'lab');
    define('DB_HOST', getenv('WP_DB_HOST') ?: '127.0.0.1');
} else {
    $wp_sqlite_dir = rtrim(getenv('WP_SQLITE_DB_DIR') ?: '/tmp/wp-db', '/') . '/';
    define('DB_DIR', $wp_sqlite_dir);
    define('DB_FILE', 'wp.sqlite');
    define('FQDBDIR', DB_DIR);
    define('FQDB', DB_DIR . DB_FILE);

    // Placeholder MySQL constants required by WordPress core bootstrap (unused by SQLite drop-in).
    define('DB_NAME', 'wp_plugin_lab');
    define('DB_USER', 'lab');
    define('DB_PASSWORD', 'lab');
    define('DB_HOST', 'localhost');
}
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');

// Static local-only salts for isolated sandbox lab.
define('AUTH_KEY',         'wp-plugin-lab-auth-key-01');
define('SECURE_AUTH_KEY',  'wp-plugin-lab-secure-auth-key-02');
define('LOGGED_IN_KEY',    'wp-plugin-lab-logged-in-key-03');
define('NONCE_KEY',        'wp-plugin-lab-nonce-key-04');
define('AUTH_SALT',        'wp-plugin-lab-auth-salt-05');
define('SECURE_AUTH_SALT', 'wp-plugin-lab-secure-auth-salt-06');
define('LOGGED_IN_SALT',   'wp-plugin-lab-logged-in-salt-07');
define('NONCE_SALT',       'wp-plugin-lab-nonce-salt-08');

$table_prefix = 'wp_';

$wp_host = !empty($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : '127.0.0.1:8080';
define('WP_HOME', 'http://' . $wp_host);
define('WP_SITEURL', 'http://' . $wp_host);

define('WP_DEBUG', false);
define('WP_DEBUG_DISPLAY', false);
define('WP_DEBUG_LOG', false);
define('WP_TEMP_DIR', '/tmp');
define('DISABLE_WP_CRON', true);
define('AUTOMATIC_UPDATER_DISABLED', true);
define('DISALLOW_FILE_MODS', true);
define('FS_METHOD', 'direct');

if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}

require_once ABSPATH . 'wp-settings.php';
