<?php
/**
 * Discover and activate a read-only mounted WordPress plugin under
 * /var/www/html/wp-content/plugins/target-plugin into the runtime SQLite DB.
 */

$_SERVER['HTTP_HOST']       = '127.0.0.1:8080';
$_SERVER['SERVER_NAME']     = '127.0.0.1';
$_SERVER['REQUEST_URI']     = '/';
$_SERVER['REQUEST_PROTOCOL'] = 'HTTP/1.1';
$_SERVER['REQUEST_METHOD']  = 'GET';

$plugin_dir = '/var/www/html/wp-content/plugins/target-plugin';
$candidates = glob($plugin_dir . '/*.php') ?: [];
$entry_file = null;
$required_plugins = [];

foreach ($candidates as $file) {
    $head = @file_get_contents($file, false, null, 0, 8192);
    if ($head !== false && preg_match('/^\s*\*?\s*Plugin Name\s*:/mi', $head)) {
        $entry_file = 'target-plugin/' . basename($file);
        if (preg_match('/^\s*\*?\s*Requires Plugins\s*:\s*(.+)$/mi', $head, $m)) {
            foreach (explode(',', $m[1]) as $slug) {
                $slug = trim($slug);
                if ($slug !== '') {
                    $required_plugins[] = $slug;
                }
            }
        }
        break;
    }
}

if ($entry_file === null) {
    fwrite(STDERR, "wp-plugin-lab: no WordPress plugin header found in {$plugin_dir}\n");
    exit(0);
}

require_once '/var/www/html/wp-load.php';
require_once '/var/www/html/wp-admin/includes/plugin.php';

foreach ($required_plugins as $dep_slug) {
    $dep_file = $dep_slug . '/' . $dep_slug . '.php';
    if (file_exists('/var/www/html/wp-content/plugins/' . $dep_file)) {
        $dep_res = activate_plugin($dep_file, '', false, true);
        if (is_wp_error($dep_res)) {
            fwrite(STDERR, "[WP_LAB_ENV] dependency_activation_failed={$dep_slug}: " . $dep_res->get_error_message() . "\n");
        } else {
            fwrite(STDOUT, "wp-plugin-lab: activated dependency {$dep_file}\n");
        }
    } else {
        fwrite(STDERR, "[WP_LAB_ENV] missing_dependency={$dep_slug}\n");
    }
}

$result = activate_plugin($entry_file, '', false, true);
if (is_wp_error($result)) {
    fwrite(STDERR, "wp-plugin-lab: activate_plugin failed: " . $result->get_error_message() . "\n");
    exit(1);
}

fwrite(STDOUT, "wp-plugin-lab: activated {$entry_file}\n");
