<?php
/**
 * Must-Use DB Error Telemetry for isolated WordPress sandbox lab.
 *
 * Emits a bounded, single-line structured marker to stderr whenever $wpdb
 * records a SQL execution error, without modifying HTTP responses.
 */

if (!defined('ABSPATH')) {
    return;
}

// Keep container stderr compact for Module 3/4 bounded log capture while preserving fatal errors
// and explicit error_log() telemetry.
error_reporting(E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR);

$GLOBALS['wp_lab_db_oracle_logged'] = array();

if (!function_exists('wp_lab_db_oracle_emit_last_error')) {
    function wp_lab_db_oracle_emit_last_error(): void {
        global $wpdb;
        if (!is_object($wpdb) || empty($wpdb->last_error)) {
            return;
        }
        $raw = strip_tags((string) $wpdb->last_error);
        $clean = trim((string) preg_replace('/\s+/', ' ', $raw));
        if ($clean === '') {
            return;
        }
        if (strlen($clean) > 180) {
            $clean = substr($clean, 0, 177) . '...';
        }
        $key = md5($clean);
        if (!empty($GLOBALS['wp_lab_db_oracle_logged'][$key])) {
            return;
        }
        $GLOBALS['wp_lab_db_oracle_logged'][$key] = true;
        error_log('[WP_LAB_DB_ORACLE] sql_error=' . $clean);
    }
}

add_filter(
    'query',
    static function ($query) {
        wp_lab_db_oracle_emit_last_error();
        return $query;
    },
    1
);

register_shutdown_function('wp_lab_db_oracle_emit_last_error');
