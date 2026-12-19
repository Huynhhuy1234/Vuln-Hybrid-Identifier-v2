<?php
/**
 * Bookstore repository helpers for querying book posts.
 */

if (!defined('ABSPATH')) {
    exit;
}

function bs_search_books($q): array
{
    global $wpdb;

    // VULNERABLE (CWE-89): raw concatenation of user input into LIKE clause.
    $rows = $wpdb->get_results(
        "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_title LIKE '%" . $q . "%'"
    );

    return is_array($rows) ? $rows : [];
}

function bs_get_book_detail($id)
{
    global $wpdb;

    // SAFE (Hard Negative): parameterized query using %d placeholder.
    $row = $wpdb->get_row(
        $wpdb->prepare("SELECT ID, post_title FROM {$wpdb->posts} WHERE ID = %d", $id)
    );

    return $row ?: [];
}
