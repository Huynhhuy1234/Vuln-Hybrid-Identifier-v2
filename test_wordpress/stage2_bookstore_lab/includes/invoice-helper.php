<?php
/**
 * Bookstore preview / invoice file reader helper.
 */

if (!defined('ABSPATH')) {
    exit;
}

function bs_read_book_preview($file): string
{
    // VULNERABLE (CWE-22): direct path concatenation without basename() or allowlist.
    $content = file_get_contents('/var/www/html/wp-content/uploads/books/' . $file);

    return $content === false ? '' : $content;
}
