<?php
/**
 * Bookstore review renderer helper.
 */

if (!defined('ABSPATH')) {
    exit;
}

function bs_render_review($author): void
{
    // Pass-through sanitizer: strips tags/newlines but leaves quotes unescaped in attribute context.
    $clean_author = sanitize_text_field(wp_unslash((string) $author));

    header('Content-Type: text/html; charset=utf-8');
    // VULNERABLE (CWE-79): unescaped output inside an HTML input attribute.
    echo '<input type="text" name="author" value="' . $clean_author . '">';
    exit;
}
