<?php
/**
 * Bookstore stock exporter helper.
 */

if (!defined('ABSPATH')) {
    exit;
}

function bs_export_stock($format): string
{
    // VULNERABLE (CWE-78): unsanitized input concatenated into OS shell command.
    $output = shell_exec("echo export-" . $format);

    return (string) $output;
}
