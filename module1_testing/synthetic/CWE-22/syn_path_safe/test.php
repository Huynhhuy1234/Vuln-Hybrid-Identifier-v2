<?php
$name = basename((string) $_GET['file']);
$base = realpath(__DIR__ . '/public');
if ($base !== false) {
    $target = realpath($base . DIRECTORY_SEPARATOR . $name);
    if ($target !== false && strpos($target, $base . DIRECTORY_SEPARATOR) === 0) {
        readfile($target);
    }
}
