<?php
/**
 * Lightweight health endpoint for Module 3 DockerRuntime.healthy().
 */

header('Content-Type: text/plain; charset=utf-8');

$db_path = '/tmp/wp-db/wp.sqlite';
if (!is_readable($db_path)) {
    http_response_code(503);
    echo 'starting';
    exit;
}

try {
    $pdo = new PDO('sqlite:' . $db_path);
    $pdo->query('SELECT 1');
} catch (Throwable $e) {
    http_response_code(503);
    echo 'starting';
    exit;
}

http_response_code(200);
echo 'ok';
