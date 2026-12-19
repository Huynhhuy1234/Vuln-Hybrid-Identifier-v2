<?php
/**
 * Plugin Name: Bookstore Demo (Stage 2 Evaluation Lab)
 * Description: Multi-file WordPress plugin exercising inter-procedural taint flows across REST endpoints.
 * Version: 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once plugin_dir_path(__FILE__) . 'includes/book-repository.php';
require_once plugin_dir_path(__FILE__) . 'includes/review-renderer.php';
require_once plugin_dir_path(__FILE__) . 'includes/invoice-helper.php';
require_once plugin_dir_path(__FILE__) . 'includes/stock-exporter.php';

function bs_register_rest_routes(): void
{
    register_rest_route('bookstore/v1', '/books/search', [
        'methods'             => 'GET',
        'callback'            => 'bs_handle_search_books',
        'permission_callback' => '__return_true',
    ]);

    register_rest_route('bookstore/v1', '/books/detail', [
        'methods'             => 'GET',
        'callback'            => 'bs_handle_book_detail',
        'permission_callback' => '__return_true',
    ]);

    register_rest_route('bookstore/v1', '/books/review', [
        'methods'             => 'GET',
        'callback'            => 'bs_handle_book_review',
        'permission_callback' => '__return_true',
    ]);

    register_rest_route('bookstore/v1', '/books/preview', [
        'methods'             => 'GET',
        'callback'            => 'bs_handle_book_preview',
        'permission_callback' => '__return_true',
    ]);

    register_rest_route('bookstore/v1', '/books/export', [
        'methods'             => 'POST',
        'callback'            => 'bs_handle_stock_export',
        'permission_callback' => '__return_true',
    ]);
}
add_action('rest_api_init', 'bs_register_rest_routes');

function bs_handle_search_books(WP_REST_Request $request)
{
    $q = $request->get_param('q');
    return rest_ensure_response(bs_search_books($q));
}

function bs_handle_book_detail(WP_REST_Request $request)
{
    $id = $request->get_param('id');
    return rest_ensure_response(bs_get_book_detail($id));
}

function bs_handle_book_review(WP_REST_Request $request)
{
    $author = $request->get_param('author');
    bs_render_review($author);
}

function bs_handle_book_preview(WP_REST_Request $request)
{
    $file = $request->get_param('file');
    return rest_ensure_response(['content' => bs_read_book_preview($file)]);
}

function bs_handle_stock_export(WP_REST_Request $request)
{
    $format = $request->get_param('format');
    return rest_ensure_response(['output' => bs_export_stock($format)]);
}
