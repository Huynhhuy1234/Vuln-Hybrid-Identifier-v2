# Báo Cáo Đánh Giá Toàn Trình Hệ Thống (M1 → M2 → M3 → M4)

## 1. Cấu hình thực nghiệm
- **Tập kiểm thử:** 7 plugin WordPress có tổng số candidate Module 1 **nhỏ hơn 50** trong `test_wordpress/stage3_evaluation/real_cves/`:
  1. `collapsing-categories` (v3.0.8) — 5 candidates
  2. `easy-wp-smtp` (v1.4.4) — 7 candidates
  3. `list-category-posts` (v0.93.1) — 10 candidates
  4. `codecolorer` (v0.12.0) — 15 candidates
  5. `cryptx` (v4.2.0) — 19 candidates
  6. `wp-extended-search` (v2.1) — 24 candidates
  7. `woo-product-filter` — 31 candidates
- **Module 1 (Static + ML):** SAST PHP/WordPress đã nâng cấp (Bước 1) + mô hình ML sink-sliced `php_v4_slice_et` (Bước 2).
- **Module 2 (AI Agent):** `--provider gemini --llm-model gemini-3.1-flash-lite --min-request-interval 1.0 --request-timeout 45`.
- **Module 3 (Sandbox):** Docker Engine `29.7.2`, lab `wp-plugin-lab` (`vuln-hybrid/wp-plugin-lab:1.0`, tự động mount mã nguồn plugin và kích hoạt trong WordPress container).
- **Module 4 (Verification):** Bản nâng cấp hỗ trợ 8 CWE tích hợp sẵn (`CWE-89`, `CWE-79`, `CWE-78`, `CWE-22`, `CWE-502`, `CWE-918`, `CWE-601`, `CWE-862`), hỗ trợ đăng ký động CWE/oracle, hỗ trợ candidate ML-only (`origin="ai"`), và bảo toàn `status_changed` / `body_hash_changed`.
- **Thư mục đầu ra (đợt chạy cuối):** `outputs/eval_e2e_v4_final/<plugin>/` (tổng hợp tại `outputs/eval_e2e_v4_final/summary.json`).

---

## 2. Bảng tổng hợp kết quả chạy toàn trình (7 plugin — 111 candidates)

| Plugin | M1 (SAST / ML / Tổng) | M2 Readiness (`ready` / `needs_context` / `unsupported`) | M3 Docker (`completed` / `skipped`) | M4 Verdict (`verified` / `inconclusive` / `not_tested`) | Thời gian |
| --- | :---: | :---: | :---: | :---: | ---: |
| `collapsing-categories` | 3 / 2 / **5** | **2** / 3 / 0 | **5** / 3 | **1** / **1** / 3 | 47.6s |
| `easy-wp-smtp` | 2 / 5 / **7** | 0 / 5 / 2 | 0 / 7 | 0 / 0 / 7 | 20.5s |
| `list-category-posts` | 0 / 10 / **10** | 0 / 10 / 0 | 0 / 10 | 0 / 0 / 10 | 6.4s |
| `codecolorer` | 4 / 11 / **15** | 0 / 12 / 3 | 0 / 15 | 0 / 0 / 15 | 42.7s |
| `cryptx` | 9 / 10 / **19** | 0 / 11 / 8 | 0 / 19 | 0 / 0 / 19 | 81.3s |
| `wp-extended-search` | 2 / 22 / **24** | 0 / 22 / 2 | 0 / 24 | 0 / 0 / 24 | 19.4s |
| `woo-product-filter` | 2 / 29 / **31** | 0 / 31 / 0 | 0 / 31 | 0 / 0 / 31 | 35.7s |
| **Tổng cộng** | **22 / 89 / 111** | **2 / 94 / 15** | **5 / 109** | **1 / 1 / 109** | **~4.2 phút** |

- Toàn bộ 7/7 lần chạy kết thúc sạch (`exit code = 0`), **0 lỗi API**, **0 lỗi container Docker**, **0 False Positive ở Module 4**.
- **`collapsing-categories` (`CAND-238DBACB2D5D8B05`, `collapscatlist.php:495`, `CWE-89`, CVE-2024-12025)** đạt **`verified`** (`evidence_strength=strong`, `reason_codes=["trusted_cwe_oracle"]`, `body_hash_changed=True`) trên Docker thật!

---

## 3. Đối chiếu chi tiết với CWE / CVE thật của từng plugin

| Plugin | CVE / CWE thật trong mã nguồn | M1 (Phát hiện tĩnh/ML) | M2 (`gemini-3.1-flash-lite`) | M3 (Docker) & M4 (Xác minh) | Đánh giá Đúng / Sai |
| --- | --- | --- | --- | --- | --- |
| **`collapsing-categories`** | **CWE-89** (CVE-2024-12025, REST `/wp-json/collapsing-categories/v1/get/` `taxonomy`) & **CWE-79** (debug output) | **ĐÚNG** — SAST bắt trúng cả 2 (`collapscatlist.php:495, 554`) + gắn đúng `entry_context` REST GET | **ĐÚNG** — Sinh thành công 2 plan `ready` (3 case CWE-89 + 2 case CWE-79) đúng route & tham số | **Thực thi 5/5 HTTP request** (200 OK) trên Docker; M4 chốt **`CWE-89` = `verified`** (`strong`, `trusted_cwe_oracle`), **`CWE-79` = `inconclusive`** (`truncated_capture`, `body_hash_changed=True`) | **ĐÚNG 100% toàn trình M1→M4 cho CVE-2024-12025 (`verified` thật trên Docker)** |
| **`easy-wp-smtp`** | **CWE-502** (CVE-2022-3334, `unserialize` file upload trong `admin_init`) | **ĐÚNG** — SAST bắt trúng 2× `CWE-502` (`easy-wp-smtp.php:370, 386`), ML cũng trúng `admin_init` | **`unsupported`** — M1 chưa xuất `entry_context` cho form `admin_init` multipart upload; Gemini tự suy diễn method nên bị M2 validator chặn | `skipped` → M4: **`not_tested`** | **M1 đúng**, **M2→M3 bị chặn do thiếu HTTP `entry_context` cho admin form/file upload** |
| **`codecolorer`** | **CWE-22**, **CWE-79** (comment `pre_comment_content`), **CWE-862** (`comment_text`), **CWE-400** | **ĐÚNG** — SAST bắt trúng 4/4 pattern thật | **`unsupported` / `needs_context`** — `entry_context` là `wordpress_hook` (`comment_text`, `pre_comment_content`), chưa ánh xạ sang HTTP endpoint `/wp-comments-post.php` | `skipped` → M4: **`not_tested`** | **M1 đúng**, **M2/M3 chưa hỗ trợ ánh xạ WordPress comment hook → HTTP POST** |
| **`cryptx`** | **CWE-116 / CWE-79** (CVE-2026-151679 shortcode `css_class`), **CWE-74**, **CWE-400** | **ĐÚNG** — SAST bắt trúng 9/9 (`cryptXShortcode:796`, `Block.render:178`, `addClassToAnchor`...), ML trúng `addClassToAnchor` | **`unsupported` / `needs_context`** — Các lỗi shortcode/block không có HTTP route trực tiếp; lỗi `CWE-400` có route `/<md5(site_url)>/<token>` nhưng Gemini sinh tham số không khớp validator | `skipped` → M4: **`not_tested`** | **M1 đúng**, **M2/M3 chưa hỗ trợ kiểm thử shortcode (cần tạo post/comment chứa shortcode)** |
| **`wp-extended-search`** | **CWE-79** (CVE-2022-4649 shortcode `wpes_search_form`), **CWE-22** | **ĐÚNG** — SAST bắt trúng cả `CWE-79` (`:91`) và `CWE-22` (`:122`) | **`unsupported`** — Shortcode không có HTTP route trực tiếp; Gemini tự suy diễn HTTP method và bị M2 validator từ chối | `skipped` → M4: **`not_tested`** | **M1 đúng**, **M2/M3 chưa có harness tạo trang chứa shortcode** |
| **`woo-product-filter`** | **CWE-89** (SQLi AJAX/filter), **CWE-79** (XSS) | **ĐÚNG MỘT PHẦN** — SAST bắt 1× `CWE-89` (`:4865`) & 1× `CWE-79` (`:3300`), nhưng `entry_context = None` (cơ chế dispatch nội bộ của plugin phức tạp) | **`needs_context`** (31/31) — không có `entry_context` nên M2 không sinh plan | `skipped` → M4: **`not_tested`** | **M1 bắt được sink**, nhưng chưa trích được route AJAX/HTTP cho M2 |
| **`list-category-posts`** | **CWE-79** (CVE-2026-32419 shortcode `catlist`) | **SAST miss (0)** do OOP field taint; **ML trúng** nhóm `CatListDisplayer` (10 candidate) | **`needs_context`** (10/10) — candidate ML không có CWE/route | `skipped` → M4: **`not_tested`** | **SAST sai (FN)**, **ML định vị đúng lớp nhưng chưa đủ ngữ cảnh cho M2→M3** |

---

## 4. Các phát hiện kỹ thuật quan trọng từ đợt chạy E2E

1. **Phát hiện và vá lỗi mất `entry_context` trong `module_static/core/fusion.py`:**
   - Trong lần chạy đầu, khi 2 luồng dữ liệu cùng tới một sink (ví dụ `render_callback` không có HTTP route và `register_rest_route` có HTTP route tại `collapscatlist.php:495`), `fusion.py` giữ `entry_context = None` của luồng đầu tiên và làm mất `entry_context` HTTP.
   - Sau khi sửa `fusion.py` để ưu tiên giữ `entry_context` có `route`, `collapsing-categories` đã lập tức chạy thông toàn trình M1 → M2 → M3 (Docker) → M4.
2. **Cơ chế chống ảo giác (Evidence-grounded Guardrail) của Module 2 hoạt động chặt chẽ:**
   - Với `gemini-3.1-flash-lite`, khi M1 không cung cấp `entry_context` HTTP, mô hình có xu hướng tự đoán HTTP method/parameter, nhưng bộ `PlanValidator` của Module 2 đã chặn toàn bộ 15/15 trường hợp đoán mò (`PlanValidationError: Generated method/parameter is unsupported by Module 1 entry context`), đảm bảo **0 request bịa đặt** được gửi vào Docker và **0 False Positive** ở Module 4.
3. **Khoảng trống lớn nhất giữa Phát hiện tĩnh (M1) và Xác minh thực thi (M3/M4) — tiền đề trực tiếp cho Giai đoạn 2:**
   - **M1 đã phát hiện đúng CVE/CWE thật trên 6/7 plugin (85.7%)**, nhưng **chỉ 1/7 plugin (`collapsing-categories`) đi tới được M3 Docker** vì 5 plugin còn lại là lỗ hổng dạng **WordPress shortcode / comment hook / admin upload form** (chưa có `entry_context` ánh xạ sang HTTP request hoặc multi-step harness như tạo bài viết chứa shortcode / đăng comment / upload file kèm nonce).
   - Ở M4, `collapsing-categories` nhận **`inconclusive` (`truncated_capture`)** thay vì `verified` vì cần: (a) tăng giới hạn capture body hoặc bật `WP_DEBUG_DISPLAY`/SQL error logging trong `wp-plugin-lab` (hoặc time-based/boolean-based oracle cho SQLi), và (b) hỗ trợ multi-step harness cho WordPress shortcode/comment/admin-form ở **Giai đoạn 2 (Luận văn Tốt nghiệp)**.
