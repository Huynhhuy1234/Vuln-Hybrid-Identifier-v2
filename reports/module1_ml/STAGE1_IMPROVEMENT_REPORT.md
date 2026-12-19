# Báo Cáo Cải Tiến & Đánh Giá Module 1 (Giai Đoạn 1 — Đồ Án Chuyên Ngành)

## 1. Bối cảnh & Mục tiêu
Trong quy trình kiểm thử white-box/hybrid 4 giai đoạn (`M1 Static/ML → M2 AI Agent → M3 Sandbox → M4 Verification`), **Module 1** đóng vai trò phát hiện ứng viên lỗ hổng (candidate) từ mã nguồn với độ bao phủ cao nhưng vẫn kiểm soát được lượng cảnh báo giả (False Positive) để không làm quá tải bước phân tích AI và thực thi sandbox phía sau.

Khi đánh giá ban đầu trên 11 plugin WordPress chứa CVE thực tế (`test_wordpress/stage3_evaluation/real_cves`), hệ thống bộc lộ 2 vấn đề chính:
1. **SAST bỏ sót 2 nhóm lỗ hổng WordPress đặc thù:**
   - **Shortcode / Block Render Stored XSS (`CWE-79`):** Đã taint tham số `$atts` của `add_shortcode` / `render_callback`, nhưng chỉ coi `echo`/`print` là sink `CWE-79` nên bỏ sót các callback xuất HTML bằng `return $output;`.
   - **File upload → `unserialize` (`CWE-502`):** Báo nhầm `file_get_contents($_FILES[...]['tmp_name'])` là `CWE-22` (False Positive) và không truyền taint nội dung file sang `unserialize($in_raw)`.
2. **ML Baseline (Method-level AST n-gram) bị domain shift nặng khi chuyển từ SARD sang WordPress:**
   - Mô hình `benchmark_v1` (schema `v2`) và `php_v3_et` (schema `v3`) chấm điểm ở mức **toàn hàm (method-level)** trên mọi hàm được index.
   - Do tập huấn luyện SARD PHP gồm các hàm ngắn, mô hình bị **bias mạnh vào các hàm getter/constructor 2–5 dòng** không có sink (`getVersion`, `get_page`, `get_instance`, `clearKeyCache`, `init_textdomain`), trong khi các hàm handler WordPress dài 100–400 dòng chứa CVE thật bị loãng vector TF-IDF và rơi dưới ngưỡng.

---

## 2. Các cải tiến đã triển khai

### Bước 1 — Nâng cấp SAST cho PHP/WordPress
1. **HTML-returning Entrypoint Sink (`CWE-79`):**
   - Tệp: `module_static/languages/php/taint.py`, `module_static/languages/taint.py`.
   - Đánh dấu callback của `add_shortcode()` và `register_block_type(..., ['render_callback' => ...])` là HTML-returning entrypoint.
   - Khi lệnh `return` ở cấp entrypoint trả về giá trị mang taint chưa qua sanitizer `CWE-79` (`esc_html`, `esc_attr`, `wp_kses`, `wp_kses_post`...), engine phát candidate `CWE-79`.
2. **Truy taint nội dung file tải lên (`$_FILES[...]['tmp_name']` → `CWE-502`):**
   - Tệp: `module_static/languages/php/taint.py`.
   - Trong `evaluate_call()`, khi `file_get_contents()` / `file()` đọc từ `$_FILES[...]['tmp_name']`: không phát FP `CWE-22` (vì `tmp_name` là đường dẫn tạm do PHP tạo), mà trả về giá trị mang taint nội dung người dùng để tiếp tục truy vết tới `unserialize()` (`CWE-502`), `eval()`, SQL hoặc XSS.
   - Các lệnh khác (như `readfile($_FILES[...]['tmp_name'])` hay `file_get_contents($_GET['p'])`) vẫn giữ nguyên hành vi kiểm tra `CWE-22`.

### Bước 2 — Nâng cấp ML Baseline theo hướng *VulEye* (Sink-driven Code Slicing + `ast-node-ngram-v4`)
Lấy cảm hứng từ kỹ thuật **PDG/SDG Backward Slicing** trong *VulEye (Applied Sciences 2023)* nhưng giữ nguyên kiến trúc **AST n-gram + Machine Learning cổ điển (ExtraTrees + TF-IDF)** phù hợp phạm vi Giai đoạn 1:
1. **Bộ cắt lát ngược theo sink (`module_static/ml/slicer.py`):**
   - Xác định các câu lệnh chứa sink nhạy cảm động (không phải hằng số thuần): `echo`, `print`, `include`/`require`, `eval`, backtick, lời gọi SQL/OSCI/File/Deserialization/SSRF/LDAP/XML, và `return` HTML động.
   - Từ mỗi sink, thực hiện **backward closure (tối đa 4 bước, giới hạn 24 câu lệnh)** thu thập các câu lệnh gán có phụ thuộc dữ liệu (data dependence) và các điều kiện `if`/`switch`/`foreach` bao bọc (control dependence).
   - **Hàm không chứa sink động (như getter/constructor/hook register)** tạo ra 0 slice và được bỏ qua hoàn toàn.
2. **Schema đặc trưng `ast-node-ngram-v4` (`module_static/ml/features/ast_ngrams.py`):**
   - Kết hợp AST node-type 1–3 grams, token API/superglobal (`src:$_GET`, `call:*`, `mcall:*`, `stmt:*`, `cast:*`) với các đặc trưng ngữ cảnh theo *VulEye*: ngữ cảnh dấu nháy (`ctx:double_quote_interp`, `ctx:single_quote_concat`), literal HTML (`ctx:html_literal`), và cân bằng nguồn–lọc (`ctx:has_source`, `ctx:has_sanitizer`, `ctx:no_sanitizer`).
3. **Tích hợp Inference theo slice (`module_static/ml/predictor.py`, `module_static/cli.py`, `module_static/languages/php/plugin.py`):**
   - Khi nạp model `ast-node-ngram-v4`, `predict_project()` trích xuất slice quanh sink, chọn slice có xác suất cao nhất trong hàm, neo candidate tại **đúng dòng sink** kèm `evidence` chứa biểu thức sink.
   - Cập nhật `--php-model` mặc định thành `php_v4_slice_et`.
4. **Huấn luyện & kiểm thử tự động:**
   - Script huấn luyện: `training/php/train_v4_sliced_models.py` (tạo model `models/php/php_v4_slice_et/` và báo cáo `reports/module1_ml/php_v4_sliced_training_comparison.json`).
   - Bộ unit test: bổ sung 3 test mới trong `tests/module1/test_php_specs_and_patterns.py`; toàn bộ **81/81 test trong `tests/module1/` đều pass**.

---

## 3. Kết quả đánh giá trên tập chuẩn SARD PHP (41,700 mẫu sạch sau khử trùng)

| Mô hình | Schema | Split A (`test_case_id`) Precision | Split A Recall | Split A F1 | Split A PR-AUC | Split B (`template_group`) F1 | Split B PR-AUC |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `php_v3_et` (Method-level) | `ast-node-ngram-v3` | 0.7121 | 0.8226 | 0.7633 | 0.8188 | — | — |
| `php_v4_slice_et` (Sink-sliced) | `ast-node-ngram-v4` | 0.6806 | **0.8640** | 0.7614 | **0.8420** | 0.5525 | 0.5181 |

- Trên Split A, **`php_v4_slice_et` tăng PR-AUC từ 0.8188 lên 0.8420 (+2.32%)** và **tăng Recall từ 82.26% lên 86.40% (+4.14%)**.

---

## 4. Kết quả so sánh 3 thế hệ trên toàn bộ 11 plugin WordPress (`real_cves`)

Cấu hình chạy: `main.py m1 scan` (mặc định `--max-ml-candidates 100`).

| Plugin | SAST (Cũ → Mới) | ML `benchmark_v1` (xuất / gốc) | ML `php_v3_et` (xuất / gốc) | ML `php_v4_slice_et` (xuất / gốc) | Tổng cuối (SAST + ML v4) |
| --- | :---: | :---: | :---: | :---: | ---: |
| `all-in-one-wp-security-and-firewall` | 15 → **16** | 100 / 1,134 | 100 / 336 | **100 / 155** | **116** |
| `codecolorer` | 4 → **4** | 100 / 114 | 18 / 18 | **11 / 11** | **15** |
| `collapsing-categories` | 2 → **3** | 11 / 11 | 3 / 3 | **2 / 2** | **5** |
| `cryptx` | 7 → **9** | 100 / 143 | 55 / 55 | **10 / 10** | **19** |
| `easy-wp-smtp` | 1 → **2** | 34 / 34 | 11 / 11 | **5 / 5** | **7** |
| `list-category-posts` | 0 → **0** | 100 / 109 | 31 / 31 | **10 / 10** | **10** |
| `shariff` | 0 → **1** | 100 / 145 | 40 / 40 | **59 / 59** | **60** |
| `simple-download-monitor` | 20 → **38** | 100 / 334 | 100 / 115 | **48 / 48** | **86** |
| `vikappointments` | 39 → **39** | 100 / 4,089 | 100 / 1,201 | **100 / 331** | **139** |
| `woo-product-filter` | 1 → **2** | 100 / 714 | 100 / 197 | **29 / 29** | **31** |
| `wp-extended-search` | 1 → **2** | 77 / 77 | 22 / 22 | **22 / 22** | **24** |
| **Tổng cộng (11 plugin)** | **90 → 116** | **922 / 6,904** | **580 / 2,029** | **396 / 682** | **512** |

### Các chỉ số nổi bật
- **Giảm nhiễu ML vượt trội:** Tổng ML gốc trước cap giảm từ **6,904 (`benchmark_v1`) → 2,029 (`php_v3_et`) → 682 (`php_v4_slice_et`)**, tức **giảm 90.1% so với `benchmark_v1`** và **giảm 66.4% so với `php_v3_et`**.
- **Số plugin bị chạm ngưỡng cap 100:** Giảm từ **8/11** (`benchmark_v1`) → **4/11** (`php_v3_et`) → chỉ còn **2/11** (`php_v4_slice_et`).

---

## 5. Đối chiếu chất lượng phát hiện CVE/CWE thật trên 7 plugin nhỏ (< 63 candidate ban đầu)

| Plugin | CWE / CVE thật | SAST sau Bước 1 | ML `php_v4_slice_et` sau Bước 2 |
| --- | --- | --- | --- |
| `collapsing-categories` | CWE-89 (CVE-2024-12025), CWE-79 | **Trúng 100%** (`collapscatlist.php:495, 554` + `render_callback:119`) | Giảm xuống còn 2 candidate (0 getter ngắn) |
| `easy-wp-smtp` | CWE-502 (CVE-2022-3334) | **Khử FP CWE-22**, bắt trúng **2× CWE-502** (`easy-wp-smtp.php:370, 386`) | Giảm 11 → 5 và **bắt trúng hàm `EasyWPSMTP.admin_init`** |
| `codecolorer` | CWE-22, CWE-862, CWE-79, CWE-400 | **Trúng 4/4 pattern** | Giảm 18 → 11 và **bắt trúng `CodeColorer.performHighlightGeshi`** |
| `wp-extended-search` | CWE-79 (CVE-2022-4649), CWE-22 | **Bắt trúng cả CWE-79** (`register_search_form_shortcode:91`) & CWE-22 (`:122`) | 22 candidate (chủ yếu `echo` biến option trong admin UI) |
| `list-category-posts` | CWE-79 (CVE-2026-32419) | Miss (0) do taint qua OOP field `$this->params` | Giảm 31 → 10 và **bắt trúng nhóm hàm render `CatListDisplayer` (`create_output`, `open_outer_tag`, `open_inner_tag`, `content_getter`)** |
| `shariff` | CWE-79 (`timestamp` shortcode) | **Bắt trúng CWE-79** (`shariff3uu_render:1559`) | 59 candidate (phần lớn là `echo esc_html__(...)` trong `admin-menu.php`) |
| `cryptx` | CWE-116 / CWE-79 (CVE-2026-151679), CWE-74, CWE-400 | **Trúng 9/9** (thêm `cryptXShortcode:796` và `Block.render:178`) | Giảm 55 → 10 (**-82%**) và **bắt trúng đúng `addClassToAnchor`, `addIdToAnchor`, `rewriteOpeningAnchorTag`** |

---

## 6. Hạn chế còn tồn tại & Hướng phát triển cho Giai đoạn 2 (Luận văn Tốt nghiệp)
1. **Các câu lệnh `echo esc_html(...)` / `echo esc_html__(...)` trong WordPress vẫn bị ML chấm điểm cao** (ví dụ ở `shariff` tăng từ 40 → 59 do có nhiều hàm admin render chỉ chứa `echo esc_html__(...)`). Nguyên nhân: tập huấn luyện SARD PHP **không chứa các hàm escape đặc trưng WordPress** (`esc_html`, `esc_html__`, `esc_attr`, `wp_kses`), nên mô hình học từ SARD không biết `esc_html__` là safe.
   - *Hướng giải quyết Giai đoạn 2:* Bổ sung **hard-negative mining** từ các hàm benign WordPress thật vào tập train (hoặc lọc các slice chỉ chứa `echo esc_html__(...)` với chuỗi hằng).
2. **Taint liên thủ tục qua thuộc tính đối tượng OOP (`$this->params`)** chưa được theo dõi đầy đủ (như trường hợp `list-category-posts`: `new CatListDisplayer($atts)` → `$displayer->display()`).
   - *Hướng giải quyết Giai đoạn 2:* Kết hợp **Module 2 (AI Agent)** để phân tích các candidate ML từ `CatListDisplayer`, đồng thời mở rộng phân tích field-sensitive OOP hoặc áp dụng **GNN trên SDG (VulEye)** và **Selective Safe Constraints (RecurScan)** để phát hiện lỗ hổng vượt ngoài tập luật cố định.
