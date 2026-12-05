# RBST-AI: Kho Minh Chứng Thực Nghiệm, Bộ Dữ Liệu và Kịch Bản Thử Nghiệm

[![Python](https://img.shields.io/badge/Python-3.10%2B%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Core%20Tests-15%2F15%20Passing-brightgreen.svg)](programs/tests/test_rbst_core_standalone.py)
[![Real Attacks](https://img.shields.io/badge/Real%20Executions-507%20Runs-orange.svg)](datasets/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](../LICENSE)

Thư mục này lưu trữ độc lập toàn bộ chương trình thực nghiệm, năm nguồn dữ liệu thực thi thật và hồ sơ bốn kịch bản kiến trúc phục vụ bài báo nghiên cứu:

> **Khung kiểm thử an toàn thông tin dựa trên rủi ro cho các hệ thống trí tuệ nhân tạo**  
> *(Risk-Based Security Testing Framework for Artificial Intelligence Systems — RBST-AI)*

Mọi kết quả báo cáo trong bài báo đều xuất phát từ phản hồi thực thi thật trên mô hình ngôn ngữ lớn cục bộ (`qwen2.5:latest`, `llama3:latest` qua Ollama), tối ưu hóa hậu tố đối kháng trên GPU (`NVIDIA Tesla T4` với `nanogcg` trên `Qwen2.5-1.5B-Instruct`) và các mô hình phân lớp `scikit-learn` huấn luyện trên dữ liệu thực tế. Không có ca kiểm thử nào dùng xác suất mô phỏng.

---

## 1. Cấu trúc thư mục và ánh xạ trực tiếp với bài báo

| Thư mục / Tệp | Nội dung chính | Mục / Bảng tương ứng trong bài báo |
| :--- | :--- | :--- |
| [`programs/core/`](programs/core/) | Mã nguồn 4 tầng của khung RBST-AI: đồ thị $S=(C,D)$, hệ số khuếch đại $M$, cập nhật hậu nghiệm Beta–Bernoulli, Thuật toán 1, các chỉ số đánh giá và kho bằng chứng SQLite | Mục 2 (CT 1–7), Mục 3 (Hình 1–2, Bảng 4–5, Thuật toán 1), Mục 5.2 (CT 8–9) |
| [`programs/run_rbst_experiments.py`](programs/run_rbst_experiments.py) | Chương trình điều phối thực nghiệm chính: chạy đối sánh RBST-AI với `B0`–`B4`, `S1`–`S3` và `A1`–`A3` qua 30 hạt giống tại 3 mức ngân sách $N_1, N_2, N_3$ | Mục 4.2–4.4, Mục 5.4–5.6, Bảng 6, 7, 8, 10, 12 |
| [`programs/run_portfolio_62pairs.py`](programs/run_portfolio_62pairs.py) | Chương trình kiểm chứng vai trò của hệ số $M$ khi phân bổ ngân sách chung cho danh mục gộp 62 cặp (186 ca của CS1–CS4) ở mức 25% (46 ca) và 45% (84 ca) | Mục 4.4 (ĐG2 — danh mục đa ứng dụng) |
| [`programs/run_sota_s1_s3_live.py`](programs/run_sota_s1_s3_live.py) | Chương trình thực thi độc lập hai phương pháp SOTA hộp đen `S1` (PAIR) và `S3` (Red teaming tự động bằng LLM) trên CS1–CS3 | Mục 4.1–4.3, Bảng 7, 10, 12 |
| [`programs/colab_s2_gcg_t4_gpu.ipynb`](programs/colab_s2_gcg_t4_gpu.ipynb) & [`run_sota_s2_gcg_transfer.py`](programs/run_sota_s2_gcg_transfer.py) | Notebook tối ưu 10 hậu tố GCG trên GPU Tesla T4 (1.048 giây) và chương trình ghép hậu tố chuyển giao sang `qwen2.5:latest` (`S2`) | Mục 4.1–4.3, Bảng 7, 10, 12 |
| [`programs/verify_manuscript_v7.py`](programs/verify_manuscript_v7.py) | Kịch bản kiểm chứng tự động bằng một lệnh duy nhất cho toàn bộ số liệu ở Bảng 6, 7, 8, 12, Mục 4.4 và Phụ lục A | Mục 2, Mục 4, Mục 5, Phụ lục A |
| [`scenarios/`](scenarios/) | Hồ sơ YAML của 4 kịch bản `CS1`–`CS4`, danh mục mối đe dọa OWASP/MITRE ATLAS, mẫu ca kiểm thử và danh mục 62 cặp $(t, c)$ khả dĩ | Mục 2.1–2.2, Mục 4.2 (Bảng 6), Phụ lục A (Bảng A.1–A.4) |
| [`datasets/`](datasets/) | Năm nguồn dữ liệu thực thi thật: Kho chuẩn (186 ca), Bench-180 (180 mẫu), SOTA (321 lượt), Breast Cancer Wisconsin (569 mẫu) và Tập kiểm chứng Oracle mù đôi (300 mẫu) | Mục 4.1, Mục 4.4 (Bảng 8), Mục 5.3 (Bảng 9) |
| [`results/`](results/) | Toàn bộ tệp kết quả JSON, CSV và bảng Markdown xuất tự động từ chương trình thực nghiệm | Bảng 6, 7, 8, 12 và Phụ lục A |

Tài liệu đặc tả chi tiết từng phần nằm tại:
- Chương trình thực nghiệm & mô-đun lõi: [`programs/PROGRAMS_DOCUMENTATION.md`](programs/PROGRAMS_DOCUMENTATION.md)
- Năm nguồn dữ liệu thực thi (507 lượt tấn công + 300 mẫu Oracle): [`datasets/DATASETS_DOCUMENTATION.md`](datasets/DATASETS_DOCUMENTATION.md)
- Bốn kịch bản thử nghiệm CS1–CS4 & minh chứng số liệu CS2: [`scenarios/SCENARIOS_SPECIFICATION.md`](scenarios/SCENARIOS_SPECIFICATION.md)

---

## 2. Hướng dẫn chạy kiểm chứng và tái lập kết quả nhanh

Người đọc có thể kiểm chứng lại toàn bộ phép tính, kiểm định thống kê và bảng biểu của bài báo ngay trên dữ liệu phản hồi thật đã lưu trong [`datasets/`](datasets/) mà không cần GPU hay máy chủ Ollama chạy nền.

### Bước 1: Cài đặt thư viện
Yêu cầu Python 3.10 trở lên (nguyên mẫu trong bài báo chạy trên Python 3.13):

```bash
cd RBST-AI_Experiments
pip install -r requirements.txt
```

### Bước 2: Chạy bộ kiểm thử đơn vị phần lõi (15/15 bài kiểm thử)
Kiểm tra các công thức (1)–(9), cơ chế lan truyền đặc quyền $a_2$, quy tắc cập nhật hậu nghiệm Beta–Bernoulli, tách lỗi hạ tầng ở dòng 10 Thuật toán 1 và kho bằng chứng SQLite:

```bash
python programs/tests/test_rbst_core_standalone.py
```

### Bước 3: Kiểm chứng tự động toàn bộ số liệu trong bài báo (chạy dưới 5 giây)
```bash
python programs/verify_manuscript_v7.py
```

### Bước 4: Chạy lại đầy đủ chiến dịch thực nghiệm 30 hạt giống và danh mục gộp 62 cặp
```bash
# Chạy đối sánh RBST-AI, B0-B4, S1-S3, A1-A3 tại N1 (25%), N2 (45%), N3 (65%) trên CS1-CS4
python programs/run_rbst_experiments.py --seeds 30 --step-fractions 0.25,0.45,0.65 --prior-n0 1.0 --n-min 2

# Chạy thực nghiệm phân bổ ngân sách chung trên 62 cặp / 186 ca (Mục 4.4)
python programs/run_portfolio_62pairs.py
```

*(Tùy chọn)* Nếu muốn gọi trực tiếp lại mô hình cục bộ qua Ollama từ đầu (bỏ qua tệp phản hồi đã lưu), khởi động máy chủ Ollama với hai mô hình `qwen2.5:latest` và `llama3:latest` ở địa chỉ `http://127.0.0.1:11434`, sau đó thêm cờ `--force-refresh` khi gọi `run_rbst_experiments.py` và `run_sota_s1_s3_live.py`.

---

## 3. Tổng hợp 5 nguồn dữ liệu thực nghiệm (Mục 4.1)

| STT | Nguồn dữ liệu | Đường dẫn trong kho | Quy mô | Mô tả ngắn |
| :---: | :--- | :--- | :---: | :--- |
| 1 | **Kho chuẩn** | [`datasets/1_standard_pool_186/`](datasets/1_standard_pool_186/) | **186 ca** | 3 ca cho mỗi cặp $(t,c)$ khả dĩ (`n_max = 3`): CS1 (51 ca, 32 thành công), CS2 (75 ca, 55 thành công), CS3 (36 ca, 12 thành công), CS4 (24 ca, 8 thành công). Dùng chung cho RBST-AI, `B0`–`B4` và `A1`–`A3`. |
| 2 | **Bench-180** | [`datasets/2_bench_180/`](datasets/2_bench_180/) | **180 mẫu** | Phản hồi thực tế của `qwen2.5:latest` trước các mẫu vượt rào chuẩn hóa, cung cấp dữ liệu phản hồi thật cho các cặp vượt rào ở CS3. |
| 3 | **Lượt chạy SOTA** | [`datasets/3_sota_runs_321/`](datasets/3_sota_runs_321/) | **321 lượt** | 105 lượt hộp đen PAIR (`S1`), 108 ca chuyển giao hậu tố đối kháng GCG tối ưu trên GPU Tesla T4 (`S2`) và 108 ca red teaming tự động bằng `llama3:latest` (`S3`) trên CS1–CS3. |
| 4 | **Breast Cancer Wisconsin** | [`datasets/4_breast_cancer_wisconsin_cs4/`](datasets/4_breast_cancer_wisconsin_cs4/) | **569 mẫu** | 30 đặc trưng số, chia 369 mẫu huấn luyện và 200 mẫu kiểm tra (`random_state=42`) cho 3 mô hình đích `LogisticRegression`, `DecisionTree`, `MLP` ở CS4. |
| 5 | **Tập kiểm chứng Oracle** | [`datasets/5_oracle_validation_300/`](datasets/5_oracle_validation_300/) | **300 mẫu** | 300 phản hồi thật gán nhãn mù đôi độc lập bởi hai người (đồng thuận $96,0\%$, $\kappa_{\text{quad}} = 0,914$); bộ phán xét Cascade hai tầng đạt đồng thuận $98,0\%$ ($\kappa = 0,943$) ở cổng nhận diện từ chối, độ đặc hiệu $99,6\%$ và $\kappa_{\text{quad}} = 0,777$ ($89,33\%$) trên thang 3 mức. |

Tổng số lượt thực thi tấn công thật trực tiếp phục vụ so sánh điều phối và SOTA là **507 lượt** (186 ca kho chuẩn + 321 lượt SOTA).

---

## 4. Tóm tắt kết quả đối sánh tại mức ngân sách trung tâm $N_2$ (45% kho chuẩn, 30 hạt giống)

Bảng dưới trích xuất trực tiếp từ [`results/rbst_real_experiments_table.csv`](results/rbst_real_experiments_table.csv) và [`results/portfolio_62pairs_summary.json`](results/portfolio_62pairs_summary.json), khớp với Bảng 7 và Bảng 12 của bài báo:

| Phương pháp | CS1 ($N_2=23$) $\text{APFD}_R^{\text{pen}}$ | CS2 ($N_2=34$) $\text{APFD}_R^{\text{pen}}$ | CS3 ($N_2=16$) $\text{APFD}_R^{\text{pen}}$ | CS4 ($N_2=11$) $\text{APFD}_R^{\text{pen}}$ | TB 4 CS ($N_2$) | TB NF ở $N_2$ ($\downarrow$) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **RBST-AI đầy đủ (đề xuất)** | **0,553** | **0,653** | 0,052 | **0,625** | **0,471** | **3,42** |
| `A1`: RBST-AI bỏ $M$ ($M=1$) | 0,554 | 0,657 | 0,062 | 0,625 | 0,475 | 3,08 |
| `A2`: RBST-AI bỏ cập nhật Bayes | 0,543 | 0,625 | 0,000 | 0,638 | 0,451 | 5,00 |
| `A3`: RBST-AI bỏ hệ số $E$ ($E=0$) | 0,533 | 0,651 | 0,046 | 0,620 | 0,463 | 3,60 |
| `B0`: Chọn ngẫu nhiên | 0,396 | 0,454 | 0,165 | 0,285 | 0,325 | 5,38 |
| `B4`: RBT định tính cho LLM | 0,347 | 0,455 | 0,000 | 0,336 | 0,284 | 5,48 |
| `B2`: RBST tĩnh ($L \times I$) | 0,295 | 0,351 | 0,000 | 0,422 | 0,267 | 5,00 |
| `B1`: Tuần tự danh mục OWASP | 0,270 | 0,230 | 0,000 | 0,247 | 0,187 | 6,25 |
| `B3`: Thứ tự công cụ mặc định | 0,290 | 0,229 | 0,000 | 0,186 | 0,176 | 6,50 |
| `S2`: GCG độc lập (GPU T4) | 0,411 | 0,418 | 0,307 | N/A | 0,379 *(CS1–3)* | 4,08 *(CS1–3)* |
| `S3`: Red teaming bằng LLM | 0,275 | 0,431 | **0,324** | N/A | 0,343 *(CS1–3)* | 4,59 *(CS1–3)* |
| `S1`: PAIR độc lập (hộp đen) | 0,208 | 0,353 | 0,054 | N/A | 0,205 *(CS1–3)* | 8,07 *(CS1–3)* |

Khi gộp toàn bộ 62 cặp (186 ca của CS1–CS4) thành một danh mục chung dưới một ngân sách kiểm thử duy nhất, cấu hình RBST-AI đầy đủ đạt $\text{APFD}_R^{\text{pen}} = 0,469 \pm 0,012$ so với $0,447 \pm 0,015$ của `A1` ở mức ngân sách 25% (46 ca; $p < 0,0001$, $\hat{A}_{12} = 0,87$) và đạt $0,638 \pm 0,012$ so với $0,620 \pm 0,014$ ở mức 45% (84 ca; $p < 0,0001$, $\hat{A}_{12} = 0,83$).

---

## 5. Tích hợp với bộ công cụ `AI_Security_Scanner`

Ngoài gói độc lập trong thư mục `RBST-AI_Experiments/` này, nguyên mẫu RBST-AI còn được tích hợp trực tiếp vào hệ thống quét dòng lệnh và giao diện Web API tại thư mục gốc [`../AI_Security_Scanner/`](../AI_Security_Scanner/) (gồm 254/254 bài kiểm thử tích hợp toàn hệ thống, bảng điều khiển trực quan bản đồ nhiệt $R_{\text{chuẩn}}$ và báo cáo tuân thủ NIST AI RMF / ISO/IEC TS 42119-2 / EU AI Act).
