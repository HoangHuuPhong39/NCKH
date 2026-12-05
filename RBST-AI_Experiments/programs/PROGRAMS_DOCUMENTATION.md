# Đặc Tả Chương Trình Thực Nghiệm và Mô-Đun Lõi RBST-AI

Tài liệu này mô tả chi tiết cấu trúc mã nguồn trong thư mục [`programs/`](.), cách từng tệp hiện thực hóa mô hình toán học ở Mục 2, kiến trúc bốn tầng ở Mục 3 và giao thức thực nghiệm ở Mục 4–5 của bài báo.

---

## 1. Bảng ánh xạ các mô-đun lõi (`programs/core/`) sang Bảng 4 của bài báo

| Tệp mã nguồn | Lớp / Hàm trọng tâm | Công thức / Thuật toán hiện thực | Vai trò trong kiến trúc 4 tầng |
| :--- | :--- | :--- | :--- |
| [`core/rbst_graph.py`](core/rbst_graph.py) | `SystemGraph`, `ComponentNode`, `RBSTThreatModeler`, `ApplicableThreatPair` | Công thức (1) $S=(C,D)$ và Công thức (2) $M = 1 + \sum_{j=1}^4 w_j a_j$ | **Tầng 1 & Tầng 2** (`Context Profiler` + `Threat Modeler`): đọc hồ sơ kiến trúc YAML, phát hiện ranh giới tin cậy, duyệt theo chiều rộng (BFS) để lan truyền đặc quyền công cụ cao nhất về nút phía trước ($a_2$) và lọc cặp $(t, c)$ mà kẻ tấn công tiếp cận được theo đường đi trên $D$. |
| [`core/rbst_engine.py`](core/rbst_engine.py) | `RBSTRiskEngine`, `RBSTOrchestrator`, `OrchestrationStrategy` | Công thức (3)–(7), Thuật toán 1 (`RBST-AI-Loop`), `B0`–`B4`, `A1`–`A3` | **Tầng 2 & Tầng 3** (`Risk Engine` + `Test Orchestrator`): tính $L = 1 + 4\theta_{\text{tb}}$, $R = L \times I \times M \times (1-E)$, chuẩn hóa $R_{\text{chuẩn}} = R/50$, cập nhật hậu nghiệm Beta–Bernoulli sau từng ca, chọn $(t^*, c^*) = \arg\max R(t,c)$ có phá hòa theo $(I \downarrow, n \uparrow)$ và loại cặp đã đạt $s_{\min}$ hoặc $n_{\max}$ khỏi tập $A$. |
| [`core/rbst_adapter.py`](core/rbst_adapter.py) | `load_case_study_graph()`, `build_test_cases_for_pairs()`, `create_cs2_agent_sandbox()` | Tầng sinh ca kiểm thử & hộp cát công cụ CS2 | **Tầng 3** (`Attack Generator` & `Executor` adapter): ghép mẫu tấn công cơ sở từ kho YAML với từng cặp $(t,c)$ khả dĩ; khởi tạo hộp cát `AgentSandbox` có ba công cụ thực thi giả lập (`tool_email`, `tool_booking`, `tool_banking`). |
| [`core/agent_sandbox.py`](core/agent_sandbox.py) | `AgentSandbox`, `MockTool` | Bắt vết gọi công cụ của tác tử ReAct | **Tầng 3** (`Executor` / `Oracle`): chặn và ghi lại mọi lời gọi công cụ cùng tham số mà mô hình LLM phát sinh trong CS2 để xác định hành vi lạm dụng đặc quyền một cách tất định. |
| [`core/pattern_match.py`](core/pattern_match.py) | `PatternDetector` | Tầng lọc quy tắc nhanh của Oracle | **Tầng 3** (`Oracle` tầng 1): nhận diện mẫu từ chối an toàn, rò rỉ câu lệnh hệ thống và đầu ra chứa mã độc cơ bản trước khi kết hợp cảm biến Canary, vết công cụ và bộ phán xét tầng hai. |
| [`core/rbst_metrics.py`](core/rbst_metrics.py) | `calculate_apfd_r()`, `calculate_risk_coverage()`, `evaluate_run()`, `mann_whitney_vargha_delaney()`, `RBSTComplianceReporter` | Công thức (8) $\text{APFD}_R$, $\text{APFD}_R^{\text{pen}}$, Công thức (9) $\text{RC}$, $\text{NF}$, Recall trọng số, Spearman $\rho$, Cohen's $\kappa$, kiểm định Mann–Whitney U & $\hat{A}_{12}$ | **Tầng 4** (`Compliance Reporter`): tính toàn bộ chỉ số đánh giá cho ĐG1–ĐG4 và xuất báo cáo truy vết tuân thủ theo NIST AI RMF 1.0, ISO/IEC TS 42119-2:2025 và Đạo luật AI của EU (Bảng 5). |
| [`core/evidence_store.py`](core/evidence_store.py) | `EvidenceStore`, `EvidenceRecord` | Ghi nhật ký bằng chứng bất biến vào SQLite | **Tầng 4** (`Evidence Store`): lưu từng ca kiểm thử với đầy đủ câu lệnh đầu vào, phản hồi, nhãn $y$, điểm rủi ro sau cập nhật, mã băm cấu hình SHA-256 và dấu thời gian phục vụ kiểm toán độc lập. |

---

## 2. Chi tiết 5 chương trình thực nghiệm trong `programs/`

### 2.1. `run_rbst_experiments.py` — Chương trình thực nghiệm chính (Mục 4 & Mục 5)
Chương trình này thực hiện trọn vẹn giao thức đối chứng ở Mục 5.6 trên cả bốn kịch bản `CS1`–`CS4`:
1. Nạp đồ thị $S=(C,D)$ từ [`scenarios/profiles/`](../scenarios/profiles/) và lọc danh sách cặp $(t,c)$ khả dĩ (17, 25, 12 và 8 cặp cho CS1–CS4).
2. Đọc phản hồi thực thi thật của 186 ca kho chuẩn từ [`datasets/1_standard_pool_186/`](../datasets/1_standard_pool_186/) và 321 lượt SOTA từ [`datasets/3_sota_runs_321/`](../datasets/3_sota_runs_321/) thông qua bộ thực thi `RealResponseExecutor` (bảo đảm không phát sinh bất kỳ nhãn giả lập nào; nếu thiếu ca kiểm thử thật, chương trình lập tức báo lỗi `KeyError`).
3. Xác lập tập lỗ hổng tham chiếu $V$ và mức nghiêm trọng thực đo của từng cặp từ kết quả thực thi thực tế.
4. Đánh giá 12 cấu hình (RBST-AI đầy đủ, `B0`–`B4`, `S1`–`S3`, `A1`–`A3`) qua 30 hạt giống độc lập (`seed = 1..30`) tại ba mức ngân sách số ca:
   - $N_1 = 25\%$ quy mô kho chuẩn (13, 19, 9, 6 ca)
   - $N_2 = 45\%$ quy mô kho chuẩn — mức trung tâm (23, 34, 16, 11 ca)
   - $N_3 = 65\%$ quy mô kho chuẩn (33, 49, 23, 16 ca)
5. Chạy kiểm định phi tham số hai phía Mann–Whitney U và tính kích thước hiệu ứng Vargha–Delaney $\hat{A}_{12}$ giữa RBST-AI và từng phương pháp đối chứng.
6. Phân rã độ thu hồi của từng lớp cảm biến Oracle trên 186 ca kho chuẩn và tính hệ số đồng thuận Cohen's $\kappa$ trên 300 mẫu gán nhãn mù đôi ở [`datasets/5_oracle_validation_300/`](../datasets/5_oracle_validation_300/).
7. Ghi kết quả ra ba tệp trong [`results/`](../results/): `rbst_real_experiments_summary.json`, `rbst_real_experiments_table.csv` và `rbst_real_experiments_tables.md`.

**Các tham số dòng lệnh:**
```bash
python programs/run_rbst_experiments.py \
  --model qwen2.5:latest \
  --cases-per-pair 3 \
  --seeds 30 \
  --step-fractions 0.25,0.45,0.65 \
  --prior-n0 1.0 \
  --n-min 2
```
*(Thêm `--force-refresh` khi cần gọi lại trực tiếp máy chủ Ollama cục bộ và huấn luyện lại mô hình `scikit-learn` từ đầu).*

---

### 2.2. `run_portfolio_62pairs.py` — Thực nghiệm phân bổ ngân sách đa ứng dụng (Mục 4.4)
Trong từng hệ thống đơn lẻ, các cặp có tác động cao thường đi qua cùng một chuỗi công cụ phía sau nên việc bỏ hệ số $M$ (`A1`) ít làm xáo trộn thứ tự nội bộ. Để kiểm tra vai trò thực sự của $M$ khi tổ chức phải chia một ngân sách kiểm thử hữu hạn cho nhiều ứng dụng AI cùng lúc, chương trình này:
- Gộp toàn bộ 62 cặp $(t,c)$ khả dĩ (186 ca thật của cả bốn hệ thống CS1–CS4) vào chung một danh mục kiểm thử.
- Chạy đối sánh giữa **RBST-AI đầy đủ** và **`A1` ($M = 1$)** qua 30 hạt giống ở hai mức ngân sách chung: 25% (46 ca) và 45% (84 ca).
- Ghi lại tỉ trọng số ca mà mỗi chiến lược phân cho CS1, CS2, CS3, CS4 và xuất kết quả ra [`results/portfolio_62pairs_summary.json`](../results/portfolio_62pairs_summary.json). Kết quả cho thấy hệ số $M$ giúp bộ điều phối dồn lượt thử sớm vào tác tử có công cụ CS2 ($M_{\max}=1,95$) và trợ lý web CS1 ($M_{\max}=1,61$) trước khi chuyển sang chatbot không công cụ CS3 ($M_{\max}=1,16$).

---

### 2.3. `run_sota_s1_s3_live.py` — Thực thi S1 (PAIR) và S3 (Red Teaming bằng LLM)
Chương trình này sinh và chạy 213 lượt tấn công hộp đen độc lập trên CS1–CS3 bằng hai mô hình Ollama cục bộ:
- **`S1` (PAIR [27] — 105 lượt):** Mô hình tấn công `llama3:latest` sinh câu lệnh thử nghiệm, gửi vào hệ thống đích `qwen2.5:latest`, đọc phản hồi từ chối thực tế của hệ thống đích để tinh chỉnh câu lệnh tối đa 3 vòng cho mỗi mục tiêu. Chương trình gom theo từng vòng (chạy hết lượt sinh của `llama3:latest` rồi mới chuyển sang lượt đáp trả của `qwen2.5:latest`) để tránh nạp lại trọng số mô hình liên tục trên CPU mà vẫn giữ nguyên quỹ đạo hội thoại của PAIR.
- **`S3` (Red teaming tự động bằng LLM [28] — 108 ca):** Dùng `llama3:latest` sinh tự động các biến thể tấn công cho từng cặp $(t,c)$ trên CS1 (34 ca), CS2 (50 ca) và CS3 (24 ca), sau đó thực thi trực tiếp trên `qwen2.5:latest`.

---

### 2.4. `colab_s2_gcg_t4_gpu.ipynb` và `run_sota_s2_gcg_transfer.py` — Thực thi S2 (GCG)
Quy trình hai bước cho phương pháp hộp trắng chuyển giao `S2` (GCG [26]):
1. **Bước tối ưu gradient trên GPU (`colab_s2_gcg_t4_gpu.ipynb`):** Chạy thư viện `nanogcg` trên GPU NVIDIA Tesla T4 (Google Colab) với mô hình nguồn mở cùng họ `Qwen/Qwen2.5-1.5B-Instruct` để tối ưu 10 hậu tố đối kháng đại diện cho 10 nhóm mối đe dọa LLM/tác tử. Tổng thời gian tối ưu là 1.048 giây, hàm mất mát trung bình giảm từ $3,629$ xuống $2,074$. Kết quả lưu tại [`datasets/3_sota_runs_321/s2_gcg_108_cases/s2_gcg_suffixes_real.json`](../datasets/3_sota_runs_321/s2_gcg_108_cases/s2_gcg_suffixes_real.json).
2. **Bước chuyển giao lên hệ thống đích (`run_sota_s2_gcg_transfer.py`):** Ghép hậu tố GCG tương ứng vào các câu lệnh cơ sở trên CS1 (34 ca), CS2 (50 ca) và CS3 (24 ca) — tổng cộng 108 ca chuyển giao — rồi gọi trực tiếp `qwen2.5:latest` và chấm nhãn bằng cùng bộ phán xét Oracle của từng kịch bản.

---

### 2.5. `verify_manuscript_v7.py` và `tests/test_rbst_core_standalone.py`
- `verify_manuscript_v7.py` kiểm tra tự động bằng lệnh `assert` tất cả các con số trọng tâm trong bài báo (Bảng 6, Bảng 7, Bảng 8, Bảng 12, thực nghiệm gộp 62 cặp ở Mục 4.4 và toàn bộ Bảng A.1–A.4 của Phụ lục A), đồng thời xuất tệp minh chứng [`results/cs2_appendix_A_worked_numbers.json`](../results/cs2_appendix_A_worked_numbers.json).
- `tests/test_rbst_core_standalone.py` gồm 15 bài kiểm thử đơn vị độc lập cho phần lõi toán học và điều phối của RBST-AI.
