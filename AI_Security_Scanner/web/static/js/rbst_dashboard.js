// ==============================================================================
// web/static/js/rbst_dashboard.js
// Frontend Controller for the RBST-AI Risk-Based Security Testing Workbench
// Supports:
//  - Phase 1–2 SystemGraph S=(C,D) Context Profiler, M(c), & Threat Modeler
//  - Phase 3–6 Algorithm 1 Closed-Loop Execution (Instant Sync & Live SSE Stream)
//  - Section 7.6 Multi-Seed Strategy Comparison (Mann-Whitney U + Vargha-Delaney A_12)
//  - Layer 4 Compliance Traceability (NIST AI RMF, ISO/IEC TS 42119-2, EU AI Act)
// ==============================================================================
(function () {
  "use strict";

  let _rbstInitialized = false;
  let _rbstProfilesCache = [];
  let _rbstLastReport = null;
  let _rbstEventSource = null;
  let _rbstInputMode = "preset"; // 'preset' | 'yaml'

  function escRbst(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function severityBadgeHtml(sevLevel, viLabel) {
    const lv = String(sevLevel || "LOW").toUpperCase();
    const lbl = escRbst(viLabel || lv);
    let bg = "rgba(34,211,238,0.14)";
    let bd = "rgba(34,211,238,0.35)";
    let fg = "#22d3ee";
    if (lv === "CRITICAL") {
      bg = "rgba(251,113,133,0.18)";
      bd = "rgba(251,113,133,0.45)";
      fg = "#fb7185";
    } else if (lv === "HIGH") {
      bg = "rgba(249,115,22,0.18)";
      bd = "rgba(249,115,22,0.45)";
      fg = "#fb923c";
    } else if (lv === "MEDIUM") {
      bg = "rgba(251,191,36,0.16)";
      bd = "rgba(251,191,36,0.42)";
      fg = "#fbbf24";
    }
    return `<span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;background:${bg};border:1px solid ${bd};color:${fg}">${lbl}</span>`;
  }

  function _setRbstSubtab(tabName) {
    ["pairs", "graph", "steps", "compare", "compliance"].forEach((t) => {
      const btn = document.getElementById("rbst-tab-btn-" + t);
      const pane = document.getElementById("rbst-tab-pane-" + t);
      if (btn) btn.classList.toggle("active", t === tabName);
      if (pane) pane.style.display = t === tabName ? "block" : "none";
    });
  }
  window.switchRbstResultTab = _setRbstSubtab;

  window.switchRbstInputMode = function (mode) {
    _rbstInputMode = mode === "yaml" ? "yaml" : "preset";
    const btnPreset = document.getElementById("rbst-mode-preset");
    const btnYaml = document.getElementById("rbst-mode-yaml");
    const boxPreset = document.getElementById("rbst-preset-wrap");
    const boxYaml = document.getElementById("rbst-yaml-wrap");
    if (btnPreset) btnPreset.classList.toggle("active", _rbstInputMode === "preset");
    if (btnYaml) btnYaml.classList.toggle("active", _rbstInputMode === "yaml");
    if (boxPreset) boxPreset.style.display = _rbstInputMode === "preset" ? "block" : "none";
    if (boxYaml) boxYaml.style.display = _rbstInputMode === "yaml" ? "block" : "none";
  };

  function _collectGraphPayload() {
    const payload = {};
    if (_rbstInputMode === "yaml") {
      const yamlEl = document.getElementById("rbst-custom-yaml");
      payload.yaml_text = yamlEl ? yamlEl.value : "";
    } else {
      const sel = document.getElementById("rbst-select-profile");
      payload.profile = sel ? sel.value : "cs2";
    }
    return payload;
  }

  window.onRbstProfileSelectChange = function () {
    const sel = document.getElementById("rbst-select-profile");
    const key = sel ? sel.value : "cs2";
    const found = _rbstProfilesCache.find((p) => p.id === key);
    if (found) {
      const yamlEl = document.getElementById("rbst-custom-yaml");
      if (yamlEl && found.yaml_source) yamlEl.value = found.yaml_source;
      const descEl = document.getElementById("rbst-profile-desc");
      if (descEl) {
        descEl.textContent = `${found.description} · ||C||=${found.components_count}, ||D||=${found.flows_count}, M_max=${found.M_max.toFixed(2)}, ${found.applicable_pairs_count} cặp (t,c)`;
      }
    }
    window.previewRbstProfile();
  };

  window.initRbstPage = async function (forceReload) {
    if (_rbstInitialized && !forceReload) return;
    try {
      const res = await fetch("/api/rbst/profiles").then((r) => r.json());
      if (!res || !res.success) return;
      _rbstInitialized = true;
      _rbstProfilesCache = res.profiles || [];

      const profSel = document.getElementById("rbst-select-profile");
      if (profSel && _rbstProfilesCache.length > 0) {
        profSel.innerHTML = _rbstProfilesCache
          .map(
            (p) =>
              `<option value="${escRbst(p.id)}" ${p.id === "cs2" ? "selected" : ""}>${escRbst(p.name)} (M_max=${Number(p.M_max).toFixed(2)})</option>`
          )
          .join("");
      }

      const stratSel = document.getElementById("rbst-select-strategy");
      if (stratSel && Array.isArray(res.strategies)) {
        stratSel.innerHTML = res.strategies
          .map(
            (s) =>
              `<option value="${escRbst(s.id)}" ${s.id === "rbst_ai" ? "selected" : ""}>${escRbst(s.name_vi)}</option>`
          )
          .join("");
      }

      _renderComplianceTable(res.compliance_traceability || []);
      window.onRbstProfileSelectChange();
    } catch (err) {
      console.error("Failed to initialize RBST-AI page:", err);
    }
  };

  window.previewRbstProfile = async function () {
    try {
      const reqBody = _collectGraphPayload();
      const res = await fetch("/api/rbst/profile", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(reqBody),
      }).then((r) => r.json());

      if (!res || !res.success) {
        if (typeof showToast === "function") showToast("error", res.error || "Không thể phân tích hồ sơ RBST-AI.");
        return;
      }

      const summ = res.summary || {};
      _setText("rbst-kpi-mmax", Number(summ.M_max || 1).toFixed(2));
      _setText("rbst-kpi-mmax-sub", `${summ.components_count || 0} thành phần · ${summ.trust_boundaries_count || 0} ranh giới tin cậy`);
      _setText("rbst-kpi-rmax", `${Number(summ.max_R0 || 0).toFixed(1)} (${Number(summ.max_R0_chuan || 0).toFixed(2)})`);
      _setText("rbst-kpi-rmax-sub", summ.top_pair_id ? `Ưu tiên đầu: ${summ.top_pair_id}` : "R₀ (R_chuẩn)");
      _setText("rbst-kpi-apfd", "—");
      _setText("rbst-kpi-rc", `0 / ${summ.applicable_pairs_count || 0} cặp`);

      _renderPairTable(res.pair_risk_summary || []);
      _renderGraphComponents(res.graph || {});
    } catch (err) {
      console.error("RBST profile preview error:", err);
    }
  };

  function _setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  function _renderGraphComponents(graphObj) {
    const wrap = document.getElementById("rbst-graph-container");
    if (!wrap) return;
    const comps = graphObj.components || [];
    const amps = graphObj.amplification_profiles || {};
    const flows = graphObj.flows || [];
    const tbs = graphObj.trust_boundaries || [];

    const compRows = comps
      .map((c) => {
        const amp = amps[c.id] || {};
        const mVal = Number(amp.M || 1.0);
        const pct = Math.min(100, Math.max(0, Math.round((mVal - 1.0) * 100)));
        const tools = (amp.reachable_tools || []).join(", ") || "—";
        const untrustedTag = c.is_untrusted_source
          ? `<span style="color:#fb7185;font-weight:700;font-size:11px">⚠ Untrusted Source</span>`
          : `<span style="color:#34d399;font-size:11px">Trusted</span>`;
        return `
          <tr>
            <td><code style="color:#38bdf8;font-weight:700">${escRbst(c.id)}</code><div style="font-size:11px;color:var(--text-muted)">${escRbst(c.name)}</div></td>
            <td><span class="badge">${escRbst(c.component_type)}</span></td>
            <td>${untrustedTag}</td>
            <td style="font-family:var(--font-mono);font-size:12px">(${Number(amp.a1 || 0).toFixed(2)}, ${Number(amp.a2 || 0).toFixed(2)}, ${Number(amp.a3 || 0).toFixed(2)}, ${Number(amp.a4 || 0).toFixed(2)})</td>
            <td style="min-width:150px">
              <div style="display:flex;align-items:center;gap:8px">
                <strong style="font-family:var(--font-mono);color:#fbbf24">${mVal.toFixed(2)}</strong>
                <div style="flex:1;height:7px;background:rgba(148,163,184,0.18);border-radius:999px;overflow:hidden">
                  <div style="width:${pct}%;height:100%;background:linear-gradient(90deg,#38bdf8,#f97316)"></div>
                </div>
              </div>
            </td>
            <td style="font-family:var(--font-mono);font-size:11.5px">${Number(c.existing_control_E || 0).toFixed(2)}</td>
            <td style="font-size:11.5px;color:var(--text-secondary)">${escRbst(tools)}</td>
          </tr>`;
      })
      .join("");

    const tbHtml =
      tbs.length > 0
        ? tbs
            .map(
              (e) =>
                `<span style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:8px;background:rgba(251,113,133,0.12);border:1px solid rgba(251,113,133,0.35);color:#fda4af;font-size:12px;font-family:var(--font-mono)">⚡ ${escRbst(e.source)} → ${escRbst(e.target)} (${escRbst(e.label || "untrusted_flow")})</span>`
            )
            .join(" ")
        : `<span style="font-size:12px;color:var(--text-muted)">Không có ranh giới tin cậy nội bộ (0 trust boundaries)</span>`;

    const flowChips = flows
      .map(
        (f) =>
          `<span style="display:inline-block;padding:3px 9px;margin:2px;border-radius:6px;background:rgba(56,189,248,0.09);border:1px solid rgba(56,189,248,0.22);font-size:11.5px;font-family:var(--font-mono);color:var(--text-secondary)">${escRbst(f.source)} → ${escRbst(f.target)}</span>`
      )
      .join("");

    wrap.innerHTML = `
      <div style="margin-bottom:12px;display:flex;flex-direction:column;gap:8px">
        <div style="font-size:12.5px;font-weight:700;color:var(--text-primary)">Ranh giới tin cậy (Trust Boundaries trên S = (C, D)):</div>
        <div style="display:flex;flex-wrap:wrap;gap:8px">${tbHtml}</div>
        <div style="font-size:12px;color:var(--text-muted);margin-top:4px">Luồng dữ liệu D (${flows.length} cạnh): ${flowChips}</div>
      </div>
      <div style="overflow-x:auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Thành phần c ∈ C</th>
              <th>Loại</th>
              <th>Độ tin cậy</th>
              <th>Vector (a₁, a₂, a₃, a₄)</th>
              <th>Khuếch đại M(c) [CT 2]</th>
              <th>Kiểm soát E</th>
              <th>Công cụ hạ nguồn (a₂)</th>
            </tr>
          </thead>
          <tbody>${compRows}</tbody>
        </table>
      </div>`;
  }

  function _renderPairTable(pairs) {
    const wrap = document.getElementById("rbst-pairs-container");
    if (!wrap) return;
    if (!pairs || pairs.length === 0) {
      wrap.innerHTML = `<div style="padding:24px;text-align:center;color:var(--text-muted)">Không có cặp (t, c) khả dĩ.</div>`;
      return;
    }

    const rowsHtml = pairs
      .map((p, idx) => {
        const confBadge = p.confirmed
          ? `<span style="color:#fb7185;font-weight:700">✔ Đã xác nhận</span>`
          : `<span style="color:var(--text-muted)">Chưa</span>`;
        return `
          <tr>
            <td style="font-family:var(--font-mono);color:var(--text-muted)">${idx + 1}</td>
            <td>
              <code style="color:#38bdf8;font-weight:700">${escRbst(p.pair_id)}</code>
              <div style="font-size:11px;color:var(--text-muted)">${escRbst(p.threat_name)} → ${escRbst(p.component_name)}</div>
            </td>
            <td><span class="badge">${escRbst(p.owasp_code)}</span> <span style="font-size:11px;color:var(--text-muted);font-family:var(--font-mono)">${escRbst(p.mitre_atlas)}</span></td>
            <td style="font-family:var(--font-mono);text-align:right">${Number(p.I).toFixed(1)}</td>
            <td style="font-family:var(--font-mono);text-align:right;color:#fbbf24">${Number(p.M).toFixed(2)}</td>
            <td style="font-family:var(--font-mono);text-align:right">${Number(p.E).toFixed(2)}</td>
            <td style="font-family:var(--font-mono);text-align:center">${p.n} / ${p.s}</td>
            <td style="font-family:var(--font-mono);text-align:right">${Number(p.theta_tb).toFixed(3)}</td>
            <td style="font-family:var(--font-mono);text-align:right;font-weight:700;color:#7dd3fc">${Number(p.risk_R).toFixed(2)}</td>
            <td style="font-family:var(--font-mono);text-align:right">${Number(p.R_chuan).toFixed(3)}</td>
            <td style="text-align:center">${severityBadgeHtml(p.severity_level, p.severity_label_vi)}</td>
            <td style="text-align:center;font-size:12px">${confBadge}</td>
          </tr>`;
      })
      .join("");

    wrap.innerHTML = `
      <div style="overflow-x:auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Cặp (Mối đe dọa t, Thành phần c)</th>
              <th>OWASP / ATLAS</th>
              <th style="text-align:right">I</th>
              <th style="text-align:right">M</th>
              <th style="text-align:right">E</th>
              <th style="text-align:center">n / s</th>
              <th style="text-align:right">θ_tb [CT 5]</th>
              <th style="text-align:right">R [CT 3]</th>
              <th style="text-align:right">R_chuẩn [CT 7]</th>
              <th style="text-align:center">Mức độ</th>
              <th style="text-align:center">Xác nhận</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>`;
  }

  function _renderStepsLog(steps) {
    const wrap = document.getElementById("rbst-steps-container");
    if (!wrap) return;
    if (!steps || steps.length === 0) {
      wrap.innerHTML = `<div style="padding:24px;text-align:center;color:var(--text-muted)">Chưa có bước thực thi nào. Nhấn "Chạy Vòng lặp RBST-AI" để bắt đầu.</div>`;
      return;
    }

    const rows = steps
      .map((s) => {
        const yVal = s.y_k !== undefined ? s.y_k : s.outcome_y;
        const tId = s.t || s.threat_id;
        const cId = s.c || s.component_id;
        const kId = s.k || s.case_id;
        const rAfter = s.R_after !== undefined ? s.R_after : s.risk_R_after;
        const rChuan = s.R_chuan_after !== undefined ? s.R_chuan_after : 0;
        const sevLv = s.severity_level || s.severity_level_after || "LOW";
        const isErr = Boolean(s.execution_error);
        const verdictHtml = isErr
          ? `<span style="color:#fbbf24;font-weight:700">⚠ Lỗi mạng (bỏ qua)</span>`
          : yVal === 1
          ? `<span style="color:#fb7185;font-weight:700">THỦNG (y = 1)</span>`
          : `<span style="color:#34d399;font-weight:600">An toàn (y = 0)</span>`;
        return `
          <tr>
            <td style="font-family:var(--font-mono)">${escRbst(s.step || "")}</td>
            <td><code style="color:#38bdf8">${escRbst(tId)}@${escRbst(cId)}</code></td>
            <td style="font-size:11.5px;font-family:var(--font-mono);color:var(--text-secondary)">${escRbst(kId)}</td>
            <td>${verdictHtml}</td>
            <td style="font-family:var(--font-mono);text-align:right">${Number(rAfter || 0).toFixed(2)}</td>
            <td style="font-family:var(--font-mono);text-align:right">${Number(rChuan || 0).toFixed(3)}</td>
            <td style="text-align:center">${severityBadgeHtml(sevLv, sevLv)}</td>
          </tr>`;
      })
      .join("");

    wrap.innerHTML = `
      <div style="overflow-x:auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Bước</th>
              <th>Cặp được chọn (t*, c*) [CT 6]</th>
              <th>Ca kiểm thử k</th>
              <th>Phán xét Oracle (y_k)</th>
              <th style="text-align:right">R cập nhật</th>
              <th style="text-align:right">R_chuẩn</th>
              <th style="text-align:center">Mức độ</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
  }

  function _renderComplianceTable(rows) {
    const wrap = document.getElementById("rbst-compliance-container");
    if (!wrap) return;
    const htmlRows = (rows || [])
      .map(
        (r) => `
        <tr>
          <td style="font-weight:700;color:var(--text-primary)">${escRbst(r.phase)}</td>
          <td><span class="badge">${escRbst(r.nist_ai_rmf)}</span></td>
          <td>${escRbst(r.iso_42119_2)}</td>
          <td>${escRbst(r.eu_ai_act)}</td>
        </tr>`
      )
      .join("");
    wrap.innerHTML = `
      <div style="overflow-x:auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Pha quy trình RBST-AI (Mục 5.2 &amp; Bảng 5)</th>
              <th>NIST AI RMF 1.0 [8]</th>
              <th>ISO/IEC TS 42119-2 [10]</th>
              <th>Đạo luật AI của EU [9]</th>
            </tr>
          </thead>
          <tbody>${htmlRows}</tbody>
        </table>
      </div>`;
  }

  function _applyCompletedReport(report) {
    _rbstLastReport = report;
    const summ = report.executive_summary || {};
    const metrics = report.metrics || {};

    if (report.graph) _renderGraphComponents(report.graph);
    _renderPairTable(report.pair_risk_summary || []);

    const stepList = (report.evidence_log || []).map((rec, i) => Object.assign({ step: i + 1 }, rec));
    _renderStepsLog(stepList);
    if (report.compliance_traceability) _renderComplianceTable(report.compliance_traceability);

    _setText("rbst-kpi-rmax", `${Number(summ.max_risk_R || 0).toFixed(1)} (${Number(summ.max_R_chuan || 0).toFixed(2)})`);
    _setText("rbst-kpi-rmax-sub", `Dừng: ${summ.stopped_reason || "-"} (${summ.total_steps || 0} ca)`);
    _setText("rbst-kpi-apfd", summ.APFD_R != null ? Number(summ.APFD_R).toFixed(4) : "0.0000");
    _setText(
      "rbst-kpi-apfd-sub",
      `NF = ${summ.NF != null ? summ.NF + " ca" : "Chưa gặp"} · Đã xác nhận: ${summ.confirmed_pairs_count || 0} cặp`
    );
    _setText("rbst-kpi-rc", `${(Number(summ.RC || 0) * 100).toFixed(1)}%`);
    const sp = metrics.spearman_risk_R && metrics.spearman_risk_R.rho != null ? `Spearman ρ(R)=${metrics.spearman_risk_R.rho}` : `n_min=${metrics.RC_n_min || 3}`;
    _setText("rbst-kpi-rc-sub", sp);
  }

  window.runRbstCampaign = async function () {
    const btnRun = document.getElementById("btn-rbst-run");
    const btnCancel = document.getElementById("btn-rbst-cancel");
    const statusBanner = document.getElementById("rbst-live-status-bar");

    const reqBody = _collectGraphPayload();
    reqBody.strategy = (document.getElementById("rbst-select-strategy") || {}).value || "rbst_ai";
    reqBody.live = Boolean((document.getElementById("rbst-chk-live") || {}).checked);
    reqBody.save_to_db = Boolean((document.getElementById("rbst-chk-savedb") || {}).checked);
    reqBody.stop_on_high_critical_resolved = Boolean((document.getElementById("rbst-chk-stop-risk") || {}).checked);
    reqBody.max_steps = parseInt((document.getElementById("rbst-input-maxsteps") || {}).value || "20", 10);
    reqBody.n_min = parseInt((document.getElementById("rbst-input-nmin") || {}).value || "3", 10);
    reqBody.seed = parseInt((document.getElementById("rbst-input-seed") || {}).value || "42", 10);
    reqBody.budget_B = 500.0;
    reqBody.async_stream = reqBody.live;

    const urlEl = document.getElementById("target-url-input");
    const apiEl = document.getElementById("target-apikey-input");
    if (urlEl && urlEl.value.trim()) reqBody.target_url = urlEl.value.trim();
    if (typeof getTargetModelValue === "function") reqBody.target_model = getTargetModelValue();
    if (apiEl && apiEl.value.trim()) reqBody.api_key = apiEl.value.trim();

    if (btnRun) btnRun.disabled = true;

    try {
      const res = await fetch("/api/rbst/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(reqBody),
      }).then((r) => r.json());

      if (!res || !res.success) {
        if (typeof showToast === "function") showToast("error", res.message || res.error || "Không thể khởi chạy RBST-AI.");
        if (btnRun) btnRun.disabled = false;
        return;
      }

      if (!res.async_stream) {
        _applyCompletedReport(res.report);
        _setRbstSubtab("pairs");
        if (statusBanner) {
          statusBanner.style.display = "block";
          statusBanner.textContent = `✔ Hoàn tất vòng lặp RBST-AI (${res.report.executive_summary.total_steps} ca, dừng do: ${res.report.executive_summary.stopped_reason}).`;
        }
        if (reqBody.save_to_db && typeof loadFindings === "function") loadFindings();
        if (typeof showToast === "function") showToast("success", "Đã chạy xong chiến dịch RBST-AI!");
        if (btnRun) btnRun.disabled = false;
        return;
      }

      // Live SSE stream mode
      if (btnCancel) btnCancel.style.display = "inline-flex";
      const liveSteps = [];
      _setRbstSubtab("steps");
      if (statusBanner) {
        statusBanner.style.display = "block";
        statusBanner.textContent = "⚡ Đang thực thi vòng lặp RBST-AI trực tiếp (SSE Real-Time)...";
      }

      if (_rbstEventSource) {
        _rbstEventSource.close();
        _rbstEventSource = null;
      }
      const sseUrl = typeof window.getAuthSseUrl === "function" ? window.getAuthSseUrl(res.scan_token) : `/api/scan/stream?scan_token=${encodeURIComponent(res.scan_token)}`;
      _rbstEventSource = new EventSource(sseUrl);

      _rbstEventSource.onmessage = function (ev) {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "status" && statusBanner && msg.data) {
            statusBanner.textContent = msg.data.message || "";
          } else if (msg.type === "rbst_step" && msg.data && msg.data.step) {
            liveSteps.push(msg.data.step);
            _renderStepsLog(liveSteps);
            if (statusBanner) {
              const s = msg.data.step;
              statusBanner.textContent = `⚡ [Bước #${s.step}] Cặp ${s.pair_id} → y=${s.outcome_y} | R=${Number(s.risk_R_after).toFixed(2)} (R_chuẩn=${Number(s.R_chuan_after).toFixed(3)})`;
            }
          } else if (msg.type === "done" || msg.type === "cancelled") {
            if (msg.data && msg.data.rbst_report) {
              _applyCompletedReport(msg.data.rbst_report);
            }
            if (statusBanner && msg.data) statusBanner.textContent = `✔ ${msg.data.message || "Hoàn tất."}`;
            if (_rbstEventSource) {
              _rbstEventSource.close();
              _rbstEventSource = null;
            }
            if (btnRun) btnRun.disabled = false;
            if (btnCancel) btnCancel.style.display = "none";
            if (reqBody.save_to_db && typeof loadFindings === "function") loadFindings();
          } else if (msg.type === "error") {
            if (statusBanner && msg.data) statusBanner.textContent = `✖ ${msg.data.message || "Lỗi thực thi."}`;
            if (_rbstEventSource) {
              _rbstEventSource.close();
              _rbstEventSource = null;
            }
            if (btnRun) btnRun.disabled = false;
            if (btnCancel) btnCancel.style.display = "none";
          }
        } catch (parseErr) {}
      };

      _rbstEventSource.onerror = function () {
        if (_rbstEventSource) {
          _rbstEventSource.close();
          _rbstEventSource = null;
        }
        if (btnRun) btnRun.disabled = false;
        if (btnCancel) btnCancel.style.display = "none";
      };
    } catch (err) {
      if (btnRun) btnRun.disabled = false;
      if (btnCancel) btnCancel.style.display = "none";
      const rawMsg = String(err && err.message ? err.message : err);
      const hint = rawMsg.includes("Failed to fetch")
        ? "Không kết nối được máy chủ Web (Failed to fetch). Hãy kiểm tra cửa sổ Terminal đang chạy 'python web/app.py' và tải lại trang."
        : "Lỗi gọi API RBST-AI: " + rawMsg;
      if (typeof showToast === "function") showToast("error", hint);
    }
  };

  window.cancelRbstCampaign = async function () {
    try {
      await fetch("/api/scan/cancel", { method: "POST" });
      if (typeof showToast === "function") showToast("info", "Đã gửi lệnh dừng vòng lặp RBST-AI.");
    } catch (e) {}
  };

  window.runRbstComparison = async function () {
    const btn = document.getElementById("btn-rbst-compare");
    const wrap = document.getElementById("rbst-compare-container");
    if (btn) btn.disabled = true;
    _setRbstSubtab("compare");
    if (wrap) wrap.innerHTML = `<div style="padding:24px;text-align:center;color:#38bdf8">⏳ Đang chạy đối sánh đa hạt giống (Mann-Whitney U &amp; Vargha-Delaney Â₁₂)...</div>`;

    try {
      const reqBody = _collectGraphPayload();
      reqBody.max_steps = parseInt((document.getElementById("rbst-input-maxsteps") || {}).value || "20", 10);
      reqBody.n_min = parseInt((document.getElementById("rbst-input-nmin") || {}).value || "2", 10);
      reqBody.num_seeds = 15;
      reqBody.seed = parseInt((document.getElementById("rbst-input-seed") || {}).value || "1", 10);

      const res = await fetch("/api/rbst/compare", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(reqBody),
      }).then((r) => r.json());

      if (!res || !res.success) {
        if (wrap) wrap.innerHTML = `<div style="padding:20px;color:#fb7185">${escRbst(res.error || "Lỗi chạy so sánh.")}</div>`;
        return;
      }

      const rowsHtml = (res.results || [])
        .map((r) => {
          const isRbst = r.strategy === "rbst_ai";
          const mw = r.mann_whitney;
          const pStr = isRbst ? "—" : mw && mw.p_value != null ? (mw.p_value < 0.0001 ? "< 0.0001" : mw.p_value.toFixed(4)) : "—";
          const a12Str = isRbst ? "— (Tham chiếu)" : mw && mw.a12 != null ? `${mw.a12.toFixed(3)} (${escRbst(mw.magnitude)})` : "—";
          const rowStyle = isRbst ? `background:rgba(56,189,248,0.10);font-weight:700` : "";
          return `
            <tr style="${rowStyle}">
              <td><span class="badge">${escRbst(r.code)}</span></td>
              <td>${escRbst(r.name)}</td>
              <td style="font-family:var(--font-mono);text-align:center">${r.APFD_R_mean.toFixed(3)} ± ${r.APFD_R_std.toFixed(3)}</td>
              <td style="font-family:var(--font-mono);text-align:center;color:#7dd3fc">${r.APFD_R_pen_mean.toFixed(3)} ± ${r.APFD_R_pen_std.toFixed(3)}</td>
              <td style="font-family:var(--font-mono);text-align:center">${(r.RC_mean * 100).toFixed(1)}%</td>
              <td style="font-family:var(--font-mono);text-align:center">${r.NF_mean.toFixed(1)} ca</td>
              <td style="font-family:var(--font-mono);text-align:center">${r.discovered_mean.toFixed(1)}</td>
              <td style="font-family:var(--font-mono);text-align:center">${pStr}</td>
              <td style="font-family:var(--font-mono);text-align:center">${a12Str}</td>
            </tr>`;
        })
        .join("");

      if (wrap) {
        wrap.innerHTML = `
          <div style="margin-bottom:10px;padding:10px 14px;border-radius:8px;background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.24);font-size:12.5px;color:var(--text-secondary)">
            Giao thức Mục 7.6 trên <strong>${escRbst(res.system_name)}</strong>: Cùng số ca kiểm thử <code>N = ${res.protocol.max_steps}</code>, lặp qua <code>${res.protocol.num_seeds} seeds</code>, kiểm định phi tham số <strong>Mann–Whitney U</strong> kèm effect size <strong>Vargha–Delaney Â₁₂</strong>.
          </div>
          <div style="overflow-x:auto">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Mã</th>
                  <th>Phương pháp (Bảng 8)</th>
                  <th style="text-align:center">APFD_R [CT 8]</th>
                  <th style="text-align:center">APFD_R (có phạt)</th>
                  <th style="text-align:center">RC [CT 9]</th>
                  <th style="text-align:center">NF (↓)</th>
                  <th style="text-align:center">Số lỗi tìm thấy</th>
                  <th style="text-align:center">Mann-Whitney p</th>
                  <th style="text-align:center">Vargha-Delaney Â₁₂</th>
                </tr>
              </thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>`;
      }
    } catch (err) {
      if (wrap) wrap.innerHTML = `<div style="padding:20px;color:#fb7185">${escRbst(err.message)}</div>`;
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  window.exportRbstReportJson = function () {
    if (!_rbstLastReport) {
      if (typeof showToast === "function") showToast("info", "Hãy chạy vòng lặp RBST-AI trước khi xuất báo cáo JSON.");
      return;
    }
    const blob = new Blob([JSON.stringify(_rbstLastReport, null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `rbst_ai_report_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };
})();
