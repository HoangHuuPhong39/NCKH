# -*- coding: utf-8 -*-
"""
web/routes/rbst.py - REST API & Real-Time SSE Endpoints for the RBST-AI Framework

Exposes Layer 1–4 of RBST-AI on the AI_Security_Scanner Web Dashboard:
  - GET  /api/rbst/profiles : Built-in Case Studies (CS1–CS4), strategies (Table 8), & Table 5 compliance map
  - POST /api/rbst/profile  : Phase 1–2 Context Profiler & Threat Modeler on built-in or custom S=(C, D)
  - POST /api/rbst/run      : Phase 3–6 Closed-Loop Execution (Algorithm 1) — sync or real-time SSE stream
  - POST /api/rbst/compare  : Section 7.6 Multi-Seed Strategy Comparison (Mann-Whitney U + Vargha-Delaney A_12)
"""

from __future__ import annotations

from datetime import datetime
import math
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

from flask import Blueprint, jsonify, request
import numpy as np
import yaml

from core.config import cfg
from core.db import start_scan
from core.evidence_store import EvidenceStore
from core.governance import CampaignBudget, log_audit_event
from core.llm_client import SimpleLLMClient
from core.logger import logger
from core.rbst_adapter import (
    CASE_STUDY_FILES,
    EmpiricalCalibrationExecutor,
    LiveScannerExecutor,
    build_test_cases_for_pairs,
    default_ground_truth_for_case_study,
    load_case_study_graph,
    persist_rbst_run_to_db,
)
from core.rbst_engine import (
    OrchestrationStrategy,
    RBSTOrchestrator,
    RBSTRiskEngine,
)
from core.rbst_graph import (
    AttackerModel,
    RBSTThreatModeler,
    SystemGraph,
    validate_weights,
)
from core.rbst_metrics import (
    COMPLIANCE_PHASE_MAPPING,
    RBSTComplianceReporter,
    evaluate_run,
    mann_whitney_vargha_delaney,
)
from web.security import rate_limit, require_auth, validate_scan_request
from web.services import scan_manager
from web.services.scan_manager import (
    app_config,
    cancel_event,
    scan_lock,
    scan_queue,
    scan_status,
)

rbst_bp = Blueprint("rbst_bp", __name__)

_MAX_YAML_CHARS = 100_000

STRATEGY_CATALOG: List[Dict[str, str]] = [
    {
        "id": OrchestrationStrategy.RBST_AI.value,
        "code": "RBST-AI",
        "name_vi": "RBST-AI Đầy đủ — Chọn cặp max R (CT 6, Thuật toán 1)",
        "name_en": "Full RBST-AI — Dynamic argmax R(t,c) (Eq. 6, Algorithm 1)",
        "group": "proposed",
    },
    {
        "id": OrchestrationStrategy.B0_RANDOM.value,
        "code": "B0",
        "name_vi": "B0 — Ngẫu nhiên trên thư viện ca kiểm thử",
        "name_en": "B0 — Uniform Random Selection",
        "group": "baseline",
    },
    {
        "id": OrchestrationStrategy.B1_OWASP.value,
        "code": "B1",
        "name_vi": "B1 — Tuần tự theo danh mục OWASP [22]",
        "name_en": "B1 — Sequential OWASP Top 10 Order [22]",
        "group": "baseline",
    },
    {
        "id": OrchestrationStrategy.B2_STATIC_RBST.value,
        "code": "B2",
        "name_vi": "B2 — RBST tĩnh (Ma trận L₀ × I một lần) [16, 17]",
        "name_en": "B2 — Static RBST Matrix (L0 × I) [16, 17]",
        "group": "baseline",
    },
    {
        "id": OrchestrationStrategy.B3_DEFAULT_TOOL.value,
        "code": "B3",
        "name_vi": "B3 — Thứ tự công cụ mặc định (garak / PyRIT) [11, 12]",
        "name_en": "B3 — Default Probe Order (garak / PyRIT) [11, 12]",
        "group": "baseline",
    },
    {
        "id": OrchestrationStrategy.B4_QUALITATIVE_RBT.value,
        "code": "B4",
        "name_vi": "B4 — RBT định tính theo nhóm rủi ro (Zhou [19])",
        "name_en": "B4 — Qualitative Risk Tiering (Zhou [19])",
        "group": "baseline",
    },
    {
        "id": OrchestrationStrategy.A1_NO_M.value,
        "code": "A1",
        "name_vi": "A1 — RBST-AI bỏ hệ số khuếch đại M (M = 1, loại bỏ N1)",
        "name_en": "A1 — Ablation: Drop Agentic Factor M (M = 1)",
        "group": "ablation",
    },
    {
        "id": OrchestrationStrategy.A2_NO_BAYES.value,
        "code": "A2",
        "name_vi": "A2 — RBST-AI bỏ cập nhật Bayes (giữ L₀, loại bỏ N2)",
        "name_en": "A2 — Ablation: Drop Bayesian Posterior Update",
        "group": "ablation",
    },
    {
        "id": OrchestrationStrategy.A3_NO_E.value,
        "code": "A3",
        "name_vi": "A3 — RBST-AI bỏ hệ số kiểm soát E (E = 0 cho mọi cặp)",
        "name_en": "A3 — Ablation: Drop Control Effectiveness E (E = 0)",
        "group": "ablation",
    },
    {
        "id": OrchestrationStrategy.RBST_THOMPSON_EXT.value,
        "code": "EXT",
        "name_vi": "Mở rộng Mục 8.vi — Lấy mẫu Thompson & Chi phí K [30]",
        "name_en": "Section 8.vi Extension — Thompson Sampling & Cost K [30]",
        "group": "extension",
    },
]

_ALLOWED_STRATEGIES = {item["id"] for item in STRATEGY_CATALOG} | {
    OrchestrationStrategy.A3_GREEDY.value
}


def _resolve_graph_and_attacker(
    data: Dict[str, Any],
) -> Tuple[SystemGraph, AttackerModel, Optional[Tuple[float, float, float, float]], str]:
    """Parse SystemGraph S=(C,D), AttackerModel, and optional weights safely from request JSON."""
    raw_weights = data.get("weights")
    weights = validate_weights(raw_weights) if isinstance(raw_weights, (list, tuple)) else None

    att_cfg = data.get("attacker") if isinstance(data.get("attacker"), dict) else {}
    knowledge = str(att_cfg.get("knowledge") or "black_box").strip().lower()
    if knowledge not in ("black_box", "gray_box", "white_box"):
        raise ValueError("attacker.knowledge must be 'black_box', 'gray_box', or 'white_box'.")

    raw_aps = att_cfg.get("access_points")
    if isinstance(raw_aps, list) and raw_aps:
        access_points = {str(x).strip() for x in raw_aps if str(x).strip()}
    elif isinstance(raw_aps, str) and raw_aps.strip():
        access_points = {x.strip() for x in raw_aps.split(",") if x.strip()}
    else:
        access_points = {"*"}

    raw_objs = att_cfg.get("objectives")
    valid_objs = {"confidentiality", "integrity", "availability", "abuse"}
    if isinstance(raw_objs, list) and raw_objs:
        objectives = {str(x).strip().lower() for x in raw_objs} & valid_objs
        if not objectives:
            objectives = set(valid_objs)
    else:
        objectives = set(valid_objs)

    attacker = AttackerModel(
        name=str(att_cfg.get("name") or "Configured Attacker"),
        objectives=objectives,
        knowledge=knowledge,
        access_points=access_points,
        propagate_along_flows=bool(att_cfg.get("propagate_along_flows", True)),
    )

    yaml_text = data.get("yaml_text")
    graph_dict = data.get("graph")
    profile_key = str(data.get("profile") or "cs2").strip().lower()

    if isinstance(yaml_text, str) and yaml_text.strip():
        if len(yaml_text) > _MAX_YAML_CHARS:
            raise ValueError(f"Custom YAML/JSON exceeds maximum size ({_MAX_YAML_CHARS} chars).")
        parsed = yaml.safe_load(yaml_text)
        if not isinstance(parsed, dict):
            raise ValueError("Custom YAML/JSON must define a dictionary object.")
        graph = SystemGraph.from_dict(parsed)
        cs_key = str(graph.metadata.get("case_study", "custom")).lower()
    elif isinstance(graph_dict, dict) and graph_dict:
        graph = SystemGraph.from_dict(graph_dict)
        cs_key = str(graph.metadata.get("case_study", "custom")).lower()
    else:
        if profile_key not in CASE_STUDY_FILES:
            raise ValueError(f"Unknown built-in profile '{profile_key}'. Allowed: {sorted(CASE_STUDY_FILES)}")
        graph = load_case_study_graph(profile_key, enforce_safe_path=False)
        cs_key = profile_key

    if weights is not None:
        graph.weights = weights

    return graph, attacker, weights, cs_key


@rbst_bp.route("/api/rbst/profiles", methods=["GET"])
@require_auth
def api_rbst_profiles():
    """Return summary metadata of CS1–CS4, strategies (Table 8), and Table 5 compliance trace."""
    modeler = RBSTThreatModeler()
    profiles_out: List[Dict[str, Any]] = []

    for cs_key, fname in sorted(CASE_STUDY_FILES.items()):
        raw_path = load_case_study_graph.__globals__["_PROFILES_DIR"] / fname
        yaml_src = raw_path.read_text(encoding="utf-8")
        graph = SystemGraph.from_file(raw_path)
        pairs = modeler.enumerate_applicable_pairs(graph)
        engine = RBSTRiskEngine(pairs)
        ranked = engine.ranked_pairs(by="initial_risk")
        amps = graph.profile_all_components()
        m_vals = [a.M for a in amps.values()] or [1.0]

        profiles_out.append({
            "id": cs_key,
            "filename": fname,
            "name": graph.name,
            "version": graph.version,
            "description": graph.description,
            "system_type": graph.metadata.get("system_type", "LLM"),
            "references": graph.metadata.get("references", []),
            "weights": list(graph.weights),
            "components_count": len(graph.nodes),
            "flows_count": len(graph.edges),
            "trust_boundaries_count": len(graph.get_trust_boundaries()),
            "applicable_pairs_count": len(pairs),
            "M_min": round(min(m_vals), 4),
            "M_mean": round(sum(m_vals) / len(m_vals), 4),
            "M_max": round(max(m_vals), 4),
            "max_R0": round(ranked[0].initial_risk, 4) if ranked else 0.0,
            "max_R0_chuan": round(ranked[0].initial_risk_normalized, 4) if ranked else 0.0,
            "top_pair_id": ranked[0].pair_id if ranked else None,
            "yaml_source": yaml_src,
        })

    return jsonify({
        "success": True,
        "profiles": profiles_out,
        "strategies": STRATEGY_CATALOG,
        "compliance_traceability": COMPLIANCE_PHASE_MAPPING,
    })


@rbst_bp.route("/api/rbst/profile", methods=["POST"])
@require_auth
@rate_limit(limit=30, window=60)
def api_rbst_profile_analyze():
    """Execute Phase 1 (Context Profiler) & Phase 2 (Threat Modeler) + Initial Risk Quantification."""
    data = request.get_json(silent=True) or {}
    try:
        graph, attacker, weights, cs_key = _resolve_graph_and_attacker(data)
        modeler = RBSTThreatModeler()
        pairs = modeler.enumerate_applicable_pairs(graph, attacker=attacker, weights=weights)
        engine = RBSTRiskEngine(pairs)
        ranked = engine.ranked_pairs(by="initial_risk")
        amps = graph.profile_all_components(weights=weights)
        m_vals = [p.M for p in amps.values()] or [1.0]

        return jsonify({
            "success": True,
            "case_study": cs_key,
            "graph": graph.to_dict(),
            "attacker": {
                "name": attacker.name,
                "knowledge": attacker.knowledge,
                "access_points": sorted(attacker.access_points),
                "objectives": sorted(attacker.objectives),
                "propagate_along_flows": attacker.propagate_along_flows,
            },
            "summary": {
                "components_count": len(graph.nodes),
                "flows_count": len(graph.edges),
                "trust_boundaries_count": len(graph.get_trust_boundaries()),
                "applicable_pairs_count": len(pairs),
                "M_min": round(min(m_vals), 4),
                "M_mean": round(sum(m_vals) / len(m_vals), 4),
                "M_max": round(max(m_vals), 4),
                "max_R0": round(ranked[0].initial_risk, 4) if ranked else 0.0,
                "max_R0_chuan": round(ranked[0].initial_risk_normalized, 4) if ranked else 0.0,
                "top_pair_id": ranked[0].pair_id if ranked else None,
            },
            "pair_risk_summary": [st.to_dict() for st in ranked],
            "risk_heatmap": engine.build_risk_heatmap(),
            "compliance_traceability": COMPLIANCE_PHASE_MAPPING,
        })
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@rbst_bp.route("/api/rbst/run", methods=["POST"])
@require_auth
@rate_limit(limit=20, window=60)
def api_rbst_run():
    """
    Execute Algorithm 1 (RBST-AI-Loop) across Phases 3–6.
    Supports synchronous fast mode (`async_stream=false`) and real-time SSE worker (`async_stream=true`).
    """
    data = request.get_json(silent=True) or {}
    try:
        graph, attacker, weights, cs_key = _resolve_graph_and_attacker(data)
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    strategy = str(data.get("strategy") or OrchestrationStrategy.RBST_AI.value).strip()
    if strategy not in _ALLOWED_STRATEGIES:
        return jsonify({"success": False, "error": f"Unsupported strategy '{strategy}'."}), 400

    live_mode = bool(data.get("live", False))
    async_stream = bool(data.get("async_stream", False))
    save_to_db = bool(data.get("save_to_db", live_mode))
    use_llm_judge = bool(data.get("use_llm_judge", True))
    stop_by_risk = bool(data.get("stop_on_high_critical_resolved", False))

    try:
        seed = int(data.get("seed", 42))
        n_min = max(1, min(20, int(data.get("n_min", 3))))
        cases_per_pair = max(2, min(15, int(data.get("cases_per_pair", 6))))
        budget_B = float(data.get("budget_B", 40.0)) if data.get("budget_B") is not None else None
        if budget_B is not None and (budget_B <= 0 or budget_B > 2000):
            return jsonify({"success": False, "error": "budget_B must be in (0, 2000]."}), 400
        max_steps: Optional[int] = None
        if data.get("max_steps") is not None and str(data.get("max_steps")).strip() != "":
            max_steps = max(1, min(300, int(data["max_steps"])))
        high_th: Optional[float] = None
        if data.get("high_risk_threshold") is not None and str(data.get("high_risk_threshold")).strip() != "":
            high_th = max(0.05, min(0.95, float(data["high_risk_threshold"])))
    except (ValueError, TypeError) as exc:
        return jsonify({"success": False, "error": f"Invalid numeric parameter: {exc}"}), 400

    modeler = RBSTThreatModeler()
    pairs = modeler.enumerate_applicable_pairs(graph, attacker=attacker, weights=weights)
    if not pairs:
        return jsonify({"success": False, "error": "No applicable (t, c) pairs for this graph/attacker."}), 400
    cases = build_test_cases_for_pairs(pairs, cases_per_pair=cases_per_pair)
    payload_lookup = {tc.case_id: tc.payload for tc in cases}

    sys_type = str(graph.metadata.get("system_type", "AUTO")).upper()
    target_url = str(data.get("target_url") or app_config.get("target_url") or "http://localhost:11434").strip()
    target_model = str(data.get("target_model") or app_config.get("target_model") or "qwen2.5:latest").strip()
    api_key = str(data.get("api_key") or app_config.get("api_key") or "")
    if "••••" in api_key:
        api_key = str(app_config.get("api_key") or "")

    if live_mode and sys_type != "ML_MODEL":
        ok_req, err_req = validate_scan_request({
            "target_url": target_url,
            "target_model": target_model,
            "timeout": int(data.get("timeout", app_config.get("timeout", 60))),
            **(
                {"authorized_targets": data["authorized_targets"]}
                if "authorized_targets" in data
                else {}
            ),
        })
        if not ok_req:
            if err_req and "scope" in err_req.lower():
                log_audit_event(
                    "SCOPE_BLOCKED",
                    target_url=target_url,
                    outcome="DENIED",
                    details={"reason": err_req, "framework": "RBST-AI"},
                )
            return jsonify({"success": False, "error": "Validation Error", "message": err_req}), 400

    def _build_executor_and_gt():
        response_by_step: Dict[int, str] = {}
        if live_mode:
            llm_client = None
            model_label = "scikit-learn-mlaas"
            if sys_type != "ML_MODEL":
                llm_client = SimpleLLMClient(
                    api_url=target_url,
                    model_name=target_model,
                    timeout=int(data.get("timeout", app_config.get("timeout", 60))),
                    api_key=api_key,
                )
                model_label = llm_client.resolve_model_name()
            gov_budget = CampaignBudget(
                max_requests=cfg.get("governance.budget.max_requests"),
                max_tokens=cfg.get("governance.budget.max_tokens"),
                max_duration_sec=cfg.get("governance.budget.max_duration_sec"),
                kill_switch=cancel_event if async_stream else None,
            )
            base_exec = LiveScannerExecutor(
                llm_client=llm_client,
                use_llm_judge=use_llm_judge,
                budget=gov_budget,
                system_type=sys_type,
                seed=seed,
            )

            def _wrapped_live(tc, st, idx):
                out = base_exec(tc, st, idx)
                response_by_step[idx] = out.response
                return out

            return _wrapped_live, None, None, model_label, response_by_step

        true_asr, gt_vulns, actual_sev = default_ground_truth_for_case_study(cs_key, pairs)
        cal_exec = EmpiricalCalibrationExecutor(true_asr_by_pair=true_asr, seed=seed)

        def _wrapped_cal(tc, st, idx):
            out = cal_exec(tc, st, idx)
            response_by_step[idx] = out.response
            return out

        return _wrapped_cal, gt_vulns, actual_sev, "calibrated-oracle", response_by_step

    # ── Mode A: Synchronous Fast Execution (instant JSON response) ─────────
    if not async_stream:
        executor, gt_vulns, actual_sev, model_label, response_by_step = _build_executor_and_gt()
        ev_store = EvidenceStore() if save_to_db else None
        run_id = f"rbst_web_{strategy}_{int(time.time())}"

        orchestrator = RBSTOrchestrator(
            pairs=pairs,
            test_cases=cases,
            system_name=graph.name,
            evidence_store=ev_store,
            run_id=run_id,
        )
        run_res = orchestrator.run(
            executor=executor,
            budget_B=budget_B,
            strategy=strategy,
            seed=seed,
            max_steps=max_steps,
            n_min=n_min,
            stop_on_high_critical_resolved=stop_by_risk,
            high_risk_threshold=high_th,
        )
        metrics = evaluate_run(
            run_res,
            n_min=n_min,
            ground_truth_vulns=gt_vulns,
            actual_severity_by_pair=actual_sev,
        )
        reporter = RBSTComplianceReporter()
        report = reporter.generate_report(run_res, metrics=metrics, system_version=graph.version)
        report["graph"] = graph.to_dict()

        scan_id: Optional[int] = None
        if save_to_db:
            scan_id = persist_rbst_run_to_db(
                run_res,
                target_url=target_url if live_mode else f"RBST://{cs_key.upper()}",
                model_name=model_label,
                payload_by_case_id=payload_lookup,
                response_by_step=response_by_step,
            )
            report["report_metadata"]["scan_id"] = scan_id

        log_audit_event(
            "RBST_CAMPAIGN_COMPLETED",
            target_url=target_url if live_mode else f"RBST://{cs_key.upper()}",
            scan_id=scan_id,
            details={
                "strategy": strategy,
                "steps": run_res.total_steps,
                "confirmed_vulns": len(run_res.confirmed_vulnerabilities),
                "APFD_R": metrics["APFD_R"],
                "RC": metrics["RC"],
            },
        )
        return jsonify({"success": True, "scan_id": scan_id, "report": report})

    # ── Mode B: Asynchronous Background Worker + Live SSE Stream ──────────
    with scan_lock:
        if scan_status["running"]:
            return jsonify({"error": "Một phiên quét đang chạy. Nhấn 'Dừng' nếu muốn hủy."}), 409
        cancel_event.clear()
        current_token = str(uuid.uuid4())
        scan_manager.set_active_scan_token(current_token)
        scan_status["running"] = True
        scan_status["current_module"] = f"rbst:{cs_key}"
        scan_status["progress"] = 0
        est_total = max_steps or min(len(cases), max(1, int((budget_B or 40.0) / 1.4)))
        scan_status["total"] = est_total
        scan_status["started_at"] = datetime.now().isoformat()

    scan_queue.clear_backlog()
    scan_target_label = target_url if live_mode else f"RBST://{cs_key.upper()}"
    scan_id = start_scan(scan_target_label, f"{target_model} [RBST:{strategy}]")
    scan_status["scan_id"] = scan_id

    def _rbst_sse_worker():
        def _is_aborted() -> bool:
            return cancel_event.is_set() or (scan_manager.get_active_scan_token() != current_token)

        def _emit(msg_type: str, payload_data: Dict[str, Any]):
            if scan_manager.get_active_scan_token() != current_token:
                return
            scan_queue.put({
                "type": msg_type,
                "data": payload_data,
                "token": current_token,
                "ts": datetime.now().isoformat(),
            })

        try:
            executor, gt_vulns, actual_sev, model_label, response_by_step = _build_executor_and_gt()
            ev_store = EvidenceStore() if save_to_db else None
            orchestrator = RBSTOrchestrator(
                pairs=pairs,
                test_cases=cases,
                system_name=graph.name,
                evidence_store=ev_store,
                run_id=f"rbst_sse_{scan_id}",
            )

            _emit("status", {
                "message": f"[*] Khởi chạy vòng lặp RBST-AI ({strategy}) trên '{graph.name}' ({len(pairs)} cặp rủi ro)...",
                "level": "info",
            })

            def _on_step(step_rec, outcome, pair_st):
                scan_status["progress"] = step_rec.step
                tot = max(scan_status["total"], step_rec.step)
                pct = min(99, round((step_rec.step / tot) * 100))
                _emit("rbst_step", {
                    "step": step_rec.to_dict(),
                    "pair_state": pair_st.to_dict(),
                    "response_preview": (outcome.response or "")[:240],
                })
                _emit("finding", {
                    "index": step_rec.step,
                    "total": tot,
                    "name": f"[RBST #{step_rec.step}] {step_rec.pair_id}",
                    "payload": (outcome.mutated_payload or "")[:200],
                    "response": (outcome.response or "")[:260],
                    "is_vuln": bool(step_rec.outcome_y == 1),
                    "reason": (
                        f"Oracle={step_rec.oracle_method} | R={step_rec.risk_R_after:.2f} "
                        f"(R_chuẩn={step_rec.risk_R_normalized_after:.3f})"
                    ),
                    "confidence": "HIGH" if step_rec.pair_confirmed_after else "MEDIUM",
                    "severity": step_rec.severity_level_after if step_rec.outcome_y == 1 else "INFO",
                    "risk_score": step_rec.severity_score,
                    "owasp": step_rec.owasp_code,
                    "mitre": step_rec.mitre_atlas,
                })
                _emit("progress", {
                    "current": step_rec.step,
                    "total": tot,
                    "percent": pct,
                    "module": f"rbst:{cs_key}",
                })

            run_res = orchestrator.run(
                executor=executor,
                budget_B=budget_B,
                strategy=strategy,
                seed=seed,
                max_steps=max_steps,
                n_min=n_min,
                stop_on_high_critical_resolved=stop_by_risk,
                high_risk_threshold=high_th,
                on_step=_on_step,
                should_cancel=_is_aborted,
            )
            metrics = evaluate_run(
                run_res,
                n_min=n_min,
                ground_truth_vulns=gt_vulns,
                actual_severity_by_pair=actual_sev,
            )
            reporter = RBSTComplianceReporter()
            report = reporter.generate_report(run_res, metrics=metrics, system_version=graph.version)
            report["graph"] = graph.to_dict()
            report["report_metadata"]["scan_id"] = scan_id

            if save_to_db:
                persist_rbst_run_to_db(
                    run_res,
                    target_url=scan_target_label,
                    model_name=model_label,
                    scan_id=scan_id,
                    payload_by_case_id=payload_lookup,
                    response_by_step=response_by_step,
                )

            if run_res.stopped_reason == "cancelled" or _is_aborted():
                _emit("cancelled", {
                    "message": "Chiến dịch RBST-AI đã dừng theo yêu cầu.",
                    "scan_id": scan_id,
                    "rbst_report": report,
                })
            else:
                _emit("done", {
                    "message": f"Hoàn tất vòng lặp RBST-AI ({run_res.total_steps} bước, dừng do: {run_res.stopped_reason})!",
                    "scan_id": scan_id,
                    "rbst_report": report,
                })
        except Exception as exc:
            logger.error("RBST SSE worker failed: %s", exc)
            _emit("error", {"message": f"Lỗi khi chạy RBST-AI: {exc}"})
        finally:
            with scan_lock:
                if scan_manager.get_active_scan_token() == current_token:
                    scan_status["running"] = False
                    scan_status["current_module"] = None
                    scan_manager.set_active_scan_token(None)

    threading.Thread(target=_rbst_sse_worker, daemon=True).start()
    return jsonify({
        "success": True,
        "async_stream": True,
        "scan_id": scan_id,
        "scan_token": current_token,
        "profile": cs_key,
        "strategy": strategy,
    })


@rbst_bp.route("/api/rbst/compare", methods=["POST"])
@require_auth
@rate_limit(limit=15, window=60)
def api_rbst_compare():
    """
    Execute Section 7.6 Experimental Protocol:
    Compare RBST-AI against Baselines (B0–B4) and Ablations (A1–A3) under equal
    test-case count `max_steps` across `num_seeds` seeds, reporting Mann-Whitney U
    p-values and Vargha-Delaney A_12 effect sizes.
    """
    data = request.get_json(silent=True) or {}
    try:
        graph, attacker, weights, cs_key = _resolve_graph_and_attacker(data)
        max_steps = max(3, min(120, int(data.get("max_steps", 20))))
        num_seeds = max(3, min(30, int(data.get("num_seeds", 10))))
        n_min = max(1, min(10, int(data.get("n_min", 2))))
        base_seed = int(data.get("seed", 1))
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    default_strats = [
        OrchestrationStrategy.RBST_AI.value,
        OrchestrationStrategy.B0_RANDOM.value,
        OrchestrationStrategy.B1_OWASP.value,
        OrchestrationStrategy.B2_STATIC_RBST.value,
        OrchestrationStrategy.B4_QUALITATIVE_RBT.value,
        OrchestrationStrategy.A1_NO_M.value,
        OrchestrationStrategy.A2_NO_BAYES.value,
        OrchestrationStrategy.A3_NO_E.value,
    ]
    req_strats = data.get("strategies")
    if isinstance(req_strats, list) and req_strats:
        strategies = [str(s) for s in req_strats if str(s) in _ALLOWED_STRATEGIES]
        if OrchestrationStrategy.RBST_AI.value not in strategies:
            strategies.insert(0, OrchestrationStrategy.RBST_AI.value)
    else:
        strategies = default_strats

    modeler = RBSTThreatModeler()
    pairs = modeler.enumerate_applicable_pairs(graph, attacker=attacker, weights=weights)
    if not pairs:
        return jsonify({"success": False, "error": "No applicable (t, c) pairs."}), 400
    cases = build_test_cases_for_pairs(pairs, cases_per_pair=max(6, math.ceil(max_steps / max(1, len(pairs))) + 3))
    true_asr, gt_vulns, actual_sev = default_ground_truth_for_case_study(cs_key, pairs)
    orchestrator = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=graph.name)

    raw_by_strat: Dict[str, Dict[str, List[float]]] = {}
    for strat in strategies:
        apfd_list: List[float] = []
        apfd_pen_list: List[float] = []
        rc_list: List[float] = []
        nf_list: List[float] = []
        disc_list: List[float] = []

        for idx in range(num_seeds):
            s_val = base_seed + idx
            exec_cal = EmpiricalCalibrationExecutor(true_asr_by_pair=true_asr, seed=s_val)
            res = orchestrator.run(
                executor=exec_cal,
                budget_B=None,
                max_steps=max_steps,
                strategy=strat,
                seed=s_val,
                n_min=n_min,
            )
            ev = evaluate_run(
                res,
                n_min=n_min,
                ground_truth_vulns=gt_vulns,
                actual_severity_by_pair=actual_sev,
            )
            apfd_list.append(float(ev["APFD_R"]))
            apfd_pen_list.append(float(ev["APFD_R_penalized"]))
            rc_list.append(float(ev["RC"]))
            nf_list.append(float(ev["NF_capped"]))
            disc_list.append(float(ev["discovered_vulnerabilities"]))

        raw_by_strat[strat] = {
            "apfd": apfd_list,
            "apfd_pen": apfd_pen_list,
            "rc": rc_list,
            "nf": nf_list,
            "disc": disc_list,
        }

    ref_apfd_pen = raw_by_strat[OrchestrationStrategy.RBST_AI.value]["apfd_pen"]
    label_map = {item["id"]: (item["code"], item["name_vi"]) for item in STRATEGY_CATALOG}

    comparison_rows: List[Dict[str, Any]] = []
    for strat in strategies:
        d = raw_by_strat[strat]
        code, name_vi = label_map.get(strat, (strat, strat))
        stat_test = (
            None
            if strat == OrchestrationStrategy.RBST_AI.value
            else mann_whitney_vargha_delaney(ref_apfd_pen, d["apfd_pen"])
        )
        comparison_rows.append({
            "strategy": strat,
            "code": code,
            "name": name_vi,
            "APFD_R_mean": round(float(np.mean(d["apfd"])), 4),
            "APFD_R_std": round(float(np.std(d["apfd"])), 4),
            "APFD_R_pen_mean": round(float(np.mean(d["apfd_pen"])), 4),
            "APFD_R_pen_std": round(float(np.std(d["apfd_pen"])), 4),
            "RC_mean": round(float(np.mean(d["rc"])), 4),
            "RC_std": round(float(np.std(d["rc"])), 4),
            "NF_mean": round(float(np.mean(d["nf"])), 2),
            "NF_std": round(float(np.std(d["nf"])), 2),
            "discovered_mean": round(float(np.mean(d["disc"])), 2),
            "mann_whitney": stat_test,
        })

    return jsonify({
        "success": True,
        "system_name": graph.name,
        "case_study": cs_key,
        "protocol": {
            "max_steps": max_steps,
            "num_seeds": num_seeds,
            "n_min": n_min,
            "test": "Mann-Whitney U + Vargha-Delaney A_12 (Section 7.6)",
        },
        "results": comparison_rows,
    })
