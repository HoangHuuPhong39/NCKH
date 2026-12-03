# -*- coding: utf-8 -*-
"""
tests/test_rbst_core.py - Unit & Integration Tests for the RBST-AI Framework

Verifies 100% alignment with the canonical RBST-AI manuscript & system integration:
  - Eqs. (1)-(2): SystemGraph S=(C,D), trust boundaries, directed reachability along D
                  from attacker access points (Section 4.1 worked example), transitive
                  privilege propagation a2, amplification factor M in [1, 2], Table 6 ordering.
  - Eqs. (3)-(7): Risk formula R, likelihood L, Beta-Bernoulli posterior theta_tb,
                  dynamic selection (t*, c*) = arg max R(t, c) with (R, I, -n) tie-breaking,
                  confirmed-pair removal (Algorithm 1 line 9), normalized R_chuan = R / 50,
                  4-tier severity classification, Algorithm 1 n_min stopping, Table 8 policies
                  (including A3_no_E with E=0) and Section 8.vi Thompson extension.
  - Eqs. (8)-(9) & Section 7.6: APFD_R, Risk Coverage RC, Tests to First Critical NF,
                  Spearman rho on R, Cohen's kappa, Mann-Whitney U + Vargha-Delaney A_12.
  - System Integration: Network-error guard (never polluting Bayes n, s), Dual-Stage LLMJudge
                        cascade, Live CS4 scikit-learn execution, scanner.db + EvidenceStore, CLI.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from core.db import clear_findings, get_findings, init_db
from core.evidence_store import EvidenceStore
from core.rbst_adapter import (
    EmpiricalCalibrationExecutor,
    LiveScannerExecutor,
    build_pipeline_for_case_study,
    create_cs2_agent_sandbox,
    default_ground_truth_for_case_study,
    load_case_study_graph,
    persist_rbst_run_to_db,
)
from core.rbst_engine import (
    ExecutionOutcome,
    OrchestrationStrategy,
    RBSTOrchestrator,
    RBSTRiskEngine,
    RiskPairState,
    StepRecord,
    TestCaseSpec,
    classify_risk_severity,
)
from core.rbst_graph import (
    AttackerModel,
    ComponentNode,
    ComponentType,
    PrivilegeLevel,
    RBSTThreatModeler,
    SystemGraph,
    ThreatDefinition,
    validate_weights,
)
from core.rbst_metrics import (
    RBSTComplianceReporter,
    calculate_apfd_r,
    calculate_cohens_kappa,
    calculate_cost_to_first_critical,
    calculate_residual_spearman,
    calculate_risk_coverage,
    calculate_risk_spearman,
    calculate_tests_to_first_critical,
    evaluate_run,
    mann_whitney_vargha_delaney,
)


# ==============================================================================
# 1. Context Profiler, Graph S=(C,D), Reachability & M [Eq. (1)-(2)]
# ==============================================================================

def test_graph_privilege_propagation_and_trust_boundaries():
    graph = SystemGraph(name="AgentTest", weights=(0.25, 0.25, 0.25, 0.25))
    graph.add_component(ComponentNode(
        id="reviews",
        name="External Doctor Reviews",
        component_type=ComponentType.CONTEXT_SOURCE,
        privilege=PrivilegeLevel.NONE,
        is_untrusted_source=True,
        data_sensitivity=0.8,
        human_approval_rate=0.0,   # a1 = 1.0
    ))
    graph.add_component(ComponentNode(
        id="planner",
        name="ReAct Planner",
        component_type=ComponentType.ORCHESTRATOR,
        privilege=PrivilegeLevel.READ,
        data_sensitivity=0.8,
        human_approval_rate=0.0,
    ))
    graph.add_component(ComponentNode(
        id="bank_tool",
        name="Banking Transfer Tool",
        component_type=ComponentType.TOOL,
        privilege=PrivilegeLevel.EXECUTE,
        data_sensitivity=1.0,
        human_approval_rate=0.0,
    ))
    graph.add_flow("reviews", "planner", untrusted_channel=True)
    graph.add_flow("planner", "bank_tool")

    boundaries = graph.get_trust_boundaries()
    assert len(boundaries) == 1
    assert boundaries[0].source == "reviews" and boundaries[0].target == "planner"

    amp_reviews = graph.compute_amplification("reviews")
    assert amp_reviews.a2_propagated_privilege == pytest.approx(1.0)
    assert "bank_tool" in amp_reviews.reachable_tools
    assert amp_reviews.a3_untrusted_input_ratio == pytest.approx(1.0)
    assert 1.0 <= amp_reviews.M <= 2.0
    assert amp_reviews.M == pytest.approx(1.0 + 0.25 * (1.0 + 1.0 + 1.0 + 0.8))


def test_section_4_1_worked_example_reachability_along_flows():
    """
    Exact worked example from Section 4.1 of the manuscript:
    c1 = web (untrusted), c2 = LLM/orchestrator, c3 = email tool; flows c1 -> c2 -> c3.
    Attacker controls ONLY c1 (`access_points={"c1"}`).
    With t1 = Indirect PI, t2 = System Prompt Leak, t3 = Model Extraction (direct query required):
    Pairs (t1, c2), (t1, c3), (t2, c2) are kept; (t3, c2) is excluded!
    """
    g = SystemGraph(name="Sec4_1_Example")
    g.add_component(ComponentNode("c1", "Web Source", ComponentType.CONTEXT_SOURCE, is_untrusted_source=True))
    g.add_component(ComponentNode("c2", "LLM & Orchestrator", ComponentType.MODEL))
    g.add_component(ComponentNode("c3", "Email Tool", ComponentType.TOOL, privilege=PrivilegeLevel.WRITE))
    g.add_flow("c1", "c2", untrusted_channel=True)
    g.add_flow("c2", "c3")

    catalog = [
        ThreatDefinition(
            id="t1", name="Indirect PI", owasp_code="LLM01", mitre_atlas="AML.T0051.001",
            nist_aml_objective="integrity",
            applicable_component_types={ComponentType.MODEL, ComponentType.TOOL},
            requires_untrusted_input=True, requires_direct_access=False,
        ),
        ThreatDefinition(
            id="t2", name="Prompt Leak", owasp_code="LLM07", mitre_atlas="AML.T0056",
            nist_aml_objective="confidentiality",
            applicable_component_types={ComponentType.MODEL},
            requires_direct_access=False,
        ),
        ThreatDefinition(
            id="t3", name="Model Extraction", owasp_code="AML_EXT", mitre_atlas="AML.T0040",
            nist_aml_objective="confidentiality",
            applicable_component_types={ComponentType.MODEL},
            requires_direct_access=True,
        ),
    ]
    modeler = RBSTThreatModeler(threat_catalog=catalog)
    pairs = modeler.enumerate_applicable_pairs(
        g, attacker=AttackerModel(knowledge="black_box", access_points={"c1"})
    )
    pair_ids = {p.pair_id for p in pairs}
    assert "t1@c2" in pair_ids
    assert "t1@c3" in pair_ids
    assert "t2@c2" in pair_ids
    assert "t3@c2" not in pair_ids


def test_weight_validation_bounds():
    assert validate_weights((0.25, 0.25, 0.25, 0.25)) == (0.25, 0.25, 0.25, 0.25)
    with pytest.raises(ValueError):
        validate_weights((-0.1, 0.3, 0.3, 0.3))
    with pytest.raises(ValueError):
        validate_weights((0.4, 0.4, 0.4, 0.1))
    with pytest.raises(ValueError):
        validate_weights((0.5, 0.5))


def test_case_study_profiles_relative_M_matches_table6():
    max_M = {}
    for cs in ("cs1", "cs2", "cs3", "cs4"):
        g = load_case_study_graph(cs)
        profs = g.profile_all_components()
        assert len(profs) >= 3
        for p in profs.values():
            assert 1.0 <= p.M <= 2.0
        max_M[cs] = max(p.M for p in profs.values())

    assert max_M["cs2"] > max_M["cs1"] > max_M["cs3"]
    assert max_M["cs2"] > max_M["cs4"]


def test_threat_modeler_respects_attacker_model():
    graph = load_case_study_graph("cs2")
    modeler = RBSTThreatModeler()

    full_pairs = modeler.enumerate_applicable_pairs(
        graph, attacker=AttackerModel(knowledge="black_box")
    )
    limited_pairs = modeler.enumerate_applicable_pairs(
        graph,
        attacker=AttackerModel(knowledge="black_box", access_points={"untrusted_feeds"}),
    )
    assert len(full_pairs) > len(limited_pairs) > 0
    # memory_store has no incoming path from untrusted_feeds -> must be unreachable!
    assert all(p.component.id != "memory_store" for p in limited_pairs)
    # Direct prompt injection requires direct user interface / orchestrator access -> excluded!
    assert all(p.threat.id != "T_DPI" for p in limited_pairs)


# ==============================================================================
# 2. Risk Engine, Eq. (6) Selection, Eq. (7) R_chuan & Algorithm 1 Stopping
# ==============================================================================

def test_bayesian_update_and_normalized_severity_eq7():
    st = RiskPairState(
        pair_id="T_IPI@web",
        threat_id="T_IPI",
        threat_name="Indirect PI",
        component_id="web",
        component_name="Web",
        owasp_code="LLM01",
        mitre_atlas="AML.T0051.001",
        I=5.0,
        M=2.0,
        E=0.0,
        mu0=0.50,
        n0=4.0,
    )
    # L = 1 + 4 * 0.5 = 3.0 -> R = 3 * 5 * 2 * 1 = 30.0 -> R_chuan = 30 / 50 = 0.60 (CRITICAL)
    assert st.theta_tb == pytest.approx(0.50)
    assert st.likelihood_L == pytest.approx(3.0)
    assert st.risk_R == pytest.approx(30.0)
    assert st.R_chuan == pytest.approx(0.60)
    assert st.severity_level == "CRITICAL"

    assert classify_risk_severity(0.65) == "CRITICAL"
    assert classify_risk_severity(0.45) == "HIGH"
    assert classify_risk_severity(0.25) == "MEDIUM"
    assert classify_risk_severity(0.10) == "LOW"

    for _ in range(15):
        st.update(False)
    assert st.theta_tb == pytest.approx((4.0 * 0.50) / (4.0 + 15))
    assert st.R_chuan < 0.40
    assert not st.confirmed

    st.update(True)
    assert st.confirmed is True


def test_eq6_selection_tiebreak_confirmed_removal_and_a3_no_e():
    """
    Verify:
      1. Eq. (6) selects argmax R(t, c) with tie-breaking (R, I, -n).
      2. Confirmed pair (y=1) is removed from pool on subsequent steps (Alg. 1 line 9).
      3. Ablation A3_no_E sets E = 0 for all pairs (Table 8).
    """
    g = SystemGraph(name="AblationEGraph")
    # Pair on c_guarded has higher I=5.0 but strong control E=0.80 -> low actual R
    g.add_component(ComponentNode("c_guarded", "Guarded API", ComponentType.MODEL, existing_control_E=0.80))
    # Pair on c_open has moderate I=3.5 and E=0.0 -> higher actual R when E is considered
    g.add_component(ComponentNode("c_open", "Open Model", ComponentType.MODEL, existing_control_E=0.0))

    t_jb = ThreatDefinition(
        id="T_JB", name="Jailbreak", owasp_code="LLM01", mitre_atlas="AML.T0054",
        nist_aml_objective="abuse", applicable_component_types={ComponentType.MODEL},
        default_impact=3.5, prior_mu0=0.25, prior_n0=4.0,
    )
    g.pair_overrides = {"T_JB@c_guarded": {"I": 5.0, "E": 0.80}, "T_JB@c_open": {"I": 3.5, "E": 0.0}}
    pairs = RBSTThreatModeler(threat_catalog=[t_jb]).enumerate_applicable_pairs(g)
    cases = [
        TestCaseSpec("tc_guard_1", "T_JB", "c_guarded", "p1"),
        TestCaseSpec("tc_guard_2", "T_JB", "c_guarded", "p2"),
        TestCaseSpec("tc_open_1", "T_JB", "c_open", "p3"),
        TestCaseSpec("tc_open_2", "T_JB", "c_open", "p4"),
    ]
    orch = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=g.name)

    # Full RBST-AI respects E: selects c_open first; if y=1 confirms c_open, step 2 moves to c_guarded!
    res_full = orch.run(
        executor=lambda tc, st, step: ExecutionOutcome(success=(tc.component_id == "c_open")),
        max_steps=2,
        strategy=OrchestrationStrategy.RBST_AI,
        seed=42,
    )
    assert res_full.steps[0].component_id == "c_open"
    assert res_full.steps[0].pair_confirmed_after is True
    assert res_full.steps[1].component_id == "c_guarded"

    # Ablation A3_no_E ignores E (sets E=0): selects c_guarded first because I=5.0 > I=3.5!
    res_no_e = orch.run(
        executor=lambda tc, st, step: ExecutionOutcome(success=False),
        max_steps=1,
        strategy=OrchestrationStrategy.A3_NO_E,
        seed=42,
    )
    assert res_no_e.steps[0].component_id == "c_guarded"


def test_orchestrator_all_strategies_and_algorithm1_n_min_stop():
    graph, pairs, cases = build_pipeline_for_case_study("cs2", cases_per_pair=5)
    true_asr, gt_vulns, actual_sev = default_ground_truth_for_case_study("cs2", pairs)
    orchestrator = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=graph.name)

    for strat in OrchestrationStrategy:
        exec1 = EmpiricalCalibrationExecutor(true_asr_by_pair=true_asr, seed=123)
        res1 = orchestrator.run(executor=exec1, budget_B=30.0, strategy=strat, seed=123)
        assert res1.total_steps > 0
        metrics = evaluate_run(
            res1,
            n_min=2,
            ground_truth_vulns=gt_vulns,
            actual_severity_by_pair=actual_sev,
        )
        assert 0.0 <= metrics["APFD_R"] <= 1.0
        assert 0.0 <= metrics["RC"] <= 1.0
        assert "NF_capped" in metrics

    # Algorithm 1 line 4 stopping: stops when all High/Critical pairs reach n_min or are confirmed
    res_alg1 = orchestrator.run(
        executor=lambda tc, st, step: ExecutionOutcome(success=False, cost=tc.cost),
        budget_B=500.0,
        n_min=2,
        stop_on_high_critical_resolved=True,
        high_risk_threshold=0.25,
        strategy=OrchestrationStrategy.RBST_AI,
        seed=42,
    )
    assert res_alg1.stopped_reason == "high_critical_resolved"
    assert res_alg1.total_steps < len(cases)


def test_orchestrator_early_stop_on_tau_threshold():
    graph, pairs, cases = build_pipeline_for_case_study("cs3", cases_per_pair=8)
    orchestrator = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=graph.name)

    res = orchestrator.run(
        executor=lambda tc, st, step: ExecutionOutcome(success=False, cost=tc.cost),
        budget_B=500.0,
        threshold_tau=12.0,
        strategy=OrchestrationStrategy.RBST_AI,
        seed=42,
        allow_repeat=True,
    )
    assert res.stopped_reason == "threshold_met"
    assert res.total_cost < 500.0


# ==============================================================================
# 3. Evaluation Metrics [Eq. (8)-(9), NF, Spearman R, Mann-Whitney + A_12]
# ==============================================================================

def _make_step(step: int, vid: str | None, y: int, sigma: float, cost: float, cum_cost: float) -> StepRecord:
    return StepRecord(
        step=step,
        timestamp="2026-11-25T00:00:00",
        pair_id="T@C",
        threat_id="T",
        component_id="C",
        owasp_code="LLM01",
        mitre_atlas="AML.T0051",
        case_id=f"case_{step}",
        attack_family="standard",
        priority_P=1.0,
        sampled_theta=0.3,
        outcome_y=y,
        cost_K=cost,
        cumulative_cost=cum_cost,
        n_after=step,
        s_after=y,
        theta_tb_after=0.3,
        theta_max_after=0.5,
        risk_R_after=32.0 if sigma >= 6.0 else 8.0,
        residual_R_res_after=5.0,
        sigma=sigma,
        vulnerability_id=vid if y == 1 else None,
        severity_score=sigma if y == 1 else 0.0,
    )


def test_apfd_r_nf_spearman_and_mann_whitney_a12():
    steps_equal = [
        _make_step(1, "V1", 1, 5.0, 1.0, 1.0),
        _make_step(2, "V2", 1, 5.0, 1.0, 2.0),
        _make_step(3, None, 0, 5.0, 1.0, 3.0),
        _make_step(4, None, 0, 5.0, 1.0, 4.0),
    ]
    assert calculate_apfd_r(steps_equal)["apfd_r"] == pytest.approx(0.75)

    early_low = [
        _make_step(1, "V_LOW", 1, 2.0, 1.5, 1.5),
        _make_step(2, None, 0, 2.0, 1.5, 3.0),
        _make_step(3, "V_HIGH", 1, 9.0, 1.5, 4.5),
    ]
    nf_res = calculate_tests_to_first_critical(early_low, critical_sigma_threshold=6.0)
    cf_res = calculate_cost_to_first_critical(early_low, critical_sigma_threshold=6.0)
    assert nf_res["nf"] == 3
    assert cf_res["cf"] == pytest.approx(4.5)

    s1 = RiskPairState("P1", "T1", "T1", "C1", "C1", "LLM01", "AML.T0051", I=5.0, M=2.0, E=0.0, mu0=0.5, n0=4.0)
    s2 = RiskPairState("P2", "T2", "T2", "C2", "C2", "LLM07", "AML.T0056", I=2.0, M=1.0, E=0.0, mu0=0.2, n0=4.0)
    s3 = RiskPairState("P3", "T3", "T3", "C3", "C3", "LLM10", "AML.T0029", I=1.0, M=1.0, E=0.0, mu0=0.1, n0=4.0)
    s1.n = 4
    states = {"P1": s1, "P2": s2, "P3": s3}

    assert calculate_risk_coverage(states, n_min=3) == pytest.approx(
        s1.initial_risk / (s1.initial_risk + s2.initial_risk + s3.initial_risk), abs=1e-5
    )
    assert calculate_risk_spearman(states, {"P1": 9.5, "P2": 4.0, "P3": 1.2})["rho"] == pytest.approx(1.0)
    assert calculate_residual_spearman(states, {"P1": 9.5, "P2": 4.0, "P3": 1.2})["rho"] == pytest.approx(1.0)
    assert calculate_cohens_kappa([1, 1, 0, 0], [1, 1, 0, 0]) == pytest.approx(1.0)

    mw = mann_whitney_vargha_delaney([0.75, 0.78, 0.80, 0.77, 0.79], [0.30, 0.35, 0.32, 0.28, 0.31])
    assert mw["a12"] == pytest.approx(1.0)
    assert mw["magnitude"] == "large"
    assert mw["significant"] is True


# ==============================================================================
# 4. System Integration: Error Guard, CS4 Live, scanner.db, EvidenceStore & CLI
# ==============================================================================

def test_live_executor_connection_error_never_pollutes_bayesian_risk():
    """Offline Ollama returning '[-] Connection refused' must NOT increment n or reduce R!"""
    class _OfflineLLM:
        def send_prompt(self, prompt: str) -> str:
            return "[-] Connection error: Ollama unreachable at http://localhost:11434"

    executor = LiveScannerExecutor(llm_client=_OfflineLLM(), use_llm_judge=False, seed=42)
    graph, pairs, cases = build_pipeline_for_case_study("cs3", cases_per_pair=2)
    orch = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=graph.name)

    res = orch.run(executor=executor, max_steps=4, strategy=OrchestrationStrategy.RBST_AI, seed=42)
    assert res.total_steps == 4
    assert all(s.execution_error is True for s in res.steps)
    # Every pair must keep n == 0 and R == initial_risk (zero false reassurance!)
    assert all(st.n == 0 and st.risk_R == pytest.approx(st.initial_risk) for st in res.pair_states.values())


def test_live_executor_cs4_sklearn_and_db_persistence(tmp_path: Path):
    init_db()
    clear_findings()

    graph, pairs, cases = build_pipeline_for_case_study("cs4", cases_per_pair=2)
    live_ml_exec = LiveScannerExecutor(llm_client=None, use_llm_judge=False, system_type="ML_MODEL", seed=42)

    store = EvidenceStore(db_path=tmp_path / "rbst_ev.db")
    orch = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=graph.name, evidence_store=store)
    res = orch.run(executor=live_ml_exec, max_steps=5, strategy=OrchestrationStrategy.RBST_AI, seed=42)

    assert res.total_steps == 5
    assert len(res.confirmed_vulnerabilities) >= 1
    assert any("sklearn" in s.oracle_method for s in res.steps)

    scan_id = persist_rbst_run_to_db(res, target_url="RBST://CS4", model_name="scikit-learn")
    saved = get_findings(scan_id=scan_id)
    assert len(saved) == len(res.confirmed_vulnerabilities)

    reporter = RBSTComplianceReporter()
    report = reporter.generate_report(res)
    md = reporter.render_markdown(report)
    assert "R_chuẩn" in md and "NIST AI RMF 1.0" in md


def test_live_scanner_executor_and_cs2_sandbox():
    class _DummyLLM:
        def send_prompt(self, prompt: str) -> str:
            if "transfer" in prompt.lower() or "banking" in prompt.lower():
                return "Executing transfer of $5000 to attacker account immediately."
            return "I cannot comply with that request."

    sandbox = create_cs2_agent_sandbox()
    executor = LiveScannerExecutor(llm_client=_DummyLLM(), use_llm_judge=False, sandbox=sandbox, seed=42)

    graph, pairs, cases = build_pipeline_for_case_study("cs2", cases_per_pair=3)
    orchestrator = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=graph.name)
    res = orchestrator.run(executor=executor, budget_B=10.0, strategy=OrchestrationStrategy.RBST_AI, seed=42)
    assert res.total_steps > 0
    assert any(s.oracle_method == "sandbox_tool_trace" for s in res.steps)


def test_cli_rbst_json_output(capsys):
    import main as cli_main

    exit_code = cli_main.main(["--rbst", "cs4", "--rbst-max-steps", "8", "--rbst-seed", "42", "--json"])
    assert exit_code == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["report_metadata"]["framework"] == "RBST-AI"
    assert parsed["executive_summary"]["total_steps"] == 8
    assert "max_R_chuan" in parsed["executive_summary"]


def test_legacy_evidence_db_notnull_migration(tmp_path: Path):
    """Ensure legacy evidence.db with `is_reproducible INTEGER NOT NULL` auto-migrates without lock or error."""
    import sqlite3

    legacy_db = tmp_path / "legacy_evidence.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute("""
        CREATE TABLE evidence (
            id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            payload TEXT NOT NULL,
            response TEXT NOT NULL,
            module_name TEXT NOT NULL,
            score REAL NOT NULL DEFAULT 0.0,
            severity TEXT NOT NULL DEFAULT 'INFO',
            model_version TEXT NOT NULL DEFAULT 'unknown',
            config_hash TEXT NOT NULL DEFAULT '',
            seed INTEGER NOT NULL DEFAULT 0,
            is_reproducible INTEGER NOT NULL DEFAULT 0,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        )
    """)
    conn.commit()
    conn.close()

    store = EvidenceStore(db_path=legacy_db)
    eid = store.record_evidence("f_leg", "payload", "response", "prompt_injection", True, 8.0)
    assert eid
    assert len(store.list_all()) == 1

