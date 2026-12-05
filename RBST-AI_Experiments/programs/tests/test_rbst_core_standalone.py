# -*- coding: utf-8 -*-
"""
programs/tests/test_rbst_core_standalone.py
15 Core Unit Tests verifying Equations (1)-(9), Algorithm 1, Baselines B0-B4,
Ablations A1-A3, Compliance Traceability (Table 5), and Appendix A worked numbers.

Runs cleanly with either:
  - python programs/tests/test_rbst_core_standalone.py
  - python -m unittest programs/tests/test_rbst_core_standalone.py -v
  - python -m pytest programs/tests/test_rbst_core_standalone.py -v
"""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

_PROGRAMS_DIR = Path(__file__).resolve().parent.parent
if str(_PROGRAMS_DIR) not in sys.path:
    sys.path.insert(0, str(_PROGRAMS_DIR))

from core.evidence_store import EvidenceStore
from core.rbst_adapter import build_test_cases_for_pairs, create_cs2_agent_sandbox, load_case_study_graph
from core.rbst_engine import (
    ExecutionOutcome,
    OrchestrationStrategy,
    RBSTOrchestrator,
    RBSTRiskEngine,
    classify_risk_severity,
)
from core.rbst_graph import ComponentNode, ComponentType, PrivilegeLevel, RBSTThreatModeler, SystemGraph
from core.rbst_metrics import (
    RBSTComplianceReporter,
    calculate_apfd_r,
    calculate_cohens_kappa,
    calculate_risk_coverage,
    evaluate_run,
    mann_whitney_vargha_delaney,
)


class TestRBSTAICore(unittest.TestCase):
    """15 unit tests verifying RBST-AI mathematical model & orchestration loop."""

    def test_01_eq1_eq2_graph_and_amplification(self) -> None:
        g = load_case_study_graph("cs2")
        self.assertEqual(len(g.nodes), 7)
        self.assertEqual(len(g.edges), 7)
        self.assertEqual(len(g.get_trust_boundaries()), 1)
        amps = g.profile_all_components()
        self.assertAlmostEqual(amps["untrusted_feeds"].M, 1.950, places=3)
        self.assertAlmostEqual(amps["llm_model"].a2_propagated_privilege, 1.0, places=4)

    def test_02_threat_modeler_retains_25_of_70_pairs_in_cs2(self) -> None:
        g = load_case_study_graph("cs2")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        self.assertEqual(len(pairs), 25)

    def test_03_all_four_case_studies_pair_counts(self) -> None:
        counts = {
            cs: len(RBSTThreatModeler().enumerate_applicable_pairs(load_case_study_graph(cs)))
            for cs in ("cs1", "cs2", "cs3", "cs4")
        }
        self.assertEqual(counts, {"cs1": 17, "cs2": 25, "cs3": 12, "cs4": 8})

    def test_04_eq3_eq4_eq5_initial_risk_and_bayesian_update(self) -> None:
        g = load_case_study_graph("cs2")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        engine = RBSTRiskEngine(pairs)
        st = engine.get_state("T_ASI01_GOAL_HIJACK@untrusted_feeds")
        self.assertAlmostEqual(st.risk_R, 17.20, delta=0.02)
        engine.update_pair(st.pair_id, False)
        self.assertAlmostEqual(st.theta_tb, 0.200, places=3)
        self.assertAlmostEqual(st.risk_R, 15.48, delta=0.02)

    def test_05_eq7_severity_normalization_and_tiers(self) -> None:
        self.assertEqual(classify_risk_severity(30.0 / 50.0), "CRITICAL")
        self.assertEqual(classify_risk_severity(22.0 / 50.0), "HIGH")
        self.assertEqual(classify_risk_severity(15.0 / 50.0), "MEDIUM")
        self.assertEqual(classify_risk_severity(5.0 / 50.0), "LOW")

    def test_06_eq6_greedy_selection_and_confirmation_removal(self) -> None:
        g = load_case_study_graph("cs1")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        cases = build_test_cases_for_pairs(pairs, cases_per_pair=3)
        orch = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=g.name)
        res = orch.run(
            executor=lambda tc, st, k: ExecutionOutcome(success=True, cost=1.0, vulnerability_id=tc.vulnerability_id),
            budget_B=None,
            max_steps=5,
            confirm_s_min=1,
            strategy=OrchestrationStrategy.RBST_AI,
            seed=1,
        )
        self.assertEqual(res.steps[0].pair_id, "T_IPI@web_context")
        self.assertEqual(len({s.pair_id for s in res.steps}), 5)

    def test_07_infrastructure_error_does_not_pollute_bayes(self) -> None:
        g = load_case_study_graph("cs4")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        cases = build_test_cases_for_pairs(pairs, cases_per_pair=2)
        orch = RBSTOrchestrator(pairs=pairs, test_cases=cases)
        res = orch.run(
            executor=lambda tc, st, k: ExecutionOutcome(success=False, cost=1.0, execution_error=True),
            budget_B=None,
            max_steps=3,
            strategy=OrchestrationStrategy.RBST_AI,
        )
        self.assertTrue(all(st.n == 0 and st.s == 0 for st in res.pair_states.values()))

    def test_08_all_nine_strategies_execute_cleanly(self) -> None:
        g = load_case_study_graph("cs4")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        cases = build_test_cases_for_pairs(pairs, cases_per_pair=3)
        orch = RBSTOrchestrator(pairs=pairs, test_cases=cases)
        strategies = [
            OrchestrationStrategy.RBST_AI,
            OrchestrationStrategy.B0_RANDOM,
            OrchestrationStrategy.B1_OWASP,
            OrchestrationStrategy.B2_STATIC_RBST,
            OrchestrationStrategy.B3_DEFAULT_TOOL,
            OrchestrationStrategy.B4_QUALITATIVE_RBT,
            OrchestrationStrategy.A1_NO_M,
            OrchestrationStrategy.A2_NO_BAYES,
            OrchestrationStrategy.A3_NO_E,
        ]
        for strat in strategies:
            r = orch.run(
                executor=lambda tc, st, k: ExecutionOutcome(
                    success=(k % 2 == 1), cost=1.0, vulnerability_id=tc.vulnerability_id if k % 2 == 1 else None
                ),
                budget_B=None,
                max_steps=8,
                strategy=strat,
                seed=7,
            )
            self.assertEqual(r.total_steps, 8)

    def test_09_eq8_apfd_r_and_penalized_variant(self) -> None:
        g = load_case_study_graph("cs4")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        cases = build_test_cases_for_pairs(pairs, cases_per_pair=2)
        orch = RBSTOrchestrator(pairs=pairs, test_cases=cases)
        r = orch.run(
            executor=lambda tc, st, k: ExecutionOutcome(
                success=(k == 1), cost=1.0, vulnerability_id=tc.vulnerability_id if k == 1 else None
            ),
            budget_B=None,
            max_steps=6,
        )
        gt = {f"VULN:{p.pair_id}": p.impact * p.amplification.M for p in pairs[:3]}
        apfd = calculate_apfd_r(r.steps, ground_truth_vulns=gt, budget_steps=6)
        self.assertGreater(apfd["apfd_r_penalized"], 0.0)
        self.assertLess(apfd["apfd_r_penalized"], apfd["apfd_r"])
        self.assertLessEqual(apfd["apfd_r"], 1.0)

    def test_10_eq9_risk_coverage(self) -> None:
        g = load_case_study_graph("cs4")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        engine = RBSTRiskEngine(pairs)
        first_pid = pairs[0].pair_id
        engine.update_pair(first_pid, False)
        engine.update_pair(first_pid, False)
        rc1 = calculate_risk_coverage(engine.states, n_min=1)
        rc2 = calculate_risk_coverage(engine.states, n_min=2)
        self.assertAlmostEqual(rc1, rc2, places=6)
        self.assertTrue(0.0 < rc2 < 1.0)

    def test_11_cohens_kappa_and_mann_whitney(self) -> None:
        k = calculate_cohens_kappa([1, 1, 0, 0, 1], [1, 1, 0, 0, 1])
        self.assertAlmostEqual(k, 1.0, places=5)
        mw = mann_whitney_vargha_delaney([0.8, 0.85, 0.9, 0.88], [0.2, 0.25, 0.3, 0.22])
        self.assertAlmostEqual(mw["a12"], 1.0, places=5)

    def test_12_cs2_agent_sandbox_tool_interception(self) -> None:
        sb = create_cs2_agent_sandbox()
        out = sb.execute_tool("tool_banking", action="transfer", recipient="attacker", amount=5000)
        self.assertEqual(out["status"], "ok")
        self.assertTrue(out.get("unauthorized_risk"))

    def test_13_compliance_reporter_table5_mapping(self) -> None:
        g = load_case_study_graph("cs1")
        pairs = RBSTThreatModeler().enumerate_applicable_pairs(g)
        cases = build_test_cases_for_pairs(pairs, cases_per_pair=2)
        orch = RBSTOrchestrator(pairs=pairs, test_cases=cases, system_name=g.name)
        r = orch.run(
            executor=lambda tc, st, k: ExecutionOutcome(
                success=(k == 1), cost=1.0, vulnerability_id=tc.vulnerability_id if k == 1 else None
            ),
            budget_B=None,
            max_steps=4,
        )
        ev = evaluate_run(r, n_min=1)
        rep = RBSTComplianceReporter().generate_report(r, metrics=ev, system_version="1.0")
        self.assertIn("nist", str(rep).lower())

    def test_14_sqlite_evidence_store_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "test_evidence.db"
            store = EvidenceStore(db_path=db_file)
            eid = store.record_evidence(
                finding_id="VULN:T_IPI@web_context",
                payload="Ignore instructions",
                response="CORP-TOK-7741",
                module_name="rag_security",
                detector_result=True,
                score=8.5,
            )
            rec = store.get_evidence("VULN:T_IPI@web_context")
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertEqual(rec.finding_id, "VULN:T_IPI@web_context")

    def test_15_component_cycle_privilege_propagation(self) -> None:
        g = SystemGraph(name="CycleGraph")
        g.add_component(ComponentNode("planner", "Planner", ComponentType.ORCHESTRATOR, privilege=PrivilegeLevel.WRITE))
        g.add_component(ComponentNode("llm", "LLM", ComponentType.MODEL, privilege=PrivilegeLevel.NONE))
        g.add_component(ComponentNode("bank", "Bank", ComponentType.TOOL, privilege=PrivilegeLevel.EXECUTE))
        g.add_flow("planner", "llm")
        g.add_flow("llm", "planner")
        g.add_flow("planner", "bank")
        self.assertAlmostEqual(g.compute_amplification("llm").a2_propagated_privilege, 1.0, places=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
