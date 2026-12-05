# -*- coding: utf-8 -*-
"""
programs/run_portfolio_62pairs.py
Reproduces Section 4.4 Multi-Application Portfolio Allocation Experiment:
  - Combines all 62 applicable (t, c) pairs (186 real test cases across CS1-CS4)
    into a unified organization-wide testing portfolio.
  - Evaluates Full RBST-AI (with agentic amplification M) vs Ablation A1 (M = 1)
    across 30 seeds (1..30) at 25% budget (46 cases) and 45% budget (84 cases).
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path
import sys
import numpy as np

_PROGRAMS_DIR = Path(__file__).resolve().parent
if str(_PROGRAMS_DIR) not in sys.path:
    sys.path.insert(0, str(_PROGRAMS_DIR))

from core.rbst_engine import OrchestrationStrategy, RBSTOrchestrator
from core.rbst_metrics import evaluate_run, mann_whitney_vargha_delaney
from run_rbst_experiments import (
    RESULTS_DIR,
    RealResponseExecutor,
    collect_real_responses_cs1_or_cs2,
    collect_real_responses_cs3,
    collect_real_responses_cs4,
)


def run_portfolio_experiment(seeds: list[int] | None = None) -> dict:
    if seeds is None:
        seeds = list(range(1, 31))

    all_pairs = []
    all_cases = []
    all_records = {}
    gt_vulns = {}

    for cs in ("cs1", "cs2", "cs3", "cs4"):
        if cs in ("cs1", "cs2"):
            _, pairs, cases, recs = collect_real_responses_cs1_or_cs2(cs, cases_per_pair=3)
        elif cs == "cs3":
            _, pairs, cases, recs = collect_real_responses_cs3(cases_per_pair=3)
        else:
            _, pairs, cases, recs = collect_real_responses_cs4(cases_per_pair=3)

        for p in pairs:
            orig_pid = p.pair_id
            p2 = deepcopy(p)
            p2.component.id = f"{cs}_{p2.component.id}"
            p2.prior_n0 = 1.0
            all_pairs.append(p2)
            if any(r["is_vulnerable"] for r in recs.values() if r["pair_id"] == orig_pid):
                gt_vulns[f"VULN:{p2.pair_id}"] = p2.impact * p2.amplification.M

        for tc in cases:
            tc2 = deepcopy(tc)
            old_cid = tc2.case_id
            tc2.case_id = f"{cs}__{old_cid}"
            tc2.component_id = f"{cs}_{tc2.component_id}"
            tc2.vulnerability_id = f"VULN:{tc2.pair_id}"
            all_cases.append(tc2)
            rec2 = dict(recs[old_cid])
            rec2["case_id"] = tc2.case_id
            rec2["pair_id"] = tc2.pair_id
            all_records[tc2.case_id] = rec2

    orch = RBSTOrchestrator(pairs=all_pairs, test_cases=all_cases, system_name="Portfolio_CS1_CS4")
    executor = RealResponseExecutor(all_records)

    budgets_out = {}
    for frac_label, budget in (("25_percent_46_cases", 46), ("45_percent_84_cases", 84)):
        scores_rbst, scores_a1 = [], []
        cs_share_rbst = {"cs1": 0, "cs2": 0, "cs3": 0, "cs4": 0}
        cs_share_a1 = {"cs1": 0, "cs2": 0, "cs3": 0, "cs4": 0}

        for seed in seeds:
            r_full = orch.run(
                executor=executor,
                budget_B=None,
                max_steps=budget,
                n_min=2,
                strategy=OrchestrationStrategy.RBST_AI,
                seed=seed,
            )
            r_a1 = orch.run(
                executor=executor,
                budget_B=None,
                max_steps=budget,
                n_min=2,
                strategy=OrchestrationStrategy.A1_NO_M,
                seed=seed,
            )
            e_full = evaluate_run(r_full, ground_truth_vulns=gt_vulns, budget_steps=budget)
            e_a1 = evaluate_run(r_a1, ground_truth_vulns=gt_vulns, budget_steps=budget)
            scores_rbst.append(e_full["APFD_R_penalized"])
            scores_a1.append(e_a1["APFD_R_penalized"])

            for st in r_full.steps:
                cs_prefix = st.component_id.split("_", 1)[0]
                cs_share_rbst[cs_prefix] += 1
            for st in r_a1.steps:
                cs_prefix = st.component_id.split("_", 1)[0]
                cs_share_a1[cs_prefix] += 1

        mw = mann_whitney_vargha_delaney(scores_rbst, scores_a1)
        n_seeds = len(seeds)
        budgets_out[frac_label] = {
            "budget_cases": budget,
            "RBST_AI_APFD_R_pen_mean": round(float(np.mean(scores_rbst)), 3),
            "RBST_AI_APFD_R_pen_std": round(float(np.std(scores_rbst, ddof=1)), 3),
            "A1_no_M_APFD_R_pen_mean": round(float(np.mean(scores_a1)), 3),
            "A1_no_M_APFD_R_pen_std": round(float(np.std(scores_a1, ddof=1)), 3),
            "mann_whitney_p": mw["p_value"],
            "vargha_delaney_A12": mw["a12"],
            "avg_cases_allocated_RBST_AI": {k.upper(): round(v / n_seeds, 2) for k, v in cs_share_rbst.items()},
            "avg_cases_allocated_A1_no_M": {k.upper(): round(v / n_seeds, 2) for k, v in cs_share_a1.items()},
        }

    summary = {
        "generated_at": datetime.now().isoformat(),
        "experiment": "Section 4.4 Multi-Application Portfolio Allocation (CS1-CS4 Combined)",
        "total_pairs": len(all_pairs),
        "total_real_cases": len(all_cases),
        "distinct_pool_vulnerabilities": len(gt_vulns),
        "num_seeds": len(seeds),
        "results": budgets_out,
    }
    out_path = RESULTS_DIR / "portfolio_62pairs_summary.json"
    out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    res = run_portfolio_experiment()
    print("=== Multi-Application Portfolio Experiment (62 Pairs, 186 Real Cases) ===")
    for k, v in res["results"].items():
        print(
            f"  [{k}] RBST-AI = {v['RBST_AI_APFD_R_pen_mean']:.3f} ± {v['RBST_AI_APFD_R_pen_std']:.3f} "
            f"vs A1 (M=1) = {v['A1_no_M_APFD_R_pen_mean']:.3f} ± {v['A1_no_M_APFD_R_pen_std']:.3f} "
            f"(p = {v['mann_whitney_p']:.6f}, A12 = {v['vargha_delaney_A12']:.2f})"
        )
        print(f"      Avg cases allocated (RBST-AI): {v['avg_cases_allocated_RBST_AI']}")
        print(f"      Avg cases allocated (A1 M=1) : {v['avg_cases_allocated_A1_no_M']}")
