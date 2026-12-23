"""Evaluation over the labelled corpus.

Metrics are computed over (case, finding-code) pairs: a code the auditor
emits that ground truth does not list is a false positive, a listed code
it misses is a false negative. Verdict accuracy, per-check coverage and
mean latency are reported alongside. Known failure probes stay in the
corpus, so the numbers are honest rather than flattering.
"""
from __future__ import annotations

import statistics

from .auditor import audit
from .checks import ALL_CODES
from .corpus import build_corpus
from .parser import parse_manifest


def evaluate_corpus(cases: list[dict] | None = None) -> dict:
    cases = cases if cases is not None else build_corpus()
    tp = fp = fn = 0
    verdict_hits = 0
    latencies: list[float] = []
    per_code: dict[str, dict[str, int]] = {
        code: {"tp": 0, "fp": 0, "fn": 0} for code in ALL_CODES}
    rows = []
    for case in cases:
        result = audit(parse_manifest(case["manifest"]))
        latencies.append(result.latency_ms)
        expected, got = case["expected_codes"], result.codes
        for code in expected & got:
            tp += 1
            per_code[code]["tp"] += 1
        for code in got - expected:
            fp += 1
            per_code[code]["fp"] += 1
        for code in expected - got:
            fn += 1
            per_code[code]["fn"] += 1
        verdict_ok = result.verdict == case["expected_verdict"]
        verdict_hits += int(verdict_ok)
        rows.append({
            "label": case["label"], "server": result.server,
            "expected_codes": sorted(expected), "got_codes": sorted(got),
            "expected_verdict": case["expected_verdict"],
            "verdict": result.verdict, "verdict_ok": verdict_ok,
            "risk_score": result.risk_score, "grade": result.grade,
            "note": case.get("note", ""),
        })
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    covered = sum(1 for c in ALL_CODES if per_code[c]["tp"] > 0)
    return {
        "corpus_size": len(cases),
        "true_positives": tp, "false_positives": fp, "false_negatives": fn,
        "precision": round(precision, 3), "recall": round(recall, 3),
        "f1": round(f1, 3),
        "verdict_accuracy": round(verdict_hits / len(cases), 3) if cases else 0.0,
        "verdict_hits": verdict_hits,
        "check_coverage": f"{covered}/{len(ALL_CODES)}",
        "checks_covered": covered, "checks_total": len(ALL_CODES),
        "mean_latency_ms": round(statistics.mean(latencies), 3) if latencies else 0.0,
        "max_latency_ms": round(max(latencies), 3) if latencies else 0.0,
        "per_code": per_code,
        "cases": rows,
    }
