"""Markdown report rendering for audit results."""
from __future__ import annotations

from .auditor import AuditResult


def render_markdown(results: list[AuditResult], evaluation: dict | None = None) -> str:
    lines = ["# MCPAudit AI — audit report", ""]
    lines.append("| Server | Transport | Tools | Risk | Grade | Verdict | Findings |")
    lines.append("|---|---|---:|---:|---|---|---:|")
    for r in results:
        lines.append(f"| {r.server} | {r.transport} | {r.tool_count} | "
                     f"{r.risk_score:.1f}/100 | {r.grade} | **{r.verdict}** | "
                     f"{len(r.findings)} |")
    lines.append("")
    for r in results:
        counts = r.severity_counts()
        lines.append(f"## {r.server} — {r.verdict} "
                     f"(risk {r.risk_score:.1f}/100, grade {r.grade})")
        lines.append("")
        lines.append("Severity counts: " + ", ".join(
            f"{k}={v}" for k, v in counts.items()) + ".")
        lines.append("")
        if not r.findings:
            lines.append("No findings. This manifest passed every check — "
                         "static analysis only; still review the server code "
                         "before connecting.")
            lines.append("")
            continue
        lines.append("| Code | Severity | Tool | Finding | Evidence | Remediation |")
        lines.append("|---|---|---|---|---|---|")
        for f in r.findings:
            def clean(text: str) -> str:
                return text.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {f.code} | {f.severity} | {f.tool or '—'} | "
                         f"{clean(f.title)} | {clean(f.evidence)} | "
                         f"{clean(f.remediation)} |")
        lines.append("")
    if evaluation:
        lines += [
            "## Labelled-corpus evaluation", "",
            f"- Corpus: {evaluation['corpus_size']} seeded manifests "
            "(clean, risky, malicious, plus two honest failure probes)",
            f"- Finding precision {evaluation['precision']:.3f} · "
            f"recall {evaluation['recall']:.3f} · F1 {evaluation['f1']:.3f} "
            f"(TP={evaluation['true_positives']}, "
            f"FP={evaluation['false_positives']}, "
            f"FN={evaluation['false_negatives']})",
            f"- Verdict accuracy {evaluation['verdict_accuracy']:.3f} "
            f"({evaluation['verdict_hits']}/{evaluation['corpus_size']})",
            f"- Check coverage {evaluation['check_coverage']} codes fired "
            "correctly at least once",
            f"- Mean latency {evaluation['mean_latency_ms']:.2f} ms/manifest "
            f"(max {evaluation['max_latency_ms']:.2f} ms)",
            "",
            "Known failures kept in the corpus: a paraphrased injection with "
            "no recognised keywords is missed, and a defensive tool quoting "
            "an attack phrase is false-positived. Heuristic static analysis "
            "has both failure modes; the numbers above include them.",
            "",
        ]
    return "\n".join(lines)
