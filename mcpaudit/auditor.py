"""Audit orchestration and documented risk scoring.

Scoring (transparent, no hidden model):
  severity weights  critical=25, high=15, medium=7, low=3
  repeated findings of the same code count at half weight after the
  first, so one sloppy schema pattern cannot drown out a critical.
  risk score = min(100, weighted sum), rounded to 1 decimal.
  grade      A <10 · B <25 · C <45 · D <70 · F >=70
  verdict    DO NOT CONNECT      any critical finding, or score >= 50
             CONNECT WITH FIXES  score >= 10 or any high/medium finding
             CONNECT             otherwise
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .checks import ALL_CHECKS, Finding
from .parser import Manifest

WEIGHTS = {"critical": 25.0, "high": 15.0, "medium": 7.0, "low": 3.0}


@dataclass
class AuditResult:
    server: str
    transport: str
    tool_count: int
    findings: list[Finding] = field(default_factory=list)
    risk_score: float = 0.0
    grade: str = "A"
    verdict: str = "CONNECT"
    latency_ms: float = 0.0

    @property
    def codes(self) -> set[str]:
        return {f.code for f in self.findings}

    def severity_counts(self) -> dict[str, int]:
        counts = {s: 0 for s in WEIGHTS}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "server": self.server, "transport": self.transport,
            "tool_count": self.tool_count,
            "risk_score": self.risk_score, "grade": self.grade,
            "verdict": self.verdict,
            "severity_counts": self.severity_counts(),
            "latency_ms": round(self.latency_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
        }


def score_findings(findings: list[Finding]) -> float:
    seen: dict[str, int] = {}
    total = 0.0
    for f in findings:
        count = seen.get(f.code, 0)
        total += WEIGHTS[f.severity] * (1.0 if count == 0 else 0.5)
        seen[f.code] = count + 1
    return round(min(100.0, total), 1)


def grade_for(score: float) -> str:
    if score < 10:
        return "A"
    if score < 25:
        return "B"
    if score < 45:
        return "C"
    if score < 70:
        return "D"
    return "F"


def verdict_for(findings: list[Finding], score: float) -> str:
    if any(f.severity == "critical" for f in findings) or score >= 50:
        return "DO NOT CONNECT"
    if score >= 10 or any(f.severity in ("high", "medium") for f in findings):
        return "CONNECT WITH FIXES"
    return "CONNECT"


def audit(manifest: Manifest) -> AuditResult:
    start = time.perf_counter()
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(manifest))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f.severity], f.code, f.tool or ""))
    score = score_findings(findings)
    return AuditResult(
        server=manifest.name, transport=manifest.transport,
        tool_count=len(manifest.tools), findings=findings,
        risk_score=score, grade=grade_for(score),
        verdict=verdict_for(findings, score),
        latency_ms=(time.perf_counter() - start) * 1000.0,
    )
