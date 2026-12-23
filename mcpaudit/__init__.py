"""MCPAudit AI — audit MCP tool-server manifests before an agent connects.

Static, deterministic, stdlib-only analysis of Model Context Protocol
server manifests/configs: description prompt injection, hidden unicode,
tool-name shadowing, over-permissive scopes, weak/missing HTTP auth,
plaintext secrets, schema risks, dangerous tool combinations
(read+send exfiltration, shell+network), and missing rate-limit /
timeout / version-pinning declarations. Output is a documented 0-100
risk score, a grade, and a CONNECT / CONNECT WITH FIXES /
DO NOT CONNECT verdict with evidence and remediation per finding.
"""
from .auditor import AuditResult, audit, grade_for, score_findings, verdict_for
from .checks import Finding
from .evaluate import evaluate_corpus
from .parser import Manifest, ManifestError, Tool, load_manifest, parse_manifest

__version__ = "1.0.0"
__all__ = [
    "AuditResult", "Finding", "Manifest", "ManifestError", "Tool",
    "audit", "evaluate_corpus", "grade_for", "load_manifest",
    "parse_manifest", "score_findings", "verdict_for", "__version__",
]
