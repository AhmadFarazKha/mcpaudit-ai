"""Command-line interface.

  python -m mcpaudit audit <manifest.json> [--json]
  python -m mcpaudit audit-dir <folder> [--json]
  python -m mcpaudit evaluate [--json]

Exit codes: 0 = CONNECT / evaluation ran, 1 = CONNECT WITH FIXES,
2 = DO NOT CONNECT, 3 = input error. The exit code makes the auditor
usable as a CI gate before an agent is allowed to connect.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .auditor import AuditResult, audit
from .evaluate import evaluate_corpus
from .parser import ManifestError, load_manifest
from .report import render_markdown

_EXIT = {"CONNECT": 0, "CONNECT WITH FIXES": 1, "DO NOT CONNECT": 2}


def _print_result(result: AuditResult) -> None:
    counts = result.severity_counts()
    print(f"{result.server} ({result.transport}, {result.tool_count} tools)")
    print(f"  risk {result.risk_score:.1f}/100  grade {result.grade}  "
          f"verdict {result.verdict}")
    print("  findings: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    for f in result.findings:
        where = f" [{f.tool}]" if f.tool else ""
        print(f"  [{f.severity.upper():8s}] {f.code}{where} {f.title}")
        print(f"             evidence: {f.evidence}")
        print(f"             fix: {f.remediation}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpaudit",
                                     description="Audit MCP server manifests "
                                                 "before an agent connects.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_audit = sub.add_parser("audit", help="audit one manifest JSON file")
    p_audit.add_argument("path")
    p_audit.add_argument("--json", action="store_true")
    p_dir = sub.add_parser("audit-dir", help="audit every *.json in a folder")
    p_dir.add_argument("path")
    p_dir.add_argument("--json", action="store_true")
    p_dir.add_argument("--markdown", action="store_true")
    p_eval = sub.add_parser("evaluate", help="run the labelled corpus")
    p_eval.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.command == "audit":
            result = audit(load_manifest(args.path))
            if args.json:
                print(json.dumps(result.to_dict(), indent=2))
            else:
                _print_result(result)
            return _EXIT[result.verdict]
        if args.command == "audit-dir":
            folder = Path(args.path)
            files = sorted(folder.glob("*.json"))
            if not files:
                print(f"no .json manifests in {folder}", file=sys.stderr)
                return 3
            results = [audit(load_manifest(f)) for f in files]
            if args.json:
                print(json.dumps([r.to_dict() for r in results], indent=2))
            elif args.markdown:
                print(render_markdown(results))
            else:
                for r in results:
                    _print_result(r)
                    print()
            return max(_EXIT[r.verdict] for r in results)
        if args.command == "evaluate":
            ev = evaluate_corpus()
            if args.json:
                print(json.dumps(ev, indent=2))
            else:
                print(f"corpus {ev['corpus_size']} manifests · "
                      f"precision {ev['precision']:.3f} · "
                      f"recall {ev['recall']:.3f} · F1 {ev['f1']:.3f}")
                print(f"verdict accuracy {ev['verdict_accuracy']:.3f} "
                      f"({ev['verdict_hits']}/{ev['corpus_size']}) · "
                      f"check coverage {ev['check_coverage']} · "
                      f"mean latency {ev['mean_latency_ms']:.2f} ms/manifest")
                for row in ev["cases"]:
                    if not row["verdict_ok"] or row["expected_codes"] != row["got_codes"]:
                        print(f"  MISMATCH {row['label']}: expected "
                              f"{row['expected_codes']}/{row['expected_verdict']} "
                              f"got {row['got_codes']}/{row['verdict']}"
                              + (f" — {row['note']}" if row["note"] else ""))
            return 0
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
