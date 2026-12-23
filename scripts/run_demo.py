#!/usr/bin/env python3
"""Run the MCPAudit AI demo: audit examples/, evaluate the labelled
corpus, and write real outputs (JSON + Markdown reports, risk chart,
findings-by-severity chart, CLI screenshot) into outputs/.

Every number in the images comes from the audit that just ran.
Requires Pillow for the images; the auditor itself is stdlib-only.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcpaudit import audit, evaluate_corpus, load_manifest  # noqa: E402
from mcpaudit.report import render_markdown  # noqa: E402

OUT = ROOT / "outputs"
BG = (13, 17, 23)
PANEL = (22, 27, 34)
TEXT = (230, 237, 243)
MUTED = (139, 148, 158)
GREEN = (63, 185, 80)
AMBER = (210, 153, 34)
RED = (248, 81, 73)
BLUE = (88, 166, 255)
SEVERITY_COLOURS = {"critical": RED, "high": (219, 109, 40),
                    "medium": AMBER, "low": BLUE}
VERDICT_COLOURS = {"CONNECT": GREEN, "CONNECT WITH FIXES": AMBER,
                   "DO NOT CONNECT": RED}


def _font(size: int, bold: bool = False):
    from PIL import ImageFont
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold
        else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold
        else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def risk_chart(results, evaluation) -> None:
    from PIL import Image, ImageDraw
    w, h = 1280, 720
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    d.text((48, 36), "MCPAudit AI — risk score by server", font=_font(34, True), fill=TEXT)
    d.text((48, 84), "0 = clean manifest · 100 = do not connect · static audit of examples/",
           font=_font(19), fill=MUTED)
    top, bottom, left, right = 150, 560, 90, 1230
    for grid in (0, 25, 50, 75, 100):
        y = bottom - (bottom - top) * grid / 100
        d.line([(left, y), (right, y)], fill=(48, 54, 61), width=1)
        d.text((left - 44, y - 10), str(grid), font=_font(17), fill=MUTED)
    slot = (right - left) / max(len(results), 1)
    for i, r in enumerate(results):
        x0 = left + i * slot + slot * 0.22
        x1 = left + (i + 1) * slot - slot * 0.22
        y = bottom - (bottom - top) * r.risk_score / 100
        colour = VERDICT_COLOURS[r.verdict]
        d.rounded_rectangle([x0, y, x1, bottom], radius=8, fill=colour)
        label = f"{r.risk_score:.1f}"
        d.text(((x0 + x1) / 2 - d.textlength(label, font=_font(26, True)) / 2,
                y - 38), label, font=_font(26, True), fill=TEXT)
        name = r.server
        d.text(((x0 + x1) / 2 - d.textlength(name, font=_font(18)) / 2,
                bottom + 14), name, font=_font(18), fill=TEXT)
        verdict = r.verdict
        d.text(((x0 + x1) / 2 - d.textlength(verdict, font=_font(17, True)) / 2,
                bottom + 42), verdict, font=_font(17, True), fill=colour)
    footer = (f"Labelled corpus: {evaluation['corpus_size']} manifests · "
              f"precision {evaluation['precision']:.3f} · "
              f"recall {evaluation['recall']:.3f} · "
              f"verdict accuracy {evaluation['verdict_accuracy']:.3f} · "
              f"check coverage {evaluation['check_coverage']}")
    d.text((48, h - 44), footer, font=_font(18), fill=MUTED)
    img.save(OUT / "risk_chart.png")


def severity_chart(results) -> None:
    from PIL import Image, ImageDraw
    w, h = 1280, 720
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    d.text((48, 36), "Findings by severity", font=_font(34, True), fill=TEXT)
    d.text((48, 84), "Every finding carries evidence + remediation in audit_report.md",
           font=_font(19), fill=MUTED)
    totals = {s: sum(r.severity_counts()[s] for r in results)
              for s in SEVERITY_COLOURS}
    peak = max(totals.values()) or 1
    top, bottom, left, right = 160, 540, 90, 1230
    slot = (right - left) / len(totals)
    for i, (severity, count) in enumerate(totals.items()):
        x0 = left + i * slot + slot * 0.24
        x1 = left + (i + 1) * slot - slot * 0.24
        y = bottom - (bottom - top) * count / peak
        d.rounded_rectangle([x0, y, x1, bottom], radius=8,
                            fill=SEVERITY_COLOURS[severity])
        d.text(((x0 + x1) / 2 - d.textlength(str(count), font=_font(30, True)) / 2,
                y - 44), str(count), font=_font(30, True), fill=TEXT)
        d.text(((x0 + x1) / 2 - d.textlength(severity, font=_font(20)) / 2,
                bottom + 16), severity, font=_font(20), fill=TEXT)
    per_server = "   ·   ".join(
        f"{r.server}: {len(r.findings)} findings" for r in results)
    d.text((48, h - 52), per_server, font=_font(18), fill=MUTED)
    img.save(OUT / "findings_by_severity.png")


def cli_image(results, evaluation) -> None:
    from PIL import Image, ImageDraw
    lines: list[tuple[str, tuple]] = [
        ("$ python -m mcpaudit audit-dir examples/", GREEN),
        ("", TEXT),
    ]
    for r in results:
        counts = r.severity_counts()
        lines.append((f"{r.server} ({r.transport}, {r.tool_count} tools)", TEXT))
        lines.append((f"  risk {r.risk_score:.1f}/100  grade {r.grade}  "
                      f"verdict {r.verdict}", VERDICT_COLOURS[r.verdict]))
        lines.append(("  findings: " + ", ".join(
            f"{k}={v}" for k, v in counts.items()), MUTED))
        for f in r.findings[:4]:
            lines.append((f"  [{f.severity.upper():8s}] {f.code} {f.title}",
                          SEVERITY_COLOURS[f.severity]))
        if len(r.findings) > 4:
            lines.append((f"  … +{len(r.findings) - 4} more in audit_report.md",
                          MUTED))
        lines.append(("", TEXT))
    lines.append(("$ python -m mcpaudit evaluate", GREEN))
    lines.append((f"corpus {evaluation['corpus_size']} manifests · "
                  f"precision {evaluation['precision']:.3f} · "
                  f"recall {evaluation['recall']:.3f} · "
                  f"F1 {evaluation['f1']:.3f}", TEXT))
    lines.append((f"verdict accuracy {evaluation['verdict_accuracy']:.3f} "
                  f"({evaluation['verdict_hits']}/{evaluation['corpus_size']}) · "
                  f"check coverage {evaluation['check_coverage']} · "
                  f"mean latency {evaluation['mean_latency_ms']:.2f} ms/manifest",
                  TEXT))
    lines.append(("known failures kept in: paraphrased injection missed, "
                  "quoted attack phrase false-positived", AMBER))

    line_h = 30
    w, h = 1280, max(560, 130 + line_h * len(lines))
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([24, 24, w - 24, h - 24], radius=14, fill=PANEL,
                        outline=(48, 54, 61), width=2)
    for i, colour in enumerate((RED, AMBER, GREEN)):
        d.ellipse([48 + i * 34, 44, 66 + i * 34, 62], fill=colour)
    d.text((170, 42), "MCPAudit AI — terminal", font=_font(19, True), fill=MUTED)
    y = 88
    for text, colour in lines:
        d.text((52, y), text, font=_font(19), fill=colour)
        y += line_h
    img.save(OUT / "cli_output.png")


def main() -> int:
    OUT.mkdir(exist_ok=True)
    files = sorted((ROOT / "examples").glob("*.json"))
    results = [audit(load_manifest(f)) for f in files]
    evaluation = evaluate_corpus()

    report = {
        "servers": [r.to_dict() for r in results],
        "evaluation": {k: v for k, v in evaluation.items() if k != "cases"},
        "evaluation_cases": evaluation["cases"],
    }
    (OUT / "audit_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8")
    (OUT / "audit_report.md").write_text(
        render_markdown(results, evaluation), encoding="utf-8")
    measured = {
        "examples": [{"server": r.server, "risk_score": r.risk_score,
                      "grade": r.grade, "verdict": r.verdict,
                      "findings": len(r.findings),
                      "severity_counts": r.severity_counts()}
                     for r in results],
        "corpus_size": evaluation["corpus_size"],
        "precision": evaluation["precision"], "recall": evaluation["recall"],
        "f1": evaluation["f1"],
        "verdict_accuracy": evaluation["verdict_accuracy"],
        "verdict_hits": evaluation["verdict_hits"],
        "check_coverage": evaluation["check_coverage"],
        "mean_latency_ms": evaluation["mean_latency_ms"],
        "max_latency_ms": evaluation["max_latency_ms"],
        "true_positives": evaluation["true_positives"],
        "false_positives": evaluation["false_positives"],
        "false_negatives": evaluation["false_negatives"],
    }
    (OUT / "measured.json").write_text(json.dumps(measured, indent=2),
                                       encoding="utf-8")
    risk_chart(results, evaluation)
    severity_chart(results)
    cli_image(results, evaluation)

    for r in results:
        print(f"{r.server}: risk {r.risk_score:.1f}/100 grade {r.grade} "
              f"{r.verdict} ({len(r.findings)} findings)")
    print(f"corpus {evaluation['corpus_size']} · precision "
          f"{evaluation['precision']:.3f} · recall {evaluation['recall']:.3f} · "
          f"verdict accuracy {evaluation['verdict_accuracy']:.3f} · "
          f"coverage {evaluation['check_coverage']} · mean latency "
          f"{evaluation['mean_latency_ms']:.2f} ms/manifest")
    print(f"wrote {OUT}/audit_report.json, audit_report.md, measured.json, "
          "risk_chart.png, findings_by_severity.png, cli_output.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
