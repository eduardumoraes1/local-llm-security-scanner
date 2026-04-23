"""Markdown report generation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass(frozen=True)
class ReportContext:
    """Metadata required to render a scan report."""

    target: str
    model: str
    files_scanned: int


def render_markdown_report(all_findings: dict[str, list[dict]], context: ReportContext) -> str:
    """Render the scan results as Markdown."""
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    total_findings = 0

    for findings in all_findings.values():
        total_findings += len(findings)
        for finding in findings:
            severity = finding.get("severity", "info")
            if severity in counts:
                counts[severity] += 1

    lines = [
        "# Security Scan Report",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Scan date | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} |",
        f"| Target | `{context.target}` |",
        f"| Model | `{context.model}` |",
        f"| Files scanned | {context.files_scanned} |",
        f"| Total findings | {total_findings} |",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]

    for severity in SEVERITY_ORDER:
        lines.append(f"| {severity.capitalize()} | {counts[severity]} |")

    lines.extend(["", "## Findings by File", ""])

    for file_path in sorted(all_findings):
        findings = _sort_findings(all_findings[file_path])
        relative_path = _safe_relative_path(Path(file_path), Path(context.target))
        lines.append(f"### `{relative_path}`")
        lines.append("")

        if not findings:
            lines.extend(["No findings.", ""])
            continue

        for index, finding in enumerate(findings, start=1):
            lines.extend(
                [
                    f"#### {index}. {finding['vulnerability']}",
                    "",
                    f"- Severity: {finding['severity']}",
                    f"- Line(s): {finding['line_hint']}",
                    f"- Description: {finding['description']}",
                    f"- Fix: {finding['fix']}",
                    "",
                ]
            )

    return "\n".join(lines).strip() + "\n"


def _sort_findings(findings: list[dict]) -> list[dict]:
    """Sort findings by severity."""
    return sorted(
        findings,
        key=lambda finding: SEVERITY_ORDER.index(finding.get("severity", "info"))
        if finding.get("severity", "info") in SEVERITY_ORDER
        else len(SEVERITY_ORDER),
    )


def _safe_relative_path(path: Path, root: Path) -> Path:
    """Return a relative path when possible."""
    try:
        return path.relative_to(root)
    except ValueError:
        return path
