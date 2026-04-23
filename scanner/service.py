"""High-level scan orchestration."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from scanner.discovery import collect_scannable_files
from scanner.ollama import analyze_file_content, ensure_ollama_ready
from scanner.reporting import ReportContext, render_markdown_report
from utils.git import clone_repository, is_git_url


@dataclass(frozen=True)
class ScanResult:
    """Summary returned by a completed scan."""

    target: str
    output_path: Path
    files_scanned: int
    total_findings: int


def run_scan(target: str, model: str, output_path: Path) -> ScanResult:
    """Execute a full scan and write the Markdown report."""
    ensure_ollama_ready(model)

    temporary_clone: Path | None = None
    scan_root: Path
    report_target = target

    if is_git_url(target):
        scan_root = clone_repository(target)
        temporary_clone = scan_root
    else:
        scan_root = Path(target).resolve()
        if not scan_root.exists():
            raise RuntimeError(f"Path does not exist: {scan_root}")
        if not scan_root.is_dir():
            raise RuntimeError(f"Target must be a directory: {scan_root}")
        report_target = str(scan_root)

    try:
        files = collect_scannable_files(scan_root)
        if not files:
            raise RuntimeError("No scannable files found.")

        all_findings: dict[str, list[dict]] = {}
        for file_path in files:
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                all_findings[str(file_path)] = []
                continue

            all_findings[str(file_path)] = analyze_file_content(
                model=model,
                filename=file_path.name,
                content=content,
            )

        report = render_markdown_report(
            all_findings=all_findings,
            context=ReportContext(
                target=report_target,
                model=model,
                files_scanned=len(files),
            ),
        )
        output_path.write_text(report, encoding="utf-8")

        return ScanResult(
            target=report_target,
            output_path=output_path.resolve(),
            files_scanned=len(files),
            total_findings=sum(len(findings) for findings in all_findings.values()),
        )
    finally:
        if temporary_clone is not None:
            shutil.rmtree(temporary_clone, ignore_errors=True)
