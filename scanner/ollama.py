"""Ollama integration for file analysis."""

from __future__ import annotations

import json

import requests

from scanner.constants import OLLAMA_BASE_URL, SYSTEM_PROMPT


def ensure_ollama_ready(model: str) -> None:
    """Verify Ollama is reachable before scanning."""
    try:
        response = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
        response.raise_for_status()
    except requests.exceptions.ConnectionError as error:
        raise RuntimeError(
            f"Cannot reach Ollama at {OLLAMA_BASE_URL}. Start it with `ollama serve`."
        ) from error
    except requests.exceptions.RequestException as error:
        raise RuntimeError(f"Failed to query Ollama: {error}") from error

    models = [entry.get("name", "") for entry in response.json().get("models", [])]
    if not any(model.split(":")[0] in available for available in models):
        available_models = ", ".join(models) if models else "none"
        raise RuntimeError(
            f"Model '{model}' is not available locally. Available models: {available_models}."
        )


def analyze_file_content(model: str, filename: str, content: str) -> list[dict]:
    """Send one file to Ollama and return normalized findings."""
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "Review this file for security issues.\n\n"
                    f"Filename: {filename}\n\n"
                    f"```\n{content}\n```"
                ),
            },
        ],
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 2048},
    }

    try:
        response = requests.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json=payload,
            timeout=240,
        )
        response.raise_for_status()
        raw_content = response.json()["message"]["content"].strip()
    except requests.exceptions.Timeout:
        return []
    except requests.exceptions.RequestException:
        return []
    except (KeyError, TypeError, ValueError):
        return []

    return _parse_findings(raw_content)


def _parse_findings(raw_content: str) -> list[dict]:
    """Extract and normalize findings from model output."""
    if raw_content.startswith("```"):
        parts = raw_content.split("```")
        raw_content = parts[1].lstrip("json").strip() if len(parts) > 1 else raw_content

    start = raw_content.find("[")
    end = raw_content.rfind("]")
    if start != -1 and end != -1:
        raw_content = raw_content[start : end + 1]

    try:
        findings = json.loads(raw_content)
    except json.JSONDecodeError:
        return []

    if not isinstance(findings, list):
        return []

    normalized_findings: list[dict] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue

        normalized_findings.append(
            {
                "vulnerability": str(finding.get("vulnerability", "Unknown")),
                "severity": str(finding.get("severity", "info")).lower(),
                "line_hint": str(finding.get("line_hint", "N/A")),
                "description": str(finding.get("description", "N/A")),
                "fix": str(finding.get("fix", "N/A")),
            }
        )

    return normalized_findings
