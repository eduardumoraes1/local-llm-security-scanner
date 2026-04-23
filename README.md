# Local LLM Security Scanner

![Python](https://img.shields.io/badge/python-3.9+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Local AI](https://img.shields.io/badge/AI-local-orange)

Security scanning for source code using a local LLM through Ollama. It reviews repositories offline, identifies common vulnerability patterns, and writes a Markdown report without sending code to any external service.

Local-first, simple to run, and built for developers who want AI-assisted review without cloud exposure.

## Features

- Local-only scanning with Ollama
- Detects common code security issues and insecure patterns
- Highlights hardcoded secrets, unsafe execution, and weak crypto usage
- Supports local folders and Git repository URLs
- Keeps source code on your machine

## How It Works

The scanner walks a repository, selects common source and configuration files, and sends each file to a local Ollama model for review. The response is normalized into structured findings and written to a single Markdown report.

In practice, it is a lightweight combination of:

- Local LLM analysis for contextual review
- File selection rules for common application and config formats

## Disclaimer

LLM-based security analysis is useful for triage, review assistance, and surfacing suspicious patterns. It is not a substitute for a real security review.

- Findings can include false positives
- Real vulnerabilities can be missed
- Results are model-dependent and not fully deterministic
- High-confidence findings should still be manually verified

Use this tool as an assistant, not as a final authority

## Installation

### Requirements

- Python 3.9+
- Ollama installed and running locally
- A local model such as `qwen2.5:14b`

### Setup

```bash
git clone https://github.com/your-username/local-llm-security-scanner.git
cd local-llm-security-scanner
pip install -r requirements.txt
ollama pull qwen2.5:14b
ollama serve
```

### First Run

Once Ollama is running and the model is available locally:

```bash
python -m cli
```

This scans the included `sample_vulnerable_repo` and writes `security_report.md` in the project root.

## Usage

Basic command:

```bash
python -m cli [target] [--model MODEL] [--output FILE]
```

Scan the included demo repository:

```bash
python -m cli
```

Scan a local project:

```bash
python -m cli /path/to/repository
```

Scan a Git repository directly:

```bash
python -m cli https://github.com/example/project.git
```

Use a different model and report path:

```bash
python -m cli --model qwen2.5:7b --output report.md .
```

Show help:

```bash
python -m cli --help
```

## Example Output

```text
Target: /path/to/repository
Files scanned: 7
Total findings: 14
Report written to: /path/to/repository/security_report.md
```

Example report excerpt:

```markdown
### `app.py`

#### 1. SQL Injection

- Severity: high
- Line(s): 42-48
- Description: User-controlled input is concatenated into a SQL query.
- Fix: Use parameterized queries or an ORM.
```

## What It Detects

- SQL injection and unsafe query construction
- Hardcoded secrets and credentials
- Risky execution patterns such as `eval` and `shell=True`
- Weak or insecure cryptographic practices
- Suspicious configuration and code security issues surfaced by the model

## Project Structure

```text
local-llm-security-scanner/
├── cli/
│   ├── __main__.py
│   └── main.py
├── scanner/
│   ├── constants.py
│   ├── discovery.py
│   ├── ollama.py
│   ├── reporting.py
│   └── service.py
├── utils/
│   └── git.py
├── sample_vulnerable_repo/
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Limitations

- LLM-based analysis is not deterministic and is not a substitute for a full security review.
- Findings may include false positives or miss real issues.
- Large repositories and large files can be slow to scan with local models.
- Dependency CVE resolution is not included in this minimal version.

## Roadmap

- Add severity filtering
- Add JSON or SARIF output
- Add optional regex prechecks for secrets and dangerous patterns
- Improve chunking for large files

## License

MIT. See [LICENSE](LICENSE).
