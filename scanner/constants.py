"""Shared constants used by the scanner."""

DEFAULT_MODEL = "qwen2.5:14b"
DEFAULT_OUTPUT_PATH = "security_report.md"
DEFAULT_TARGET = "./sample_vulnerable_repo"
OLLAMA_BASE_URL = "http://localhost:11434"
MAX_FILE_BYTES = 50_000

SCAN_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".java",
    ".php",
    ".rb",
    ".go",
    ".cs",
    ".env",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
}

SCAN_FILENAMES = {
    "package.json",
    "requirements.txt",
    ".env",
    "Dockerfile",
    "docker-compose.yml",
    ".npmrc",
    "Pipfile",
    "Gemfile",
    "pom.xml",
    "build.gradle",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".idea",
    ".vscode",
    "vendor",
}

SYSTEM_PROMPT = """\
You are a Senior Application Security Engineer.

Review the provided file for security vulnerabilities, secrets exposure, weak cryptography,
unsafe execution patterns, and other insecure implementation choices.

Rules:
1. Respond only with a raw JSON array.
2. Each item must contain exactly these keys:
   - vulnerability
   - severity
   - line_hint
   - description
   - fix
3. Severity must be one of: critical, high, medium, low, info.
4. If the file appears safe, return [].
"""
