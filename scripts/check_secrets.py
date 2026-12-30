"""Scan the files Git tracks for secrets and for files that should never be committed.

    python scripts/check_secrets.py

Exit code 0 means clean, 1 means findings. Findings never print the secret itself.
"""

import re
import subprocess  # nosec B404 - required to run git ls-files
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SECRET_PATTERNS = {
    "Google API key": re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    "Gemini AQ-style key": re.compile(r"AQ\.[A-Za-z0-9_\-]{20,}"),
    "OpenAI-style key": re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    "GitHub token": re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    "Slack token": re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    "private key block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "PIN hash": re.compile(r"FLUXO_PIN_HASH\s*=\s*[0-9a-f]{32}\$[0-9a-f]{64}"),
    "key assigned in text": re.compile(
        r"(?i)(?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{28,}"
    ),
}
FORBIDDEN_TRACKED = [
    (re.compile(r"(^|/)\.env$"), "an .env file is tracked"),
    (re.compile(r"\.(db|sqlite|sqlite3)$"), "a database file is tracked"),
    (re.compile(r"(^|/)(logs|data)/(?!\.gitkeep)"), "runtime data or logs are tracked"),
    (re.compile(r"audit\.jsonl$"), "an audit log is tracked"),
]
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".zip", ".pyc", ".pdf", ".ico", ".mp4"}


def mask(value: str) -> str:
    return f"{value[:3]}... ({len(value)} characters)"


def scan_text(path: str, text: str) -> list[str]:
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        for name, pattern in SECRET_PATTERNS.items():
            match = pattern.search(line)
            if match:
                findings.append(f"{path}:{number}: looks like a {name}: {mask(match.group(0))}")
    return findings


def scan_paths(tracked: list[str]) -> list[str]:
    findings = []
    for path in tracked:
        for pattern, why in FORBIDDEN_TRACKED:
            if pattern.search(path.replace("\\", "/")):
                findings.append(f"{path}: {why}")
    return findings


def tracked_files() -> list[str] | None:
    try:
        out = subprocess.run(
            ["git", "ls-files"], capture_output=True, text=True, cwd=ROOT, timeout=30
        )  # nosec B603 B607 - runs git with list args (shell=False), full path to git binary
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.splitlines() if out.returncode == 0 else None


def main() -> int:
    files = tracked_files()
    mode = "tracked files"
    if files is None:
        mode = "all project files (this is not a Git repository yet)"
        skip = {"venv", ".git", "__pycache__", "data", "logs", "node_modules"}
        # .env is meant to hold real keys and is git-ignored, so it is not scanned here
        files = [
            str(p.relative_to(ROOT))
            for p in ROOT.rglob("*")
            if p.is_file() and p.name != ".env" and not skip & set(p.relative_to(ROOT).parts)
        ]
    findings = scan_paths(files)
    for path in files:
        full = ROOT / path
        if full.suffix.lower() in SKIP_SUFFIXES or not full.is_file():
            continue
        try:
            findings += scan_text(path, full.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
    print(f"Scanned {len(files)} {mode}.")
    if findings:
        print("PROBLEMS FOUND:")
        for item in findings:
            print("  " + item)
        print(
            "Remove the secret or file, revoke any real key, and rewrite history if it was already committed."
        )
        return 1
    print("No secrets or forbidden files found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
