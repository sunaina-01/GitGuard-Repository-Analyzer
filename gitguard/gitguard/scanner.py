"""Local, read-only repository scanner for likely secrets and duplicate files."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from datetime import datetime, timezone

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".idea", ".vscode"}
MAX_TEXT_BYTES = 2_000_000

PATTERNS = {
    "AWS access key ID": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Private key header": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "Generic assignment": re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|password|token|access[_-]?key)\b\s*[:=]\s*['"]([^'"\s]{8,})['"]"""
    ),
    "GitHub token-like value": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
}

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".c", ".cpp", ".h", ".cs",
    ".go", ".rb", ".php", ".html", ".css", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".env", ".txt", ".md", ".sh", ".sql", ".xml", ".properties"
}

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()

def iter_files(root: Path):
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        # Avoid scanning our own generated reports if rerun in the same folder.
        if path.name in {"gitguard_report.json", "gitguard_findings.csv"}:
            continue
        yield path

def scan_repository(repo_path: Path):
    root = repo_path.resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Repository folder does not exist: {root}")

    files = list(iter_files(root))
    duplicate_groups = defaultdict(list)
    findings = []
    total_bytes = 0
    scanned_text_files = 0
    extension_counts = defaultdict(int)

    for path in files:
        relative = path.relative_to(root).as_posix()
        try:
            size = path.stat().st_size
            total_bytes += size
            extension_counts[path.suffix.lower() or "[no extension]"] += 1
            file_hash = sha256_file(path)
            duplicate_groups[file_hash].append(relative)

            if path.suffix.lower() not in TEXT_EXTENSIONS or size > MAX_TEXT_BYTES:
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            scanned_text_files += 1

            for line_number, line in enumerate(content.splitlines(), start=1):
                for label, pattern in PATTERNS.items():
                    if pattern.search(line):
                        findings.append({
                            "file": relative,
                            "line": line_number,
                            "type": label,
                            "note": "Potential match; verify manually. Secret value is intentionally not recorded."
                        })
        except (OSError, PermissionError):
            continue

    duplicates = [
        {"sha256": digest, "files": paths, "count": len(paths)}
        for digest, paths in duplicate_groups.items() if len(paths) > 1
    ]

    return {
        "tool": "GitGuard",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": str(root),
        "summary": {
            "files_found": len(files),
            "text_files_scanned": scanned_text_files,
            "total_size_bytes": total_bytes,
            "potential_secret_matches": len(findings),
            "duplicate_file_groups": len(duplicates),
        },
        "file_types": dict(sorted(extension_counts.items())),
        "potential_secret_findings": findings,
        "duplicate_files": duplicates,
        "limitations": [
            "Pattern-based checks can produce false positives and miss secrets.",
            "This tool does not contact GitHub or any remote service.",
            "This tool is a learning aid, not a substitute for professional security scanning.",
        ],
    }

def write_reports(result, output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "gitguard_report.json"
    csv_path = output_dir / "gitguard_findings.csv"
    json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["file", "line", "type", "note"])
        writer.writeheader()
        writer.writerows(result["potential_secret_findings"])
    return json_path, csv_path

def main():
    parser = argparse.ArgumentParser(description="Scan a local project folder for potential secrets and duplicate files.")
    parser.add_argument("repository", help="Path to the local repository folder to scan")
    parser.add_argument("--output", default="gitguard-output", help="Folder for generated reports")
    args = parser.parse_args()

    try:
        result = scan_repository(Path(args.repository))
        json_path, csv_path = write_reports(result, Path(args.output))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))

    print("\n=== GitGuard scan summary ===")
    for key, value in result["summary"].items():
        print(f"{key.replace('_', ' ').title()}: {value}")
    print(f"\nJSON report: {json_path.resolve()}")
    print(f"CSV findings: {csv_path.resolve()}")
    print("\nNote: findings are potential matches and require manual verification.")

if __name__ == "__main__":
    main()
