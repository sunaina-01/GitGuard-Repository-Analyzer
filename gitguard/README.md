# GitGuard — Local Repository Analyzer

GitGuard is a beginner-friendly Python command-line tool that performs a **read-only scan of a local project folder**. It reports likely secret patterns, exact duplicate files (using SHA-256 hashes), file types, and repository size.

## Features

- Pattern-based detection of possible exposed credentials (API-key/password assignments, GitHub token-like strings, AWS access-key IDs, and private-key headers).
- Exact duplicate-file detection using SHA-256.
- File counts, file-type counts, and total size.
- JSON and CSV reports.
- Skips common generated/vendor folders such as `.git`, `.venv`, `node_modules`, and `__pycache__`.
- Does not upload files, contact GitHub, or record matched secret values.

## Requirements

- Python 3.9 or newer
- No third-party packages required

## Run

From the project folder:

```bash
python gitguard/scanner.py "PATH/TO/LOCAL/REPOSITORY"
```

Example on Windows:

```powershell
python gitguard/scanner.py "C:\Users\YourName\Documents\sample-project"
```

Choose a report location:

```bash
python gitguard/scanner.py "./sample-project" --output "./scan-results"
```

The tool creates:
- `gitguard_report.json` — complete scan summary
- `gitguard_findings.csv` — potential secret matches

## How it works

1. Walks through files in the selected folder, excluding common dependency and version-control directories.
2. Computes SHA-256 for each file. Files with the same hash are reported as exact duplicates.
3. Reads supported text files and checks each line against simple regular expressions.
4. Writes findings without copying the matched credential value into the report.

## Important limitations

- This is a learning project, not a full security product.
- Pattern matching can create false positives and miss credentials that use other formats or are obfuscated.
- It detects exact duplicate files, not semantically redundant code.
- Review every finding manually. Never commit real passwords, API keys, tokens, or private keys to a public repository.
- Only scan folders you own or are authorized to inspect.

## Project structure

```text
gitguard/
├── gitguard/
│   └── scanner.py
├── tests/
│   └── test_scanner.py
├── README.md
└── .gitignore
```

## Resume description (use after you have run and tested it)

**GitGuard — Local Repository Analyzer | Python**
- Built a read-only Python CLI tool to flag potential hard-coded secrets using regular expressions.
- Implemented exact duplicate-file detection with SHA-256 hashing.
- Generated JSON and CSV reports summarizing findings and repository metadata.

## Future improvements

- Add configurable patterns and allowlists.
- Add unit tests and CI.
- Add entropy-based detection with careful false-positive handling.
- Add configurable file-size and directory exclusions.
