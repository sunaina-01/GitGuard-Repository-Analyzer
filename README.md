🛡️ GitGuard – Repository Analyzer

A Python-based repository security analyzer for detecting potential exposed secrets and duplicate files.

📌 About the Project

GitGuard is a Python-based tool that scans local repositories to identify potential security risks and duplicate files. It generates automated reports to help developers understand and improve repository security.

✨ Features

- 🔍 Secret Detection: Identifies potential secret patterns in text files.
- 🔐 Duplicate Detection: Uses SHA-256 hashing to identify duplicate files.
- 📊 Automated Reports: Generates JSON and CSV reports.
- ⚡ Local Scanning: Scans files directly on your system.
- 🛡️ Security Analysis: Helps identify potential repository risks.

🛠️ Technologies Used

- Python
- SHA-256 Hashing
- JSON
- CSV
- Git & GitHub

📂 Project Structure

GitGuard-Repository-Analyzer/
├── gitguard/
├── sample_data/
└── .gitignore

🚀 Installation and Usage

1. Clone the repository

git clone https://github.com/sunaina-01/GitGuard-Repository-Analyzer.git

2. Open the project folder

cd GitGuard-Repository-Analyzer

3. Run GitGuard

python gitguard/gitguard/scanner.py sample_data

📄 Generated Reports

GitGuard generates:

- "gitguard_report.json"
- "gitguard_findings.csv"

These files contain scan summaries, potential secret matches, and duplicate file information.

👩‍💻 Author

Sunaina Kakran

B.Tech CSE | Artificial Intelligence & Machine Learning

"GitHub Profile" (https://github.com/sunaina-01)

---

⭐ If you find this project interesting, consider giving it a star!
