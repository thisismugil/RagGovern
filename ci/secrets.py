"""Offline scan of distribution inputs. Output locations and detector names only."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

paths = [
    "src",
    "docs",
    "benchmarks",
    "examples",
    "tests",
    "schemas",
    ".github",
    "ci",
    "README.md",
    "pyproject.toml",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
]
cmd = [
    sys.executable,
    "-m",
    "detect_secrets",
    "scan",
    "-n",
    "--all-files",
    "--exclude-files",
    r"(__pycache__|quality\.lock$|\.pyc$)",
]
result = subprocess.run(
    [*cmd, *(p for p in paths if Path(p).exists())], capture_output=True, check=True
)
hits = json.loads(result.stdout)["results"]
# Reviewed keyword hits only. Bind each exemption to both path and exact line content.
# These are dummy credentials, an environment variable name and a risk taxonomy key.
reviewed = {
    "src/ragguard/risk.py": [
        "5f90dda86a2b047851f1c175294a11e10105614bf24a61d5fadc59d77f8045f6"  # pragma: allowlist secret - reviewed line digest
    ],
    "tests/test_assessment.py": [
        "d1e9c88666163a2803069fcf03c93b4781b1cb7d85840eb72d9e71df9f57717f"  # pragma: allowlist secret - reviewed line digest
    ],
    "tests/test_discovery.py": [
        "74efeb6533bf11dec89144571ec63d0d5bd92463a2f7109d8350950c22c4f509",  # pragma: allowlist secret - reviewed line digest
        "d5c602fb8b9f6c4cd46237d2ed27aadc168cfb85328f53993a563bc1b93da52c",  # pragma: allowlist secret - reviewed line digest
        "994e94d806007187c9c8b14ae7e2ee45892a5ca867037bf89af8fa2c2ae37db8",  # pragma: allowlist secret - reviewed line digest
    ],
    "tests/test_eval_inputs.py": [
        "9e35c9ae9c50f390f01684b051988c4156e0f8c7e446c2fa562c9f156c49b835"  # pragma: allowlist secret - reviewed line digest
    ],
    "tests/test_security.py": [
        "816279024b641993cb872a4fcb845e4c8a53e6ab59856b7f8d1d87f05332ba78"  # pragma: allowlist secret - reviewed line digest
    ],
}
unknown = 0
for path, items in hits.items():
    lines = Path(path).read_text(encoding="utf8").splitlines()
    for item in items:
        digest = hashlib.sha256(lines[item["line_number"] - 1].strip().encode()).hexdigest()
        if item["type"] == "Secret Keyword" and digest in reviewed.get(Path(path).as_posix(), []):
            continue
        unknown += 1
        print(path, item["line_number"], item["type"])
print(sum(map(len, hits.values())), "candidate matches,", unknown, "unreviewed")
raise SystemExit(int(bool(unknown)))
