"""Small local source/package gate. This complements tests and dependency advisories."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

EXCLUDED = {"runtime", "docker-runtime", "tools", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".git", "evidence"}
PATTERNS = [re.compile(r"^-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.M),
            re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
            re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b")]


def scan(root):
    findings, manifest = [], {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if EXCLUDED.intersection(relative.parts) or not path.is_file() or path.name == "SECURITY.md":
            continue
        if path.suffix.lower() in {".key", ".pem", ".dpapi", ".db", ".pyc"}:
            findings.append({"file": relative.as_posix(), "reason": "private runtime artifact in source package"})
            continue
        raw = path.read_bytes()
        if path.name not in {"SOURCE-SHA256.json"}:
            manifest[relative.as_posix()] = hashlib.sha256(raw).hexdigest()
        if path.suffix in {".py", ".js", ".json", ".md", ".ps1", ".sql", ".template", ".lock", ".txt"}:
            text = raw.decode("utf-8-sig")
            if any(pattern.search(text) for pattern in PATTERNS):
                findings.append({"file": relative.as_posix(), "reason": "potential embedded private key or external API credential"})
            if path.suffix == ".py":
                ast.parse(text, filename=str(relative))
    return {"source_files": len(manifest), "findings": findings, "sha256": manifest}


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    result = scan(root)
    (root / "evidence").mkdir(exist_ok=True)
    (root / "evidence" / "source-scan.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Scanned {result['source_files']} source files. Potential credential findings: {len(result['findings'])}.")
    if result["findings"]:
        print(json.dumps(result["findings"], indent=2))
        sys.exit(1)
