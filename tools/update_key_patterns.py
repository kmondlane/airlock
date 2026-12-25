"""Make airlock/data/gitleaks_rules.json from a Gitleaks release. Only for whoever updates the patterns.

  python3 tools/update_key_patterns.py path/to/gitleaks/config/gitleaks.toml v8.30.1 COMMIT

Needs Python 3.11 for tomllib. The patterns are copied as they are, in Go's syntax: airlock/keys.py turns
them into Python's. Gitleaks is MIT licensed: keep airlock/data/gitleaks_LICENSE.txt with the file.
"""
import json
import sys
import tomllib
from pathlib import Path

# Not copied. airlock has rules of its own for these, or they only make sense for one kind of file.
SKIP = {"generic-api-key", "curl-auth-header", "curl-auth-user", "private-key", "jwt", "jwt-base64",
        "kubernetes-secret-yaml", "nuget-config-password", "hashicorp-tf-password", "freemius-secret-key", "pkcs12-file"}


def main(toml: str, version: str, commit: str) -> None:
    config = tomllib.loads(Path(toml).read_text(encoding="utf-8"))
    rules = []
    for r in config["rules"]:
        if r["id"] in SKIP:
            continue
        # example keys that are listed one by one aren't copied: GitHub takes them for real ones
        allow = [x for a in r.get("allowlists", []) for x in a.get("regexes", []) if not x.startswith("AIza")]
        rules.append({"id": r["id"], "regex": r["regex"], "keywords": r["keywords"],
                      **{k: r[k] for k in ("entropy", "secretGroup") if k in r}, **({"allow": allow} if allow else {})})
    out = Path(__file__).resolve().parent.parent / "airlock" / "data" / "gitleaks_rules.json"
    head = {"source": "https://github.com/gitleaks/gitleaks config/gitleaks.toml", "version": version, "commit": commit,
            "license": "MIT, see gitleaks_LICENSE.txt"}
    lines = ",\n".join("  " + json.dumps(r) for r in rules)
    out.write_text(json.dumps(head, indent=1)[:-2] + ',\n "rules": [\n' + lines + "\n]}\n", encoding="utf-8", newline="\n")
    print(f"{len(rules)} rules")


if __name__ == "__main__":
    main(*sys.argv[1:])
