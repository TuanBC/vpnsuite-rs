"""Gather the rules for "scripts/security-scan.sh semgrep" into one file.

    python semgrep-rules.py RULES_CHECKOUT OWN_RULES OUT

Takes every rule of a checkout of github.com/semgrep/semgrep-rules and names it as
the Semgrep registry does, by folder, file and ID; those names are what "nosemgrep"
comments say. The project's own rules are called "semgrep.ID". OUT is JSON, which
Semgrep reads as YAML. Run with --no-rewrite-rule-ids.
"""

import json
import pathlib
import re
import sys

from ruamel.yaml import YAML  # comes with Semgrep

# Not run, each by the start of its name.
EXCLUDED = (
    # Clippy's undocumented_unsafe_blocks does this job better: it wants a reason
    # for each block instead of reporting them all.
    "rust.lang.security.unsafe-usage.",
    # gitleaks itself searches for secrets, with newer rules and our exceptions.
    "generic.secrets.gitleaks.",
    # Style, not security: ShellCheck checks the scripts.
    "bash.lang.best-practice.",
    "bash.lang.correctness.",
    # About how to write rules for the registry.
    "yaml.semgrep.",
    # Languages that only Semgrep's paid engine reads, and that are not here.
    "apex.",
    "elixir.",
)
# Far fewer means that the checkout is not what it should be.
AT_LEAST = 1000


def main() -> None:
    checkout, own, out = map(pathlib.Path, sys.argv[1:])
    yaml = YAML(typ="safe", pure=True)
    rules = []
    for path in sorted(checkout.rglob("*.y*ml")):
        name = path.relative_to(checkout)
        # Hidden folders and "scripts" are the repository's own tooling, and a
        # ".test.yaml" file is what a rule is tried on.
        if name.parts[0] in ("scripts", "stats") or any(p.startswith(".") for p in name.parts):
            continue
        if ".test." in name.name:
            continue
        text = path.read_text(encoding="utf-8")
        if not re.search(r"^rules:", text, re.MULTILINE):
            continue
        prefix = ".".join(name.with_suffix("").parts)
        for rule in yaml.load(text)["rules"]:
            rule["id"] = f"{prefix}.{rule['id']}"
            if not rule["id"].startswith(EXCLUDED):
                rules.append(rule)
    if len(rules) < AT_LEAST:
        sys.exit(f"error: only {len(rules)} rules in {checkout}")
    for rule in yaml.load(own.read_text(encoding="utf-8"))["rules"]:
        rule["id"] = f"semgrep.{rule['id']}"
        rules.append(rule)
    out.write_text(json.dumps({"rules": rules}, default=str), encoding="utf-8")
    print(f"semgrep: {len(rules)} rules")


main()
