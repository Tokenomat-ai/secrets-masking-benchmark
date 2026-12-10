"""Runs detect-secrets (default plugins and filters, as `detect-secrets scan --all-files`) over the built set and writes
the values it found, in plain text, in the `findings` format of score.mjs:

    python scripts/detect-secrets-values.py data/blind out/detect-secrets-values.json
    node scripts/score.mjs findings out/detect-secrets-values.json

Why: the detect-secrets baseline keeps only a SHA-1 of each found value, so score.mjs can credit it only when the
found value is exactly the expected secret. With plain values detect-secrets is scored by the same rule as gitleaks
and TruffleHog: a found value that contains the expected secret. The output file holds generated key-like strings:
keep it out of git (out/ is ignored).

Tested with detect-secrets 1.5.0.
"""
import json
import os
import sys

from detect_secrets.core.scan import scan_file
from detect_secrets.settings import default_settings


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: python scripts/detect-secrets-values.py <set dir> <out.json>")
    set_dir, out_path = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    found = {}
    cwd = os.getcwd()
    os.chdir(set_dir)  # relative file names, as `detect-secrets scan .` run from inside the folder sees them
    try:
        with default_settings():
            for name in sorted(os.listdir(".")):
                if not name.endswith(".txt"):
                    continue
                for secret in scan_file(name):
                    if secret.secret_value is None:
                        continue
                    found.setdefault(name, []).append(secret.secret_value)
    finally:
        os.chdir(cwd)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(found, f, ensure_ascii=False, indent=1)
    print(f"{sum(len(v) for v in found.values())} findings in {len(found)} files -> {out_path}")


if __name__ == "__main__":
    main()
