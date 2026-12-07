#!/usr/bin/env python3
"""Verify and replay a generated SnakeCharmer app from its manifest.

The benchmark keeps the generated source beside ``snake-manifest.json``.  This
tool does not regenerate a different candidate: it verifies the recorded
SHA-256 and prints the exact app path/sequence so a result can be reproduced.
"""
from __future__ import print_function

import hashlib
import json
import os
import sys


def main(path):
    with open(path) as handle:
        manifest = json.load(handle)
    root = os.path.dirname(os.path.abspath(path))
    print("target:", manifest.get("target"))
    print("selected variants:", manifest.get("selected_variants", []))
    for app in manifest.get("generated_apps", []):
        app_path = app.get("path", "")
        if not os.path.isabs(app_path):
            app_path = os.path.join(root, app_path)
        app_path = os.path.abspath(app_path)
        if not os.path.isfile(app_path):
            print("MISSING", app_path)
            continue
        digest = hashlib.sha256(open(app_path, "rb").read()).hexdigest()
        print("OK" if digest == app.get("sha256") else "HASH-MISMATCH", app_path)
        print("  python app:", app_path)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: replay_snake_manifest.py path/to/snake-manifest.json", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
