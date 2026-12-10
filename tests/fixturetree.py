"""Materialize a fixture tree for scanning.

Dependency manifests in tests/fixtures are stored as ``<name>.fixture`` (for example
``go.mod.fixture``) so that supply-chain tools (Socket, Dependabot, the GitHub
dependency graph) don't treat their intentionally vulnerable pins as real
dependencies of this repository. This copies a tree and strips the suffix.

    python3 tests/fixturetree.py tests/fixtures/vulnerable /tmp/vulnerable
"""
import os
import shutil
import sys

SUFFIX = ".fixture"


def materialize(src: str, dest: str) -> str:
    shutil.copytree(src, dest, dirs_exist_ok=True)
    for dirpath, _, filenames in os.walk(dest):
        for name in filenames:
            if name.endswith(SUFFIX):
                path = os.path.join(dirpath, name)
                os.replace(path, path[: -len(SUFFIX)])
    return dest


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: fixturetree.py <fixture-dir> <dest-dir>")
    print(materialize(sys.argv[1], sys.argv[2]))
