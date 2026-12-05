#!/usr/bin/env python3
"""Entry point: python3 drimt_scan.py scan <path> [options]. Requires only Python 3.10+."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from drimt.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
