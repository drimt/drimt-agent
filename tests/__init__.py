import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "drimt-security-scan", "scripts")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
VULN = os.path.join(FIXTURES, "vulnerable")
CLEAN = os.path.join(FIXTURES, "clean")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
