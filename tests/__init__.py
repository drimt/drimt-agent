import atexit
import os
import shutil
import sys
import tempfile

from tests.fixturetree import materialize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "drimt-security-scan", "scripts")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

_TMP = tempfile.mkdtemp(prefix="drimt-fixtures-")
atexit.register(shutil.rmtree, _TMP, True)
VULN = materialize(os.path.join(FIXTURES, "vulnerable"), os.path.join(_TMP, "vulnerable"))
CLEAN = materialize(os.path.join(FIXTURES, "clean"), os.path.join(_TMP, "clean"))
