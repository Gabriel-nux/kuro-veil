import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "installer"))

# The installer only exists on Windows, so its tests are not collected anywhere else.
collect_ignore = [] if os.name == "nt" else ["test_installer.py"]
