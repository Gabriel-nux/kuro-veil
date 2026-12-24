import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "installer"))

# The installer only exists on Windows, so its tests are not collected anywhere else.
REAL_LOCAL = os.environ.get("LOCALAPPDATA", "")
collect_ignore = [] if os.name == "nt" else ["test_installer.py"]


@pytest.fixture(autouse=True)
def profile(tmp_path_factory, monkeypatch):
    """No test may read or change the settings and the private folder of the real user."""
    home = tmp_path_factory.mktemp("profile")
    for name in ("CLAUDE_CONFIG_DIR", "LOCALAPPDATA", "XDG_STATE_HOME"):
        monkeypatch.setenv(name, str(home / name.lower()))
        (home / name.lower()).mkdir()
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    return home
