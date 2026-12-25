import ast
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


def pytest_report_collectionfinish(config, items):
    """Name the tests that this system cannot run, so that none goes missing in silence."""
    if config.option.keyword or any("::" in argument for argument in config.args):
        return []
    found = {(item.path, item.originalname) for item in items}
    absent = list(collect_ignore)
    for path in sorted({path for path, _ in found}):
        nodes = ast.walk(ast.parse(path.read_text("utf-8")))
        names = [node.name for node in nodes if isinstance(node, ast.FunctionDef)]
        absent += [
            f"{path.name}::{name}"
            for name in names
            if name.startswith("test_") and (path, name) not in found
        ]
    return [f"not for this system: {name}" for name in absent]


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session):
    """A skipped test proves nothing, so it counts as a failure."""
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if reporter and reporter.stats.get("skipped") and not session.exitstatus:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture(autouse=True)
def profile(tmp_path_factory, monkeypatch):
    """No test may read or change the settings and the private folder of the real user."""
    home = tmp_path_factory.mktemp("profile")
    for name in ("CLAUDE_CONFIG_DIR", "LOCALAPPDATA", "XDG_STATE_HOME"):
        monkeypatch.setenv(name, str(home / name.lower()))
        (home / name.lower()).mkdir()
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    return home
