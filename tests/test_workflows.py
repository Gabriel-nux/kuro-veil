"""What the workflows may do. A release can write, so its rules are tests, not habits."""

import re

import pytest
import yaml
from conftest import ROOT

PATHS = sorted((ROOT / ".github/workflows").glob("*.yml"))
TEXTS = {path.name: path.read_text("utf-8") for path in PATHS}
FLOWS = {name: yaml.safe_load(text) for name, text in TEXTS.items()}
TAG_ONLY = "github.event_name == 'push' && github.ref_type == 'tag'"
WRITES = {
    "attest": {"id-token": "write", "attestations": "write"},
    "release": {"contents": "write"},
    "pypi": {"id-token": "write"},
}
RELEASE = FLOWS["release.yml"]["jobs"]


def steps(flow):
    return [step for job in flow["jobs"].values() for step in job["steps"]]


@pytest.mark.parametrize("name", FLOWS)
def test_every_action_is_pinned_and_names_its_version(name):
    used = re.findall(r"^\s*(?:- )?uses: (.+)$", TEXTS[name], flags=re.MULTILINE)
    assert len(used) > 3
    pinned = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+")
    assert [action for action in used if not pinned.fullmatch(action)] == []


@pytest.mark.parametrize("name", FLOWS)
def test_nothing_is_granted_or_kept_by_default(name):
    flow = FLOWS[name]
    assert flow["permissions"] == {}
    assert [job for job, body in flow["jobs"].items() if "permissions" not in body] == []
    checkouts = [s for s in steps(flow) if s.get("uses", "").startswith("actions/checkout@")]
    assert checkouts and all(s["with"]["persist-credentials"] is False for s in checkouts)


@pytest.mark.parametrize("name", FLOWS)
def test_no_expression_reaches_a_script_and_no_secret_is_stored(name):
    assert [step["run"] for step in steps(FLOWS[name]) if "${{" in step.get("run", "")] == []
    assert "secrets." not in TEXTS[name]


def test_only_the_jobs_that_publish_can_write():
    found = {
        job: body["permissions"]
        for flow in FLOWS.values()
        for job, body in flow["jobs"].items()
        if "write" in body["permissions"].values()
    }
    assert found == WRITES


def test_a_run_by_hand_publishes_nothing():
    # YAML 1.1 reads the key "on" as true.
    assert FLOWS["release.yml"][True] == {"push": {"tags": ["v*"]}, "workflow_dispatch": None}
    assert {job for job, body in RELEASE.items() if body.get("if") == TAG_ONLY} == set(WRITES)
    publishing = re.compile(r"gh release|twine upload|gh-action-pypi-publish|attest-build")
    for job, body in RELEASE.items():
        touched = [s for s in body["steps"] if publishing.search(str(s))]
        assert bool(touched) == (job in WRITES), job


def test_a_release_waits_for_every_check():
    assert RELEASE["checksums"]["needs"] == ["ci", "windows", "packages"]
    order = [RELEASE[job]["needs"] for job in ("attest", "release", "pypi")]
    assert order == ["checksums", "attest", "release"]
    assert RELEASE["pypi"]["environment"]["name"] == "pypi"
    assert "--branch main --event push --commit \"$GITHUB_SHA\"" in str(RELEASE["ci"])
    # A job that can write runs no code of the project.
    for job in WRITES:
        assert "actions/checkout" not in str(RELEASE[job])
