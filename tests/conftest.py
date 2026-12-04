"""The signer's workflow, read as data, and a git repo to run its statement script in."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SIGN = ROOT / ".github" / "workflows" / "sign.yml"

# A fixed run: these values, and the commits `subject_repo` makes, give examples/statement.json.
REPO = "torbjorntm/fs-demo"
IMAGE = "ghcr.io/torbjorntm/fs-demo"
DIGEST = "sha256:" + "c" * 64
RUN_ID = "9000000043"
RUN_ATTEMPT = "1"

# Seconds a test's child may take: a hung git or script fails its test instead of the run.
CHILD_TIMEOUT = 60


def child_env(*names: str, **values: str) -> dict[str, str]:
    """``PATH``, the named variables the caller has set, then ``values`` on top.

    A developer's shell holds real secrets, and a child's environment can end up in pytest's
    output, so a test never hands a child the whole environment.
    """
    env = {"PATH": os.environ.get("PATH", os.defpath)}
    for name in names:
        if name in os.environ:
            env[name] = os.environ[name]
    env.update(values)
    return env


def load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(path.read_text())
    # YAML 1.1 reads the key `on` as True.
    if True in data:
        data["on"] = data.pop(True)
    return data


@pytest.fixture
def workflow() -> dict[str, Any]:
    return load(SIGN)


@pytest.fixture
def steps(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = workflow["jobs"]["sign"]["steps"]
    return result


@pytest.fixture
def statement_step(steps: list[dict[str, Any]]) -> dict[str, Any]:
    [step] = [s for s in steps if s.get("id") == "statement"]
    return step


class Git:
    """A git repo under a test's tmp_path, with fixed names and dates so its commits are fixed."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.home = path.parent / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.ticks = 0

    def env(self) -> dict[str, str]:
        date = f"2026-11-20T10:{self.ticks:02d}:00+00:00"
        return child_env(
            HOME=str(self.home),
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_AUTHOR_NAME="Example Author",
            GIT_AUTHOR_EMAIL="author@example.com",
            GIT_COMMITTER_NAME="Example Author",
            GIT_COMMITTER_EMAIL="author@example.com",
            GIT_AUTHOR_DATE=date,
            GIT_COMMITTER_DATE=date,
        )

    def __call__(self, *args: str) -> str:
        self.ticks += 1
        done = subprocess.run(
            ["git", "-C", str(self.path), *args],
            env=self.env(),
            capture_output=True,
            text=True,
            check=True,
            timeout=CHILD_TIMEOUT,
        )
        return done.stdout.strip()

    def commit(self, name: str) -> str:
        (self.path / f"{name}.txt").write_text(f"{name}\n")
        self("add", f"{name}.txt")
        self("commit", "--quiet", "-m", name)
        return self("rev-parse", "HEAD")


@pytest.fixture
def subject_repo(tmp_path: Path) -> Git:
    path = tmp_path / "work" / "subject-repo"
    path.mkdir(parents=True)
    git = Git(path)
    git("init", "--quiet", "-b", "main")
    return git


@pytest.fixture
def merged_repo(subject_repo: Git) -> Git:
    """main: root, a merge of a two-commit branch, then one more: 3 first-parent, 5 in all."""
    git = subject_repo
    git.commit("root")
    git("switch", "--quiet", "-c", "side")
    git.commit("side-1")
    git.commit("side-2")
    git("switch", "--quiet", "main")
    git("merge", "--quiet", "--no-ff", "-m", "merge side", "side")
    git.commit("after")
    return git


def runner_temp(tmp_path: Path) -> Path:
    """The run's $RUNNER_TEMP: the statement, its comment and the key go under it."""
    path = tmp_path / "runner"
    path.mkdir(exist_ok=True)
    return path


Run = Callable[..., subprocess.CompletedProcess[str]]


@pytest.fixture
def run_statement(statement_step: dict[str, Any], tmp_path: Path) -> Run:
    """Run the statement step's script as the workflow does, with `python -I`, in `work/`.

    `python` is the interpreter: this test run's own by default.
    """
    script = tmp_path / "statement.py"
    script.write_text(statement_step["run"])

    def run(
        repo: Git, python: str = sys.executable, **changes: str
    ) -> subprocess.CompletedProcess[str]:
        values = {
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_SHA": repo("rev-parse", "HEAD"),
            "GITHUB_RUN_ID": RUN_ID,
            "GITHUB_RUN_ATTEMPT": RUN_ATTEMPT,
            "IMAGE": IMAGE,
            "DIGEST": DIGEST,
            "RUNNER_TEMP": str(runner_temp(tmp_path)),
            "HOME": str(repo.home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        values.update(changes)
        return subprocess.run(
            [python, "-I", str(script)],
            cwd=repo.path.parent,
            env=child_env(**values),
            capture_output=True,
            text=True,
            check=False,
            timeout=CHILD_TIMEOUT,
        )

    return run
