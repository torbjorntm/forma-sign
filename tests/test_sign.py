"""The signing workflow: what it runs, what it refuses, and where the key goes."""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import (
    DIGEST,
    IMAGE,
    REPO,
    ROOT,
    RUN_ATTEMPT,
    RUN_ID,
    SIGN,
    Git,
    Run,
    child_env,
    load,
    runner_temp,
)

WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
EXAMPLE = ROOT / "examples" / "statement.json"
SIGN_BUNDLE = ROOT / ".github" / "workflows" / "sign-bundle.yml"
BUNDLE_EXAMPLE = ROOT / "examples" / "bundle-statement.json"

# sign.yml as it is at fs-platform's SIGNER_FLOOR (forma-sign 3c345b5): the bundle kind is a new
# file, so every caller's pin of sign.yml signs what it signed before.
SIGN_SHA256 = "1f081851b1c89568e4b701b72bbb0d077a99d288d4c91abe94b0e9df5c7db862"

# Ruling 13: every Action, by commit, with its tag in the comment.
PINS = {
    "actions/checkout": ("11d5960a326750d5838078e36cf38b85af677262", "v4.4.0"),
    "astral-sh/setup-uv": ("d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86", "v5.4.2"),
    "actions/upload-artifact": ("cf430e030ddbb5b0abf93d22962f4752f3646cd9", "v7.0.2"),
}
USES = re.compile(r"^\s*(?:-\s+)?uses:\s+([\w.-]+/[\w.-]+)@([0-9a-f]{40})\s+#\s+(v\d+\.\d+\.\d+)$")

# F1 of fs-platform's docs/releases.md.
MINISIGN_URL = (
    "https://github.com/jedisct1/minisign/releases/download/0.12/minisign-0.12-linux.tar.gz"
)
MINISIGN_SHA256 = "9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73"
MINISIGN = '"$RUNNER_TEMP/minisign/minisign-linux/x86_64/minisign"'

KEY_SECRET = "${{ secrets.FS_RELEASE_SIGNING_KEY }}"

# Seconds a test's child may take: a hung git or script fails its test instead of the run.
CHILD_TIMEOUT = 60
# Made up: shaped like a minisign secret key file, and no key at all.
MADE_UP_KEY = "untrusted comment: made-up test key\nRWRTY0Iy-made-up-test-key-not-a-real-one"

STATEMENT_KEYS = [
    "format",
    "kind",
    "repo",
    "commit",
    "sequence",
    "image",
    "digest",
    "run",
    "signed_at",
]


def run_lines(steps: list[dict[str, Any]]) -> list[str]:
    return [line for step in steps for line in step.get("run", "").splitlines()]


def step_with_env(steps: list[dict[str, Any]], name: str) -> dict[str, Any]:
    [step] = [s for s in steps if name in s.get("env", {})]
    return step


def statement_of(tmp_path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (runner_temp(tmp_path) / "release" / "statement.json").read_text()
    )
    return data


def run_bash(step: dict[str, Any], tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    """A step's script as GitHub runs `shell: bash`."""
    assert step["shell"] == "bash"
    script = tmp_path / "step.sh"
    script.write_text(step["run"])
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
        env=child_env(RUNNER_TEMP=str(runner_temp(tmp_path)), **env),
        capture_output=True,
        text=True,
        check=False,
        timeout=CHILD_TIMEOUT,
    )


def fake_minisign(tmp_path: Path) -> Path:
    """A stand-in at the pinned binary's path: it notes its arguments and whether it was given
    the key's variable, and nothing else."""
    binary = runner_temp(tmp_path) / "minisign" / "minisign-linux" / "x86_64" / "minisign"
    binary.parent.mkdir(parents=True)
    notes = tmp_path / "minisign-called"
    binary.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$@\" > '{notes}.argv'\n"
        f"if [ -n \"${{FS_RELEASE_SIGNING_KEY+x}}\" ]; then echo given > '{notes}.env';"
        f" else echo not-given > '{notes}.env'; fi\n"
    )
    binary.chmod(0o755)
    return notes


def test_every_action_is_pinned_by_commit() -> None:
    assert [w.name for w in WORKFLOWS] == ["ci.yml", "sign-bundle.yml", "sign.yml"]
    seen = set()
    for workflow in WORKFLOWS:
        for line in workflow.read_text().splitlines():
            if "uses:" not in line.split("#")[0]:
                continue
            match = USES.match(line)
            assert match, f"{workflow.name}: not pinned by commit with its tag: {line.strip()}"
            action, commit, tag = match.groups()
            assert PINS.get(action) == (commit, tag), f"{workflow.name}: {line.strip()}"
            seen.add(action)
        for job in load(workflow)["jobs"].values():
            for step in job["steps"]:
                if step.get("uses", "").startswith("astral-sh/setup-uv@"):
                    assert step["with"]["version"] == "0.13.6"
    assert seen == set(PINS)


def test_the_job_is_mains_and_its_environments(workflow: dict[str, Any]) -> None:
    assert workflow["on"] == {
        "workflow_call": {
            "inputs": {
                "image": {"type": "string", "required": True},
                "digest": {"type": "string", "required": True},
            },
            # Passed by name: `required` fails a run whose caller didn't pass it at all.
            "secrets": {"FS_RELEASE_SIGNING_KEY": {"required": True}},
        }
    }
    assert list(workflow["jobs"]) == ["sign"]
    assert "permissions" not in workflow
    job = workflow["jobs"]["sign"]
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["if"] == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    assert job["environment"] == "release-signing"
    assert job["permissions"] == {"contents": "read"}
    assert "continue-on-error" not in SIGN.read_text()


def test_nothing_runs_the_callers_code(
    workflow: dict[str, Any], steps: list[dict[str, Any]], statement_step: dict[str, Any]
) -> None:
    [checkout] = [s for s in steps if s.get("uses", "").startswith("actions/checkout@")]
    assert checkout["with"] == {
        "path": "subject-repo",
        "fetch-depth": 0,
        "persist-credentials": False,
    }
    assert "defaults" not in workflow and "defaults" not in workflow["jobs"]["sign"]
    assert all("working-directory" not in step for step in steps)

    lines = [line.strip() for line in SIGN.read_text().splitlines()]
    naming = [line for line in lines if "subject-repo" in line and not line.startswith("#")]
    assert naming.count("path: subject-repo") == 1
    for line in naming:
        if line != "path: subject-repo":
            assert re.search(r'\["git", "-C", "subject-repo", "(rev-parse|rev-list)"', line), line

    for line in run_lines(steps):
        code = line.split("#")[0]
        for forbidden in (r"\buv run\b", r"\bpip\b", r"\bmake\b", r"\./", r"\bcd\b", r"\bpushd\b"):
            assert not re.search(forbidden, code), line

    # The script runs in the workspace, not in the checkout, with the runner's own Python in
    # isolated mode; and every other step is plain bash.
    assert statement_step["shell"] == "python3 -I {0}"
    assert all(s["shell"] == "bash" for s in steps if "run" in s and s is not statement_step)


def test_no_expression_is_spliced_into_a_script(steps: list[dict[str, Any]]) -> None:
    # Inputs reach a script through env: only, so an image or digest can't become code.
    for step in steps:
        assert "${{" not in step.get("run", ""), step.get("name")


def test_the_signing_job_fetches_nothing_unchecked(steps: list[dict[str, Any]]) -> None:
    # No setup-uv or other tool download in the job that holds the key: the only programs in it
    # are the runner's, the two pinned Actions and the checksummed minisign.
    actions = [s["uses"].split("@")[0] for s in steps if "uses" in s]
    assert actions == ["actions/checkout", "actions/upload-artifact"]
    assert "setup-uv" not in SIGN.read_text()
    fetching = [line for line in run_lines(steps) if re.search(r"\b(curl|wget|uv|pip)\b", line)]
    assert len(fetching) == 1 and '"$MINISIGN_URL"' in fetching[0]


RUNNERS_PYTHON = (3, 12)  # ubuntu-24.04's python3


def test_the_script_is_the_runners_python(statement_step: dict[str, Any]) -> None:
    ast.parse(statement_step["run"], feature_version=RUNNERS_PYTHON)
    imports = {
        alias.name.split(".")[0]
        for node in ast.walk(ast.parse(statement_step["run"]))
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in (
            node.names if isinstance(node, ast.Import) else [ast.alias(node.module or "")]
        )
    }
    assert imports <= {"datetime", "json", "os", "pathlib", "re", "subprocess", "sys"}


@pytest.mark.skipif(shutil.which("python3.12") is None, reason="no python3.12 on PATH")
def test_the_statement_script_runs_on_python_3_12(
    merged_repo: Git, run_statement: Run, tmp_path: Path
) -> None:
    python = shutil.which("python3.12")
    assert python
    done = run_statement(merged_repo, python=python)
    assert done.returncode == 0, done.stderr
    assert statement_of(tmp_path)["sequence"] == 3


def test_the_statement_script(merged_repo: Git, run_statement: Run, tmp_path: Path) -> None:
    done = run_statement(merged_repo)
    assert done.returncode == 0, done.stderr
    statement = statement_of(tmp_path)
    head = merged_repo("rev-parse", "HEAD")

    assert list(statement) == STATEMENT_KEYS
    assert statement["format"] == "fs-release-statement/1"
    assert statement["kind"] == "image"
    assert statement["repo"] == REPO
    assert statement["commit"] == head
    assert merged_repo("rev-list", "--count", "HEAD") == "5"
    assert statement["sequence"] == 3
    assert statement["image"] == IMAGE
    assert statement["digest"] == DIGEST
    assert statement["run"] == {"id": 9000000043, "attempt": 1}
    signed_at = datetime.fromisoformat(statement["signed_at"])
    assert signed_at.utcoffset() == timedelta(0)
    assert abs(datetime.now(UTC) - signed_at) < timedelta(minutes=1)

    comment = (runner_temp(tmp_path) / "trusted-comment").read_text()
    assert comment == f"fs-release-statement/1 {REPO} 3 {head}"


def test_a_root_commit_is_sequence_1(subject_repo: Git, run_statement: Run, tmp_path: Path) -> None:
    subject_repo.commit("root")
    done = run_statement(subject_repo)
    assert done.returncode == 0, done.stderr
    assert statement_of(tmp_path)["sequence"] == 1


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"GITHUB_REF": "refs/heads/feature"}, "not refs/heads/main"),
        ({"GITHUB_EVENT_NAME": "pull_request"}, "not a push"),
        ({"IMAGE": "ghcr.io/example-owner/example-repo"}, "not ghcr.io/<repo>"),
        ({"IMAGE": "ghcr.io/torbjorntm/FS-demo"}, "not ghcr.io/<repo>"),
        ({"DIGEST": "sha256:" + "C" * 64}, "the digest"),
        ({"DIGEST": "sha512:" + "c" * 64}, "the digest"),
        ({"DIGEST": "sha256:" + "c" * 63}, "the digest"),
        ({"DIGEST": "x" + DIGEST}, "the digest"),
        ({"DIGEST": DIGEST + "\n"}, "the digest"),
        ({"GITHUB_REPOSITORY": "torbjorntm/fs-demo/extra"}, "not owner/name"),
        ({"GITHUB_REPOSITORY": "torbjorntm"}, "not owner/name"),
        ({"GITHUB_RUN_ID": "9000000043a"}, "not a number"),
        ({"GITHUB_RUN_ATTEMPT": "\u00b2"}, "not a number"),
        ({"GITHUB_SHA": "0" * 40}, "HEAD is not GITHUB_SHA"),
    ],
)
def test_the_statement_script_refuses(
    merged_repo: Git, run_statement: Run, tmp_path: Path, changes: dict[str, str], reason: str
) -> None:
    done = run_statement(merged_repo, **changes)
    assert done.returncode != 0
    [line] = done.stderr.splitlines()
    assert line.startswith("refused: ") and reason in line, line
    assert not (runner_temp(tmp_path) / "release").exists()
    assert not (runner_temp(tmp_path) / "trusted-comment").exists()


def test_a_shallow_checkout_is_refused(
    merged_repo: Git, run_statement: Run, tmp_path: Path
) -> None:
    # A shallow clone would count too few commits.
    shallow = Git(tmp_path / "shallow" / "subject-repo")
    subprocess.run(
        ["git", "clone", "--quiet", "--depth", "1", f"file://{merged_repo.path}", shallow.path],
        env=merged_repo.env(),
        check=True,
        timeout=CHILD_TIMEOUT,
    )
    done = run_statement(shallow)
    assert done.returncode != 0
    [line] = done.stderr.splitlines()
    assert line == "refused: the checkout is shallow"


def test_the_key_never_reaches_a_command_line(steps: list[dict[str, Any]], tmp_path: Path) -> None:
    text = SIGN.read_text()
    assert text.count("secrets.") == 1
    assert text.count(KEY_SECRET) == 1
    sign = step_with_env(steps, "FS_RELEASE_SIGNING_KEY")
    assert sign["env"] == {"FS_RELEASE_SIGNING_KEY": KEY_SECRET}
    assert "set -x" not in text

    # Its one expansion is printf's, a bash builtin, into the key file; minisign runs after the
    # variable is unset and reads the key from the file.
    lines = [line.strip() for line in sign["run"].splitlines()]
    expanding = [line for line in lines if re.search(r"\$\{?FS_RELEASE_SIGNING_KEY", line)]
    assert expanding == [
        'if [ -z "${FS_RELEASE_SIGNING_KEY:-}" ]; then',
        'printf \'%s\\n\' "$FS_RELEASE_SIGNING_KEY" > "$key"',
    ]

    notes = fake_minisign(tmp_path)
    release = runner_temp(tmp_path) / "release"
    release.mkdir()
    (release / "statement.json").write_text("{}\n")
    (runner_temp(tmp_path) / "trusted-comment").write_text("fs-release-statement/1 a/b 1 c")
    done = run_bash(sign, tmp_path, FS_RELEASE_SIGNING_KEY=MADE_UP_KEY)
    assert done.returncode == 0, done.stderr

    key = runner_temp(tmp_path) / "forma-sign.key"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert key.read_text() == MADE_UP_KEY + "\n"
    argv = Path(f"{notes}.argv").read_text().splitlines()
    assert MADE_UP_KEY.splitlines()[1] not in "\n".join(argv)
    assert argv[:3] == ["-S", "-s", str(key)]
    assert "-H" not in argv  # 0.12 signs prehashed by default; -H is for verifying
    assert argv[argv.index("-t") + 1] == "fs-release-statement/1 a/b 1 c"
    assert argv[argv.index("-x") + 1] == str(release / "statement.json.minisig")
    assert Path(f"{notes}.env").read_text() == "not-given\n"

    [remove] = [s for s in steps if "forma-sign.key" in s.get("run", "") and s is not sign]
    assert remove["if"] == "always()"
    assert steps.index(remove) == steps.index(sign) + 1
    assert run_bash(remove, tmp_path).returncode == 0
    assert not key.exists()


@pytest.mark.parametrize("value", ["", None])
def test_an_empty_key_fails_before_signing(
    steps: list[dict[str, Any]], tmp_path: Path, value: str | None
) -> None:
    sign = step_with_env(steps, "FS_RELEASE_SIGNING_KEY")
    notes = fake_minisign(tmp_path)
    env = {} if value is None else {"FS_RELEASE_SIGNING_KEY": value}
    done = run_bash(sign, tmp_path, **env)
    assert done.returncode != 0
    assert "FS_RELEASE_SIGNING_KEY is empty" in done.stdout
    assert "by name" in done.stdout and "inherit" not in done.stdout
    assert not Path(f"{notes}.argv").exists()
    assert not (runner_temp(tmp_path) / "forma-sign.key").exists()


def test_the_minisign_download_is_pinned(steps: list[dict[str, Any]]) -> None:
    fetch = step_with_env(steps, "MINISIGN_URL")
    assert fetch["env"] == {"MINISIGN_URL": MINISIGN_URL, "MINISIGN_SHA256": MINISIGN_SHA256}
    lines = [line.strip() for line in fetch["run"].splitlines()]
    [check] = [i for i, line in enumerate(lines) if "sha256sum -c" in line]
    [unpack] = [i for i, line in enumerate(lines) if line.startswith("tar ")]
    assert check < unpack
    assert "minisign-linux/x86_64/minisign" in lines[unpack]

    # Nothing else is fetched, and the binary runs only in the signing step, after the check.
    everything = run_lines(steps)
    assert sum("curl" in line for line in everything) == 1
    assert not any("wget" in line for line in everything)
    sign = step_with_env(steps, "FS_RELEASE_SIGNING_KEY")
    assert steps.index(fetch) < steps.index(sign)
    assert [s for s in steps if MINISIGN in s.get("run", "")] == [sign]


def test_the_artifact_is_release_with_the_statement_and_its_signature(
    steps: list[dict[str, Any]],
) -> None:
    [upload] = [s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@")]
    assert upload["with"]["name"] == "release"
    assert upload["with"]["path"].splitlines() == [
        "${{ runner.temp }}/release/statement.json",
        "${{ runner.temp }}/release/statement.json.minisig",
    ]
    assert upload["with"]["if-no-files-found"] == "error"
    assert steps[-1] is upload


def test_the_example_statement_is_what_the_script_makes(
    merged_repo: Git, run_statement: Run, tmp_path: Path
) -> None:
    done = run_statement(merged_repo)
    assert done.returncode == 0, done.stderr
    made = (runner_temp(tmp_path) / "release" / "statement.json").read_text()
    example = EXAMPLE.read_text()
    # The one field a fixed run can't fix is the clock's.
    stamp = re.compile(r'"signed_at": "[^"]+"')
    [example_stamp] = stamp.findall(example)
    assert len(stamp.findall(made)) == 1
    assert stamp.sub(example_stamp, made) == example


@pytest.mark.parametrize("signer", [SIGN, SIGN_BUNDLE], ids=lambda p: p.name)
def test_the_readme_passes_the_key_by_name(signer: Path) -> None:
    # `secrets: inherit` would hand the signer every secret the caller has.
    readme = (ROOT / "README.md").read_text()
    blocks = re.findall(r"```yaml\n(.*?)```", readme, flags=re.DOTALL)
    [call] = [b for b in blocks if f"forma-sign/.github/workflows/{signer.name}@" in b]
    assert "      FS_RELEASE_SIGNING_KEY: ${{ secrets.FS_RELEASE_SIGNING_KEY }}\n" in call
    assert "inherit" not in call
    assert "inherit" not in "\n".join(
        line for line in signer.read_text().splitlines() if not line.lstrip().startswith("#")
    )


# The bundle kind: sign-bundle.yml signs fs-platform's agent bundle as sign.yml signs an image.

BUNDLE_REPO = "torbjorntm/fs-platform"
BUNDLE_DIGEST = "sha256:" + "d" * 64
BUNDLE_ARCH = "x86_64"

BUNDLE_STATEMENT_KEYS = [
    "format",
    "kind",
    "repo",
    "commit",
    "sequence",
    "name",
    "arch",
    "digest",
    "run",
    "signed_at",
]


def test_sign_yml_is_unchanged() -> None:
    assert hashlib.sha256(SIGN.read_bytes()).hexdigest() == SIGN_SHA256


@pytest.fixture
def bundle_workflow() -> dict[str, Any]:
    return load(SIGN_BUNDLE)


@pytest.fixture
def bundle_steps(bundle_workflow: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = bundle_workflow["jobs"]["sign"]["steps"]
    return result


@pytest.fixture
def bundle_statement_step(bundle_steps: list[dict[str, Any]]) -> dict[str, Any]:
    [step] = [s for s in bundle_steps if s.get("id") == "statement"]
    return step


@pytest.fixture
def run_bundle(bundle_statement_step: dict[str, Any], tmp_path: Path) -> Run:
    """Run sign-bundle.yml's statement script as the workflow does, with `python -I`, in `work/`."""
    script = tmp_path / "bundle-statement.py"
    script.write_text(bundle_statement_step["run"])

    def run(
        repo: Git, python: str = sys.executable, **changes: str
    ) -> subprocess.CompletedProcess[str]:
        values = {
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REPOSITORY": BUNDLE_REPO,
            "GITHUB_SHA": repo("rev-parse", "HEAD"),
            "GITHUB_RUN_ID": RUN_ID,
            "GITHUB_RUN_ATTEMPT": RUN_ATTEMPT,
            "DIGEST": BUNDLE_DIGEST,
            "ARCH": BUNDLE_ARCH,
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


def assert_signed_nothing(tmp_path: Path) -> None:
    assert not (runner_temp(tmp_path) / "release").exists()
    assert not (runner_temp(tmp_path) / "trusted-comment").exists()


def test_bundle_statement_has_exactly_its_fields(
    merged_repo: Git, run_bundle: Run, tmp_path: Path
) -> None:
    done = run_bundle(merged_repo)
    assert done.returncode == 0, done.stderr
    statement = statement_of(tmp_path)

    assert list(statement) == BUNDLE_STATEMENT_KEYS
    assert statement["format"] == "fs-release-statement/1"
    assert statement["kind"] == "bundle"
    assert statement["repo"] == BUNDLE_REPO
    assert statement["commit"] == merged_repo("rev-parse", "HEAD")
    assert statement["sequence"] == 3
    assert statement["name"] == "fs-agent"
    assert statement["arch"] == BUNDLE_ARCH
    assert statement["digest"] == BUNDLE_DIGEST
    assert statement["run"] == {"id": 9000000043, "attempt": 1}
    signed_at = datetime.fromisoformat(statement["signed_at"])
    assert signed_at.utcoffset() == timedelta(0)
    assert abs(datetime.now(UTC) - signed_at) < timedelta(minutes=1)

    # The other arch.
    (tmp_path / "other").mkdir()
    done = run_bundle(merged_repo, ARCH="aarch64", RUNNER_TEMP=str(tmp_path / "other"))
    assert done.returncode == 0, done.stderr
    other = json.loads((tmp_path / "other" / "release" / "statement.json").read_text())
    assert other["arch"] == "aarch64"


def test_a_root_commit_is_bundle_sequence_1(
    subject_repo: Git, run_bundle: Run, tmp_path: Path
) -> None:
    subject_repo.commit("root")
    done = run_bundle(subject_repo)
    assert done.returncode == 0, done.stderr
    assert statement_of(tmp_path)["sequence"] == 1


def test_bundle_comment_names_the_kind(merged_repo: Git, run_bundle: Run, tmp_path: Path) -> None:
    done = run_bundle(merged_repo)
    assert done.returncode == 0, done.stderr
    head = merged_repo("rev-parse", "HEAD")
    comment = (runner_temp(tmp_path) / "trusted-comment").read_text()
    # The kind sits where an image's comment has its repo, so no image comment is a bundle's.
    assert comment == f"fs-release-statement/1 bundle {BUNDLE_REPO} 3 {head}"
    assert done.stdout == comment + "\n"


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"GITHUB_EVENT_NAME": "pull_request"}, "the event is not a push"),
        ({"GITHUB_EVENT_NAME": "workflow_dispatch"}, "the event is not a push"),
        ({"GITHUB_REF": "refs/heads/feature"}, "the ref is not refs/heads/main"),
        ({"GITHUB_REF": "refs/tags/main"}, "the ref is not refs/heads/main"),
        ({"DIGEST": "sha256:" + "D" * 64}, "the digest is not sha256:"),
        ({"DIGEST": "sha512:" + "d" * 64}, "the digest is not sha256:"),
        ({"DIGEST": "sha256:" + "d" * 63}, "the digest is not sha256:"),
        ({"DIGEST": BUNDLE_DIGEST + "\n"}, "the digest is not sha256:"),
        ({"DIGEST": ""}, "the digest is not sha256:"),
        ({"ARCH": "arm64"}, "the arch is not x86_64 or aarch64"),
        ({"ARCH": "amd64"}, "the arch is not x86_64 or aarch64"),
        ({"ARCH": "X86_64"}, "the arch is not x86_64 or aarch64"),
        ({"ARCH": "x86_64\n"}, "the arch is not x86_64 or aarch64"),
        ({"ARCH": " aarch64"}, "the arch is not x86_64 or aarch64"),
        ({"ARCH": ""}, "the arch is not x86_64 or aarch64"),
        ({"GITHUB_REPOSITORY": "torbjorntm/fs-platform/extra"}, "not owner/name"),
        ({"GITHUB_RUN_ID": "9000000043a"}, "not a number"),
        ({"GITHUB_SHA": "0" * 40}, "the checkout's HEAD is not GITHUB_SHA"),
    ],
)
def test_the_bundle_statement_refuses(
    merged_repo: Git, run_bundle: Run, tmp_path: Path, changes: dict[str, str], reason: str
) -> None:
    done = run_bundle(merged_repo, **changes)
    assert done.returncode != 0
    [line] = done.stderr.splitlines()
    assert line.startswith("refused: ") and reason in line, line
    # A refusal names no input, so nothing the caller chose reaches the log.
    for value in changes.values():
        if value.strip():
            assert value.strip() not in line.removeprefix("refused: ").replace(reason, "")
    assert done.stdout == ""
    assert_signed_nothing(tmp_path)


def test_a_shallow_bundle_checkout_is_refused(
    merged_repo: Git, run_bundle: Run, tmp_path: Path
) -> None:
    shallow = Git(tmp_path / "shallow" / "subject-repo")
    subprocess.run(
        ["git", "clone", "--quiet", "--depth", "1", f"file://{merged_repo.path}", shallow.path],
        env=merged_repo.env(),
        check=True,
        timeout=CHILD_TIMEOUT,
    )
    done = run_bundle(shallow)
    assert done.returncode != 0
    [line] = done.stderr.splitlines()
    assert line == "refused: the checkout is shallow"
    assert_signed_nothing(tmp_path)


@pytest.mark.parametrize("value", ["", None])
def test_an_empty_key_signs_no_bundle(
    bundle_steps: list[dict[str, Any]], tmp_path: Path, value: str | None
) -> None:
    sign = step_with_env(bundle_steps, "FS_RELEASE_SIGNING_KEY")
    notes = fake_minisign(tmp_path)
    env = {} if value is None else {"FS_RELEASE_SIGNING_KEY": value}
    done = run_bash(sign, tmp_path, **env)
    assert done.returncode != 0
    assert "FS_RELEASE_SIGNING_KEY is empty" in done.stdout
    assert not Path(f"{notes}.argv").exists()
    assert not (runner_temp(tmp_path) / "forma-sign.key").exists()


def test_a_bundle_is_signed_with_its_comment_and_the_key_from_a_file(
    merged_repo: Git, run_bundle: Run, bundle_steps: list[dict[str, Any]], tmp_path: Path
) -> None:
    done = run_bundle(merged_repo)
    assert done.returncode == 0, done.stderr
    notes = fake_minisign(tmp_path)
    sign = step_with_env(bundle_steps, "FS_RELEASE_SIGNING_KEY")
    done = run_bash(sign, tmp_path, FS_RELEASE_SIGNING_KEY=MADE_UP_KEY)
    assert done.returncode == 0, done.stderr

    key = runner_temp(tmp_path) / "forma-sign.key"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    argv = Path(f"{notes}.argv").read_text().splitlines()
    assert MADE_UP_KEY.splitlines()[1] not in "\n".join(argv)
    assert argv[:3] == ["-S", "-s", str(key)]
    assert "-H" not in argv
    release = runner_temp(tmp_path) / "release"
    assert argv[argv.index("-m") + 1] == str(release / "statement.json")
    assert argv[argv.index("-x") + 1] == str(release / "statement.json.minisig")
    head = merged_repo("rev-parse", "HEAD")
    assert argv[argv.index("-t") + 1] == f"fs-release-statement/1 bundle {BUNDLE_REPO} 3 {head}"
    assert Path(f"{notes}.env").read_text() == "not-given\n"


def test_sign_bundle_follows_the_rules(
    bundle_workflow: dict[str, Any],
    bundle_steps: list[dict[str, Any]],
    bundle_statement_step: dict[str, Any],
) -> None:
    text = SIGN_BUNDLE.read_text()

    # Its interface: the bundle's digest and arch, and the key, required and passed by name.
    assert bundle_workflow["on"] == {
        "workflow_call": {
            "inputs": {
                "digest": {"type": "string", "required": True},
                "arch": {"type": "string", "required": True},
            },
            "secrets": {"FS_RELEASE_SIGNING_KEY": {"required": True}},
        }
    }

    # The job: main's push only, the environment, read-only, and nothing that hides a failure.
    assert list(bundle_workflow["jobs"]) == ["sign"]
    assert "permissions" not in bundle_workflow
    job = bundle_workflow["jobs"]["sign"]
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["if"] == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    assert job["environment"] == "release-signing"
    assert job["permissions"] == {"contents": "read"}
    assert "continue-on-error" not in text
    assert "defaults" not in bundle_workflow and "defaults" not in job
    assert all("working-directory" not in step for step in bundle_steps)

    # Pinned Actions (each line is also checked against PINS above), and no tool installer.
    actions = [s["uses"] for s in bundle_steps if "uses" in s]
    assert [a.split("@")[0] for a in actions] == ["actions/checkout", "actions/upload-artifact"]
    for action in actions:
        name, commit = action.split("@")
        assert PINS[name][0] == commit
    assert "setup-uv" not in text
    fetching = [
        line for line in run_lines(bundle_steps) if re.search(r"\b(curl|wget|uv|pip)\b", line)
    ]
    assert len(fetching) == 1 and '"$MINISIGN_URL"' in fetching[0]
    fetch = step_with_env(bundle_steps, "MINISIGN_URL")
    assert fetch["env"] == {"MINISIGN_URL": MINISIGN_URL, "MINISIGN_SHA256": MINISIGN_SHA256}

    # The key: one step's env:, nowhere else, never traced.
    assert text.count("secrets.") == 1
    assert text.count(KEY_SECRET) == 1
    sign = step_with_env(bundle_steps, "FS_RELEASE_SIGNING_KEY")
    assert sign["env"] == {"FS_RELEASE_SIGNING_KEY": KEY_SECRET}
    assert "set -x" not in text
    [remove] = [s for s in bundle_steps if "forma-sign.key" in s.get("run", "") and s is not sign]
    assert remove["if"] == "always()"
    assert bundle_steps.index(remove) == bundle_steps.index(sign) + 1

    # No expression in a script: inputs reach a script through env: only.
    for step in bundle_steps:
        assert "${{" not in step.get("run", ""), step.get("name")
    assert bundle_statement_step["env"] == {
        "DIGEST": "${{ inputs.digest }}",
        "ARCH": "${{ inputs.arch }}",
    }

    # The caller's checkout is data: only git rev-parse and rev-list read it.
    [checkout] = [s for s in bundle_steps if s.get("uses", "").startswith("actions/checkout@")]
    assert checkout["with"] == {
        "path": "subject-repo",
        "fetch-depth": 0,
        "persist-credentials": False,
    }
    lines = [line.strip() for line in text.splitlines()]
    naming = [line for line in lines if "subject-repo" in line and not line.startswith("#")]
    assert naming.count("path: subject-repo") == 1
    for line in naming:
        if line != "path: subject-repo":
            assert re.search(r'\["git", "-C", "subject-repo", "(rev-parse|rev-list)"', line), line
    for line in run_lines(bundle_steps):
        code = line.split("#")[0]
        for forbidden in (r"\buv run\b", r"\bpip\b", r"\bmake\b", r"\./", r"\bcd\b", r"\bpushd\b"):
            assert not re.search(forbidden, code), line

    # The statement script is stdlib Python for the runner's python3, in isolated mode.
    assert bundle_statement_step["shell"] == "python3 -I {0}"
    assert all(
        s["shell"] == "bash" for s in bundle_steps if "run" in s and s is not bundle_statement_step
    )
    ast.parse(bundle_statement_step["run"], feature_version=RUNNERS_PYTHON)
    imports = {
        alias.name.split(".")[0]
        for node in ast.walk(ast.parse(bundle_statement_step["run"]))
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in (
            node.names if isinstance(node, ast.Import) else [ast.alias(node.module or "")]
        )
    }
    assert imports <= {"datetime", "json", "os", "pathlib", "re", "subprocess", "sys"}

    # The same artifact as an image's.
    [upload] = [s for s in bundle_steps if s.get("uses", "").startswith("actions/upload-artifact@")]
    assert upload["with"]["name"] == "release"
    assert upload["with"]["path"].splitlines() == [
        "${{ runner.temp }}/release/statement.json",
        "${{ runner.temp }}/release/statement.json.minisig",
    ]
    assert upload["with"]["if-no-files-found"] == "error"
    assert bundle_steps[-1] is upload


def test_sign_bundle_is_sign_yml_but_its_statement(
    workflow: dict[str, Any], bundle_workflow: dict[str, Any]
) -> None:
    # Every step but the statement's is sign.yml's, key for key, so sign.yml's tests hold for it.
    assert workflow["name"] == "sign" and bundle_workflow["name"] == "sign-bundle"
    assert set(bundle_workflow) == set(workflow)
    job, bundle_job = workflow["jobs"]["sign"], bundle_workflow["jobs"]["sign"]
    assert {k: v for k, v in bundle_job.items() if k != "steps"} == {
        k: v for k, v in job.items() if k != "steps"
    }
    assert len(bundle_job["steps"]) == len(job["steps"])
    for step, bundle_step in zip(job["steps"], bundle_job["steps"], strict=True):
        if step.get("id") == "statement":
            assert {k: v for k, v in bundle_step.items() if k not in ("env", "run")} == {
                k: v for k, v in step.items() if k not in ("env", "run")
            }
        else:
            assert bundle_step == step


# Every line where the bundle's statement script differs from sign.yml's, hunk by hunk: the arch
# check for the image's, the fields, and the comment. Everything else, the event, ref, repo,
# digest and run-id checks, the shallow and HEAD checks, and the file writes, is sign.yml's text.
SCRIPT_DIFFERENCES = [
    ([], ['NAME = "fs-agent"', 'ARCHES = ("x86_64", "aarch64")']),
    (
        [
            'image = env.get("IMAGE", "")',
            'if image != f"ghcr.io/{repo}".lower():',
            'refuse("the image is not ghcr.io/<repo> in lower case")',
        ],
        [],
    ),
    (
        [],
        [
            'arch = env.get("ARCH", "")',
            "if arch not in ARCHES:",
            'refuse("the arch is not x86_64 or aarch64")',
        ],
    ),
    (['"kind": "image",'], ['"kind": "bundle",']),
    (['"image": image,'], ['"name": NAME,', '"arch": arch,']),
    (
        ['comment = f"{FORMAT} {repo} {sequence} {commit}"'],
        [
            "# The comment names the kind: a signature made for an image's statement can't be put",
            "# on a bundle's, nor the other way round.",
            'comment = f"{FORMAT} bundle {repo} {sequence} {commit}"',
        ],
    ),
]


def test_the_bundle_script_shares_sign_ymls_refusals(
    statement_step: dict[str, Any], bundle_statement_step: dict[str, Any]
) -> None:
    image = statement_step["run"].splitlines()
    bundle = bundle_statement_step["run"].splitlines()
    matcher = difflib.SequenceMatcher(a=image, b=bundle, autojunk=False)
    hunks = [
        ([line.strip() for line in image[i1:i2]], [line.strip() for line in bundle[j1:j2]])
        for tag, i1, i2, j1, j2 in matcher.get_opcodes()
        if tag != "equal"
    ]
    assert hunks == SCRIPT_DIFFERENCES
    # So every refusal but the image's is the same line, in the same order, in both.
    refusals = [line for line in image if "refuse(" in line and "the image" not in line]
    assert [line for line in bundle if "refuse(" in line and "the arch" not in line] == refusals
    assert len(refusals) == 9


@pytest.mark.skipif(shutil.which("python3.12") is None, reason="no python3.12 on PATH")
def test_the_bundle_statement_script_runs_on_python_3_12(
    merged_repo: Git, run_bundle: Run, tmp_path: Path
) -> None:
    python = shutil.which("python3.12")
    assert python
    done = run_bundle(merged_repo, python=python)
    assert done.returncode == 0, done.stderr
    assert statement_of(tmp_path)["kind"] == "bundle"


def test_the_example_bundle_statement_is_what_the_script_makes(
    merged_repo: Git, run_bundle: Run, tmp_path: Path
) -> None:
    done = run_bundle(merged_repo)
    assert done.returncode == 0, done.stderr
    made = (runner_temp(tmp_path) / "release" / "statement.json").read_text()
    example = BUNDLE_EXAMPLE.read_text()
    stamp = re.compile(r'"signed_at": "[^"]+"')
    [example_stamp] = stamp.findall(example)
    assert len(stamp.findall(made)) == 1
    assert stamp.sub(example_stamp, made) == example
