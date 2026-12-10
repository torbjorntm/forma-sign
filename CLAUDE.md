# CLAUDE.md

forma-sign is a public repo holding two reusable workflows that sign a caller's release statement (`fs-release-statement/1`) with minisign: `.github/workflows/sign.yml` for an image (kind `image`) and `.github/workflows/sign-bundle.yml` for fs-platform's agent bundle (kind `bundle`). Its whole job is security: it runs none of the caller's code, keeps the key off command lines and out of logs, and signs only a push to `main`. fs-platform verifies what it signs (`fs_platform.signing`) and checks that each caller pins it at a commit on this repo's `main`. The README says what it signs and how to call it.

## Checks (what CI runs)

```bash
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run pytest -q
```

`actionlint .github/workflows/*.yml` is worth running too when it's installed.

## Rules for sign.yml and sign-bundle.yml

Both follow every rule below. `sign-bundle.yml` is `sign.yml` with another statement: every step but the statement's is the same, key for key, and a test holds it so. A fix to a shared step goes in both.

- **`sign.yml` doesn't change for the bundle kind.** A test pins its sha256 at fs-platform's `SIGNER_FLOOR`. Changing it on purpose means moving that sha256 and asking fs-platform to move its floor.

- **The caller's checkout is data.** Only `git -C subject-repo rev-parse` and `rev-list` touch it. No `working-directory` into it, and nothing in it is installed, built or run (no `uv run`, `pip`, `make` or `./`). The statement script runs from the workspace, so no config of the caller's is found.
- **Nothing unchecked is downloaded** into the job that holds the key: no setup-uv or other tool installer. The statement script is stdlib Python for the runner's own `python3` (3.12 on the pinned `ubuntu-24.04`), run with `-I`. forma-sign's own CI, which holds no key, may use setup-uv.
- **No expression in a script.** Inputs and contexts reach a `run:` through `env:` only. A refusal names no input, so nothing the caller chose is echoed into the log.
- **The key** is declared under `on.workflow_call.secrets` as `required`, and callers pass it by name, never with `secrets: inherit`. It is `${{ secrets.FS_RELEASE_SIGNING_KEY }}` in one step's `env:` and nowhere else. It's written with a builtin to a `0600` file under `$RUNNER_TEMP`, the variable is unset before minisign runs, and an `if: always()` step removes the file. No `set -x`. An empty key fails before signing.
- **The job** keeps its exact `if` (push to `refs/heads/main`), `environment: release-signing` and `permissions: {contents: read}`, and has no `continue-on-error`.
- **Pins:** every Action by full commit, with its tag in a comment. minisign by its release URL and sha256, checked with `sha256sum -c` before it runs. minisign 0.12 signs prehashed by default: no `-H` when signing.
- **The format is fixed.** `fs-release-statement/1`'s fields and trusted comment, for each kind, match fs-platform's `fs_platform.signing` (`statement` for `image`, `bundle` for `bundle`). A change is a new version (`/2`), made with fs-platform's side first. If a script's output changes, regenerate its example from the tests' fixed run and copy it to fs-platform: `examples/statement.json` to `tests/data/forma-sign-statement.json`, `examples/bundle-statement.json` to `tests/data/forma-sign-bundle-statement.json`.
- Callers pick up a change only when they move their pin, and fs-platform refuses a pin below its `SIGNER_FLOOR` (`sign.yml`) or `BUNDLE_SIGNER_FLOOR` (`sign-bundle.yml`).

## Rules (from the Forma Systems workspace)

- **Branches:** never commit to `main`. Branch, open a PR, squash-merge when CI is green.
- **Dependencies:** releases at least two weeks old (`exclude-newer = "14 days"`), with `uv.lock` committed. Add none without asking.
- **No secrets and no real data.** Test keys and values are made up. Emails only at example.com, and no person is named anywhere: the repo is public.
- **A test's child process** gets an explicit, minimal `env=` (`child_env(...)` in `tests/conftest.py`), never `os.environ`. Never print an environment or a secret.
- **No outside hosts from tests.**
- **Everything is in English.**
- **Outward-facing actions** (pushing, GitHub settings, releases) need an explicit go-ahead.
