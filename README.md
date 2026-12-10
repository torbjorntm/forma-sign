# forma-sign

Two reusable GitHub Actions workflows that sign a release statement for a commit on a repository's `main`. Maintained by Forma Systems.

- `.github/workflows/sign.yml` signs an image's digest (kind `image`), for a customer's repository.
- `.github/workflows/sign-bundle.yml` signs a bundle's digest and arch (kind `bundle`), for fs-platform's agent bundle. It is `sign.yml` with another statement: every step but the statement's is the same, and so is everything below about the key, the checkout and the pins.

## What it signs

A statement in the format `fs-release-statement/1`: JSON, signed as its exact bytes with [minisign](https://jedisct1.github.io/minisign/) 0.12 (Ed25519, prehashed).

| Field | What it holds |
|---|---|
| `format` | `fs-release-statement/1` |
| `kind` | `image` |
| `repo` | the caller's `owner/name` (`GITHUB_REPOSITORY`) |
| `commit` | the pushed commit, 40 hex digits |
| `sequence` | the commit's first-parent count on `main`, from 1 |
| `image` | `ghcr.io/<repo>`, in lower case |
| `digest` | the image's digest, `sha256:` and 64 hex digits |
| `run` | `{"id": …, "attempt": …}` of the signing run |
| `signed_at` | the time it was signed, UTC, to the second |

The signature's trusted comment is `fs-release-statement/1 <repo> <sequence> <commit>`, so a signature made for one statement can't be put on another. `examples/statement.json` is one the tests make.

The run's artifact is `release`, holding `statement.json` and `statement.json.minisig`.

### The bundle kind

`sign-bundle.yml` signs a statement in the same format, `fs-release-statement/1`, of kind `bundle`:

| Field | What it holds |
|---|---|
| `format` | `fs-release-statement/1` |
| `kind` | `bundle` |
| `repo` | the caller's `owner/name` (`GITHUB_REPOSITORY`) |
| `commit` | the pushed commit, 40 hex digits |
| `sequence` | the commit's first-parent count on `main`, from 1 |
| `name` | `fs-agent` |
| `arch` | the bundle's architecture, `x86_64` or `aarch64` |
| `digest` | the bundle file's digest, `sha256:` and 64 hex digits |
| `run` | `{"id": …, "attempt": …}` of the signing run |
| `signed_at` | the time it was signed, UTC, to the second |

Its trusted comment is `fs-release-statement/1 bundle <repo> <sequence> <commit>`: it names the kind, so a signature made for an image's statement can't be put on a bundle's, nor the other way round. `examples/bundle-statement.json` is one the tests make. The artifact is the same `release`.

## What it refuses

It signs only a `push` to `refs/heads/main`. It refuses, and signs nothing, when:

- the event isn't a push, or the ref isn't `refs/heads/main`;
- the image isn't `ghcr.io/<repo>` in lower case (`sign.yml`);
- the arch isn't `x86_64` or `aarch64` (`sign-bundle.yml`);
- the digest isn't `sha256:` and 64 lower-case hex digits;
- the checkout is shallow, or its `HEAD` isn't the run's commit (`GITHUB_SHA`);
- the signing key is empty.

## It runs none of the caller's code

The caller's repository is checked out into `subject-repo` with `persist-credentials: false`, as data. Only `git rev-parse` and `git rev-list --first-parent --count` read it. No step works in it, nothing in it is installed, built or run, and the inputs reach the statement script through `env:` only, never spliced into a script. The script is stdlib Python, run from the workspace with the runner's own `python3 -I` on `ubuntu-24.04`.

The job downloads one tool: minisign, from its 0.12 release, checked against a pinned sha256 before it runs. Every Action is pinned by commit.

## The key

The key is an unencrypted minisign secret key (`minisign -G -W`). It lives in the caller's GitHub environment `release-signing`, as the secret `FS_RELEASE_SIGNING_KEY`, with the environment's deployment branches set to `main` only. The signing job names that environment, so the caller's workflows never do.

The caller passes it by name (below), and the workflow declares it `required`. In the run, the key reaches one step's `env:`. That step writes it with a shell builtin to a `0600` file under `$RUNNER_TEMP`, unsets the variable and runs minisign on the file. The next step removes the file, whether or not signing succeeded. The key is never on a command line or in the log.

## How to call it

Pin it by a commit on this repository's `main`, on one line, and pass the key by name:

```yaml
jobs:
  # ... a job `image` that pushes the image and outputs its digest ...

  sign:
    needs: image
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    permissions:
      contents: read
    uses: torbjorntm/forma-sign/.github/workflows/sign.yml@<40-hex commit>  # <tag or date>
    with:
      image: ghcr.io/<owner>/<name>
      digest: ${{ needs.image.outputs.digest }}
    secrets:
      FS_RELEASE_SIGNING_KEY: ${{ secrets.FS_RELEASE_SIGNING_KEY }}
```

- Write the image in lower case: `github.repository` keeps the owner's capitals.
- Use a commit, not a tag or a branch: a commit is the only reference that can't move.
- Pass the key by name, never with `secrets: inherit`: `inherit` would hand the signer every secret your repository and organization have, and it works only within one organization. The name may exist only in your `release-signing` environment. The signer's job runs only for a push to `main` (its `if:`): a run on any other branch, or for any other event, skips it, so it never reaches the key. The sign step also fails a run whose key is empty.
- Don't name the environment in your workflows: the signer names it.

A bundle is signed the same way, with `sign-bundle.yml` and the bundle's digest and arch:

```yaml
jobs:
  # ... a job `bundle` that builds the bundle, uploads it and outputs its digest ...

  sign-bundle:
    needs: bundle
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    permissions:
      contents: read
    uses: torbjorntm/forma-sign/.github/workflows/sign-bundle.yml@<40-hex commit>  # <tag or date>
    with:
      digest: ${{ needs.bundle.outputs.digest }}
      arch: x86_64
    secrets:
      FS_RELEASE_SIGNING_KEY: ${{ secrets.FS_RELEASE_SIGNING_KEY }}
```

## Development

```bash
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run pytest -q
```

The tests read the workflows as data: they check the pins, the job's conditions, where the key goes and that nothing touches the checkout but git. They run each statement script, and the signing step with a stand-in minisign, in temporary git repositories.
