# The workflows

Six files, each with one reason to run. Every job runs on a GitHub-hosted runner: `ubuntu-24.04`, or
`ubuntu-24.04-arm` for the arm64 tests of a release, or `macos-26` for the macOS archive. Each names its image by version, never `ubuntu-latest`, because
from Ubuntu 26.04 on the image ships coreutils that are not GNU, and the release scripts read the output of GNU
`sha256sum` and GNU `stat`. A hosted runner is a new machine for each job, so no job reads a file that another job
left: a job takes the files of another job from an artifact of the run. The gate of a push replays the fuzz seeds and
searches no new input, and the smoke fuzz and the slow checks run at night.

| File            | Starts on                                                      | Runs on                            | What it does                                                                                                                                                                                                                                                              | Cost                                                 |
| --------------- | -------------------------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| `ci.yml`        | A pull request, a push to `main`, a run by hand                | `ubuntu-24.04`                     | The gate. Format, clippy, the Rust tests, the console checks, the workflow lint and the advisories check of the dependencies, in the root lock and in each fuzz lock, the fuzz replay and the image from source. `ci passed` is the one status                            | About 25 minutes for a push (an estimate)            |
| `release.yml`   | A tag `v*`, a run by hand on `main` that publishes nothing     | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26` | The release of one commit: `plan`, `console`, `build-macos`, `build`, three test jobs on amd64 and on arm64, `macos`, `list`, `sign`, `publish`, then `homebrew`, which writes the formula into the Homebrew tap, and `site`, which calls the deploy hook of the public site. `publish` alone asks for an OIDC token and writes the provenance statements. `sign` signs `SHA256SUMS` in the environment `release`, once the maintainer approves it, and alone reads the secret `RELEASE_SIGNING_KEY`. `homebrew` alone reads the secret `HOMEBREW_TAP_TOKEN`, and `site` alone reads `CLOUDFLARE_DEPLOY_HOOK` | About 40 minutes without `publish` (an estimate) |
| `scheduled.yml` | 03:00 UTC each day, a run by hand                              | `ubuntu-24.04`                     | The advisories of the dependencies, in the root lock and in each fuzz lock, the published lists, the public forwarders, the three root tests, the smoke fuzz and the fuzz rotation. On Sunday also the benchmark run, the comparison with BIND, the bound, the long walk of a signed zone and the lookups | The jobs run side by side, the longest about 2 hours |
| `codeql.yml`    | A pull request, a push to `main`, each Monday, a run by hand   | `ubuntu-24.04`                     | The code scan of GitHub for Rust, TypeScript and the workflows. It skips the tests, the fuzz targets and the harnesses (`.github/codeql/codeql-config.yml`)                                                                                                               | About 10 minutes (an estimate)                       |
| `coverage.yml`  | A push to `main`, a run by hand                                | `ubuntu-24.04`                     | The test coverage of the Rust workspace with cargo-llvm-cov, sent to Coveralls. It reads the secret `COVERALLS_REPO_TOKEN`, so no pull request runs it. It is not part of the gate                                                                                        | About 40 minutes (an estimate)                       |
| `site.yml`      | A push to `main` that changes `docs/` or `cookbook/`, a run by hand | `ubuntu-24.04` | Calls the deploy hook of the Cloudflare Pages project of the public site, which builds the site again from the manual and the cookbook. It reads the secret `CLOUDFLARE_DEPLOY_HOOK`, so no pull request runs it                                                                           | Under a minute                                       |

## What runs where

- A pull request and a push run every job of `ci.yml`, whatever files they change, so a pull request is checked as
  the push after its merge is. `ci.yml` starts on no event that gives the secrets of the repository to the code of a
  pull request, and no job of it asks to write.
- A release comes only from a tag that the maintainer pushes, of a commit whose CI run of a push passed. `ci passed`
  needs each job of `ci.yml`, so a failed or skipped job of a push blocks a release of that commit.
- Each test job of a release runs twice, once on an amd64 runner and once on an arm64 runner, so no architecture is
  tested under emulation. `build` makes both binaries on amd64, the arm64 one as a cross build.
- A release has a macOS archive where the variable `MACOS_RELEASES` of the repository is `true`. Otherwise `build-macos`
  and `macos` run on Linux and do nothing, and `homebrew` does not run.
- The fuzz rotation keeps its corpora in the cache of GitHub, one cache for each night and part.
- Each job of `scheduled.yml` runs only for `main`, so a run by hand of another branch runs no job of that file. The
  condition is in the copy of the file on each branch, so a branch can remove it. It is not a security control.
- A run by hand of `scheduled.yml` takes the input `suite`: `all`, `advisories`, `bench`, `differential`, `blocklists`,
  `forwarders`, `bounds`, `signed-walk`, `lookups`, `smoke-fuzz`, `fuzz-rotation` or `root-tests`. `fuzz_slot` and
  `fuzz_minutes` choose the night and the minutes of the rotation.

## Keep the fuzz locks in step

Each fuzz workspace has a `Cargo.lock` of its own, and the job `advisories` of `ci.yml` and `scheduled.yml` reads all of
them, the root one too, with `--locked`. A change of a `Cargo.toml` of the root workspace, such as a feature of a
dependency, can leave a fuzz lock behind, and the job then fails with the error `stale lock`. After such a change, bring
every fuzz lock in line:

```sh
for m in crates/*/fuzz/Cargo.toml; do cargo update --workspace --manifest-path "$m"; done
```

A fuzz workspace that is added later is read with no edit of the job. A fuzz lock that an advisory names moves with
`cargo update --manifest-path <fuzz Cargo.toml> -p <crate>`.

## Add a fuzz target

Put its name in the matrix of `ci.yml`, in the matrix of `scheduled.yml` and in the list `ROTATION` of
`scheduled.yml`. `crates/dns-proto/tests/fuzz_schedule.rs` fails until all three name it.
