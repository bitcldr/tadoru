# The workflows

Five files, each with one reason to run. Every job runs on a GitHub-hosted runner: `ubuntu-24.04`, or
`ubuntu-24.04-arm` for the arm64 tests of a release. Each names its image by version, never `ubuntu-latest`, because
from Ubuntu 26.04 on the image ships coreutils that are not GNU, and the release scripts read the output of GNU
`sha256sum` and GNU `stat`. A hosted runner is a new machine for each job, so no job reads a file that another job
left: a job takes the files of another job from an artifact of the run. The gate of a push replays the fuzz seeds and
searches no new input, and the smoke fuzz and the slow checks run at night.

| File            | Starts on                                                      | Runs on                            | What it does                                                                                                                                                                                                                                                              | Cost                                                 |
| --------------- | -------------------------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| `ci.yml`        | A pull request, a push to `main`, a run by hand                | `ubuntu-24.04`                     | The gate. Format, clippy, the Rust tests, the console checks, the workflow lint and the advisories check of the dependencies, in the root lock and in each fuzz lock. A push adds the fuzz replay and the image from source. `ci passed` is the one status                | About 25 minutes for a push (an estimate)            |
| `release.yml`   | A passed CI run of a push to `main`, a tag `v*`, a run by hand | `ubuntu-24.04`, `ubuntu-24.04-arm` | The release of one commit: `plan`, `build`, three test jobs on amd64 and on arm64, and `publish`                                                                                                                                                                          | About 20 minutes without `publish` (an estimate)     |
| `scheduled.yml` | 03:00 UTC each day, a run by hand                              | `ubuntu-24.04`                     | The advisories of the dependencies, in the root lock and in each fuzz lock, the published lists, the public forwarders, the three root tests, the smoke fuzz and the fuzz rotation. On Sunday also the benchmark run, the comparison with BIND, the bound and the lookups | The jobs run side by side, the longest about 2 hours |
| `codeql.yml`    | A pull request, a push to `main`, each Monday, a run by hand   | `ubuntu-24.04`                     | The code scan of GitHub for Rust, TypeScript and the workflows. It skips the tests, the fuzz targets and the harnesses (`.github/codeql/codeql-config.yml`)                                                                                                               | About 10 minutes (an estimate)                       |
| `coverage.yml`  | A push to `main`, a run by hand                                | `ubuntu-24.04`                     | The test coverage of the Rust workspace with cargo-llvm-cov, sent to Coveralls. It reads the secret `COVERALLS_REPO_TOKEN`, so no pull request runs it. It is not part of the gate                                                                                        | About 40 minutes (an estimate)                       |

## What runs where

- A pull request runs only the parts it changes. The job `changes` of `ci.yml` reads the diff: a pull request that
  changes only `console/` skips the Rust tests and the advisories, and one that changes no file of `console/` skips
  the console checks. A change under `console/i18n/`, of `mise.toml` or `mise.lock`, or of `ci.yml` runs both parts,
  and a push runs every job. `ci passed` accepts such a skip only on a pull request, and only where `changes` found
  no file of that part.
- A pull request runs no fuzz, and it builds no image. `ci.yml` starts on no event that gives the secrets of the
  repository to the code of a pull request, and no job of it asks to write.
- A release starts only after a CI run of a push passed. `ci passed` needs each job of `ci.yml`, so a failed or
  skipped job of a push blocks the release of that push.
- Each test job of a release runs twice, once on an amd64 runner and once on an arm64 runner, so no architecture is
  tested under emulation. `build` makes both binaries on amd64, the arm64 one as a cross build.
- The fuzz rotation keeps its corpora in the cache of GitHub, one cache for each night and part.
- Each job of `scheduled.yml` runs only for `main`, so a run by hand of another branch runs no job of that file. The
  condition is in the copy of the file on each branch, so a branch can remove it. It is not a security control.
- A run by hand of `scheduled.yml` takes the input `suite`: `all`, `advisories`, `bench`, `differential`, `blocklists`,
  `forwarders`, `bounds`, `lookups`, `smoke-fuzz`, `fuzz-rotation` or `root-tests`. `fuzz_slot` and `fuzz_minutes`
  choose the night and the minutes of the rotation.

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
