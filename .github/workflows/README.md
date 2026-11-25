# The workflows

Three files, each with one reason to run. The self-hosted runner runs one job at a time, so a job of one file waits
for the job that runs now in another. The times are those of runner01. Every job of a release runs on the
self-hosted runner, its tests, `plan` and `publish` included, because hosted minutes cost money while the repository
is private and the runner already builds each release. The gate of a push replays the fuzz seeds and searches no new
input, and the smoke fuzz and the slow checks run at night, so a release does not wait behind a long run on the one
runner. The decisions behind them are in `server/00-project/02-decisions.md` of the repository bitcldr/tadoru-docs.

| File            | Starts on                                                      | Runs on                                                                        | What it does                                                                                                                                                                                  | Cost                                                                                                                                                           |
| --------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ci.yml`        | A pull request, a push to `main`, a run by hand                | Hosted for a pull request and a run by hand. The self-hosted runner for a push | The gate. Format, clippy, the Rust tests, the console checks, the workflow lint and the advisories check of the dependencies, in the root lock and in each fuzz lock. A push adds the fuzz replay and the image from source. `ci passed` is the one status                      | About 25 minutes on the runner for a push (an estimate). A pull request uses the hosted minutes of four jobs and the gate, and builds with no cache of `main` |
| `release.yml`   | A passed CI run of a push to `main`, a tag `v*`, a run by hand | The self-hosted runner                                                         | The release of one commit: `plan`, `build`, four test jobs and `publish`                                                                                                                      | About 10 minutes without `publish`. No hosted minute                                                                                                           |
| `scheduled.yml` | 03:00 UTC each day, a run by hand                              | The self-hosted runner                                                         | The advisories of the dependencies, in the root lock and in each fuzz lock, the published lists, the public forwarders, the three root tests, the smoke fuzz and the fuzz rotation. On Sunday also the benchmark run, the comparison with BIND, the bound and the lookups | About 4 hours a night, 5 on Sunday. No hosted minute                                                                                                           |

## What runs where

- A pull request runs on hosted runners. It runs no fuzz, and it builds no image. The routing does not keep its code
  off the self-hosted runner, because a pull request runs its own copy of `ci.yml`. The controls are one
  collaborator, and the setting that runs no workflow for a pull request from a fork. The repository belongs to a
  user, so GitHub offers no group of runners to limit it further.
- A release starts only after a CI run of a push passed. `ci passed` needs each job of `ci.yml`, so a failed or
  skipped job of a push blocks the release of that push.
- The jobs of `scheduled.yml` form one chain, so only one job of the night waits for the runner at a time. A
  release that comes in the night still waits. A release has seven jobs, which run one at a time. Before each of
  them, a job of the night can take the runner first, so a release can wait for seven jobs of the night, of up to
  100 minutes each. In the worst case it
  waits until the night ends. The night starts at 03:00 UTC, and takes about 4 hours, or 5 on Sunday. A push to
  `main` in the night waits the same way.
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
for m in crates/*/fuzz/Cargo.toml tadoru/fuzz/Cargo.toml; do cargo update --workspace --manifest-path "$m"; done
```

A fuzz workspace that is added later is read with no edit of the job. A fuzz lock that an advisory names moves with
`cargo update --manifest-path <fuzz Cargo.toml> -p <crate>`.

## Add a fuzz target

Put its name in the matrix of `ci.yml`, in the matrix of `scheduled.yml` and in the list `ROTATION` of
`scheduled.yml`. `crates/dns-proto/tests/fuzz_schedule.rs` fails until all three name it.
