# Release publication

Tracked in [#589](https://github.com/bitcldr/tadoru/issues/589).

## What

A successful push to main, and a version tag, each ask for a release. A release is two Linux archives on
GitHub Releases, for amd64 and arm64. It is also one image for both, at `ghcr.io/<owner>/tadoru` in GHCR (the
GitHub Container Registry). One build makes all of them from one commit. The packaging tests run on those bytes
before anything is published. GitHub records a digest of each, and `SHA256SUMS` lists the archives. The gates
below can refuse a request, and the newest 20 builds of main stay published.

## Why

Today nobody can install Tadoru without a Rust toolchain. `manual/install.md` says that there is no release.
The Raspberry Pi hosts of the maintainer need a binary that runs on their C library. A build of arm64 under
emulation takes too long to run on each push.

## Spec

- A `workflow_run` trigger runs in the context of the default branch. Its `github.sha` is the head of that
  branch, and the commit that passed CI (continuous integration) is `workflow_run.head_sha`. `head_branch` is
  a branch name, so a fork pull request from a branch named `main` matches `branches: [main]`.
- One push of several commits starts one CI run, for the last commit. Several pushes in a row start one run
  each, and `cancel-in-progress` cancels the older ones.
- An event that a workflow causes with `GITHUB_TOKEN`, such as a tag that a release creates, starts no run.
- A concurrency group keeps one waiting run or job by default (`queue: single`), and a newer one cancels it.
  `queue: max` keeps up to 100 in order, and it needs `cancel-in-progress: false`.
- A called workflow cannot raise the permissions of the job that calls it.
- A rerun keeps `github.run_number` and the inputs, and raises `github.run_attempt`. A run can be re-run for 30
  days.
- A draft release has no tag until it is published, but it names its target commit. Each asset carries
  `digest` (`sha256:<hex>`) and `state`.
- Measured on 2026-11-18: a draft created with a full commit as `target_commitish` keeps that commit in its
  answer and in the list. A draft makes no git tag, and `releases/tags/{tag}` does not find it. The answer of an
  upload already holds `state: "uploaded"` and the SHA-256 digest of the bytes, and the asset list shows the
  same at once.
- An OCI (Open Container Initiative) image layout lists its images in `index.json`. The image digest is the
  digest of the descriptor there, not of the file.
- [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) section 11: `0.1.0-dev.42` comes before
  `0.1.0`, and `3.0.0-alpha.2.dev.42` after `3.0.0-alpha.2`. Words sort in ASCII order, so `beta` comes
  before `dev`.
- glibc (the GNU C library) keeps old symbol versions, so a binary linked against 2.31 runs on 2.31 and later.
  Debian 11 and the 64-bit Raspberry Pi OS 11 ship 2.31.
- GitHub gives hosted arm64 runners (`ubuntu-24.04-arm`, 2 vCPUs) to private repositories, and build
  provenance attestations to private repositories only on the Enterprise Cloud plan.

## Design

[ADR-358](../00-project/02-decisions.md), [ADR-359](../00-project/02-decisions.md),
[ADR-372](../00-project/02-decisions.md), [ADR-373](../00-project/02-decisions.md) and
[ADR-374](../00-project/02-decisions.md) hold the decisions.

### CI

- **R1.** Every job of a push to main runs on the self-hosted runner `tadoru-self-hosted-runner`, `workflow
  lint` and `ci passed` included. A pull request or a run by hand runs on hosted runners with a read-only
  token. The routing is not the security control: a pull request can change it. The control is the private
  repository, fork pull request workflows turned off, and one collaborator.
- **R2.** `ci passed` needs every other job, `console`, `fuzz-replay` and `image-source` included. It fails
  unless each one succeeded. A pull request skips `fuzz-replay` and `image-source` on purpose, and there alone
  their skip passes (ADR-375). The release reads that job and the conclusion of the CI run.
- **R3.** The runner sets `RUSTUP_TOOLCHAIN`, which wins over `rust-toolchain.toml`. Each Rust job reads the
  channel from `rust-toolchain.toml`, sets `RUSTUP_TOOLCHAIN` itself, installs the channel with clippy and
  rustfmt, and checks that `rustc --version` names it.
- **R4.** A pull request runs no fuzz. A push to main builds each fuzz target and replays its seeds and its
  regressions once (ADR-375). The search runs at night in `scheduled.yml`.
- **R5.** On a hosted runner: `kernel.apparmor_restrict_unprivileged_userns=0` before `cargo test`, so the
  device tests run, with `TADORU_REQUIRE_DEVICE_TESTS` kept. A disk step removes the unused toolchains of the
  image. `CARGO_PROFILE_DEV_DEBUG=limited` holds on both runners. Not `line-tables-only`, which drops the path
  of a function that the panic test of `tadoru/tests/log_stuck.rs` reads. The cache saves on a push alone. A
  pull request does not restore it: rust-cache hashes each `CARGO` and `RUST` variable into its key, and
  `CARGO_BUILD_JOBS` is 6 on a push and 2 on a pull request. So a pull request builds with no cache.
- **R6.** The group of `ci.yml` names the event, so a run by hand on main never cancels the push run.
- **R7.** `workflow lint` runs jactionlint 1.8.2, the oldest release of the maintained fork of actionlint
  that knows `queue`. Its
  download is checked against the published SHA-256. It also runs shellcheck on the scripts of
  `packaging/release/` and on `packaging/runner.sh`.
- **R8.** `image-source` builds `packaging/Dockerfile` from source, starts the image, and asks it its health
  and one query. Its version line must name the commit. It builds only where the event changes a file under
  `packaging/`, `.dockerignore` or `console/`, or `.github/workflows/ci.yml`, `mise.toml`,
  `rust-toolchain.toml` or `Cargo.lock`. `crates/` is left out, because it changes on almost every push. A push
  compares the commit before it with its own commit, and a pull request compares its head with its base. A run
  by hand, and a push with no earlier commit, build too. A pull request skips the job (ADR-375), so its
  comparison of a head with its base runs nowhere now. `ci passed` needs the job, so a broken source image
  blocks the release of that push. On the self-hosted runner, `packaging/runner.sh` checks 20 GB of free disk
  before the build. It recovers what an earlier test left, and recovers again as the last step. A leftover that
  this last step cannot remove fails the job, and blocks the release too.
- **R9.** `console` runs the lint, the type check, the format check, the tests and the build of the console,
  with the Node and the pnpm of `mise.toml`. pnpm has an exact version there, and Node only its major, so the
  two runners can run different releases of Node. mise 2026.11.9 comes from its release, checked against its
  SHA-256, on both runners, and reads no configuration of mise above the checkout. A failed check blocks the
  release of that push (ADR-375).

Only a commit with a push CI run of its own can pass the gate. After several pushes in a row, a cancelled run
can be re-run with "Re-run all jobs", and then that commit can be tagged. The re-run cancels a newer push run
that still runs, which then needs a re-run too. A commit inside one push of several commits has no run and
cannot be tagged.

### The release workflow

`release.yml` starts on a successful CI run of a push to main, on a push of a tag `v*`, and by hand on main. A
run by hand publishes only with its input `publish`. Nothing runs until the variable `RELEASES_ENABLED` is
`true`, except a run by hand. The workflow group is `release-<ref>` with the default queue, so a newer build
of main replaces a waiting older one, and that one is skipped.

| Job | Runner | Token | Work |
| --- | --- | --- | --- |
| `plan` | self-hosted | read | The gate, the version, the helper build |
| `build` | self-hosted | read | Console once, both binaries, archives, image archive |
| `image`, `unit`, `oldest-libc`, `arm64-emulated` | self-hosted | read | The tests of the payload |
| `publish` | self-hosted | write; OIDC once public | Release, image, check, prune |

- **W1.** The jobs pass `release-plan` (`plan.json`), `release-helper` and `release-payload` by artifact ID,
  kept 30 days. Generated files stay in the temporary directory of the runner. `build` and `publish` check
  that the plan names their checkout, their payload and this run. `plan.json` holds the commit, the kind, the
  tag, the version, the Cargo version, the image, `notes_from`, the run ID, the run number and the SHA-256 of
  the helper. It holds no commit time: after `check-plan` proves that the checkout is that commit, `build`
  reads the time from git. The payload holds a byte copy of the plan at `plan.json`.
- **W2.** `publish` checks out nothing and compiles nothing. It runs the helper of `plan` after it checks the
  digest that `plan.json` records. Build scripts and procedural macros run only in read-only jobs. The runtime
  code of the helper's dependencies runs with the write token, and the digest detects a change in transfer,
  not a bad build. ADR-358 records this as an accepted risk, so the helper keeps few dependencies. It writes
  the archives with `tar` and `flate2`, without the default features of `tar`. The workflow
  checks the digest with `sha256sum` before it starts the helper. The helper also checks its own digest,
  which catches a stale or wrong file but proves nothing about a hostile one, because its code already runs.
- **W3.** `publish` has the job group `release-publish` with `queue: max` and `cancel-in-progress: false`.
  One publication runs at a time, and up to 100 wait and run later in order. A run past 100 is cancelled and
  needs "Re-run failed jobs".
- **W4.** The input `stop_after_upload` of a run by hand is off by default. Where it is on and
  `github.run_attempt` is 1, `publish` fails on purpose after the uploads.
- **W5.** Every job of a release runs on the self-hosted runner ([ADR-374](../00-project/02-decisions.md)).
  `plan` refuses a cargo configuration outside its checkout. It builds the helper from an empty environment
  with a short list of variables, for the host target that rustc names. So no target, compiler or flag of the
  runner reaches cargo. `plan` and `publish` take gh in one way, and run gh and the helper with a new home in
  the temporary directory of the job. `build` stops below 30 GB of free disk, and removes the BuildKit
  builders that earlier runs left.

### The xtask

The logic is the crate `xtask/`, a workspace member that ships nowhere. It reaches the network only through
`gh`, `git` and `skopeo`, and reads no token itself. Each decision is a pure function over parsed JSON or text.
Commands: `release plan`, `check-plan`, `build`, `check-payload`, `publish --stage draft`,
`publish --stage final`. Pruning runs inside `publish --stage final`, after the check, because the proof
of the check exists only in that process.

### The gate

- **G1.** The event is one of the three triggers.
- **G2.** A `workflow_run` is a `push`, from this repository, from exactly `.github/workflows/ci.yml`, with
  `success`. Its commit is `head_sha`, never `GITHUB_SHA`.
- **G3.** A tag resolves to `GITHUB_SHA` after a fetch, and that commit is on main.
- **G4.** A run by hand runs on `refs/heads/main`. Its commit is `GITHUB_SHA`.
- **G5.** A push CI run of that exact commit has `success` and a successful job `ci passed`.
- **G6.** The image is `ghcr.io/<owner, lower case>/tadoru`, from `GITHUB_REPOSITORY`.
- **G7.** The checkout is that commit before the helper reads any file, such as the Cargo version.
- **G8.** A build of main from the commit of the newest dev release (highest N), or from an ancestor of it, is
  refused. No older code ships as a newer dev version.

### The versions

| Input | Version and image tag | GitHub release |
| --- | --- | --- |
| Cargo `0.1.0`, main, run 42 | `0.1.0-dev.42` | prerelease |
| Cargo `3.0.0-alpha.2`, main, run 42 | `3.0.0-alpha.2.dev.42` | prerelease |
| Cargo `3.0.0-alpha.2`, tag `v3.0.0-alpha.2` | `3.0.0-alpha.2` | prerelease |
| Cargo `3.0.0`, tag `v3.0.0` | `3.0.0` | release, marked latest |

- **V1.** N is the run number of `release.yml`, with gaps.
- **V2.** A Cargo version with build metadata after `+` is refused.
- **V3.** A tag is `v` and the Cargo version, byte for byte.
- **V4.** The tag passes `tadoru_core::Version::parse_tag`.
- **V5.** The order counts tags only. A dev tag is not a tag here. A tag must rank above every earlier tag. A
  build of main must rank above the newest tag, so after `v0.2.0` it waits for a raised Cargo version. A build
  of main never blocks a tag. A refusal fails the run with "Raise the version in Cargo.toml". `plan` checks
  V5, and `publish` checks it again in its group, after C0.
- **V6.** Notes start at the newest published release below the version: a stable one for a stable version,
  any one for a prerelease. With none, the notes take the whole history.

Dev versions can go down: `0.2.0-dev.60`, then a Cargo version of `0.2.0-beta.1`, gives `0.2.0-beta.1.dev.61`.
A node on `0.2.0-dev.60` is not told of it. The binary reports the version through `TADORU_RELEASE_VERSION`,
checked in `build.rs`. An archive of the configuration keeps the Cargo version. The update check must compare
the release version ([Update check](../11-console-parity/09-update-check.md), task 7).

### The build

On the self-hosted runner, with `MISE_ENV=release` for pinned `zig` and `cargo-zigbuild`:

1. A clean checkout. The helper deletes any `console/out/` and runs `just build-console` once. It refuses a
   commit time later than now, an output directory inside the checkout or not empty, and any cargo config
   outside the repository. The console build and the zigbuild start from an empty environment with a short
   list of allowed variables, and mise sees no global or system config.
2. One `cargo zigbuild --release --locked -p tadoru --bin tadoru --features console` for
   `x86_64-unknown-linux-gnu.2.31` and `aarch64-unknown-linux-gnu.2.31`. No `target-cpu=native`. `RUSTFLAGS`
   holds only `--remap-path-prefix` flags that remove the paths of the build machine. `mise.release.lock`
   holds the checksum of each tool, and the helper refuses a tool that is not the pinned version.
3. Inside `build`, each ELF (executable and linkable format) file is read with GNU `readelf`, which the
   runner must have: 64-bit little endian, the machine and loader of its target, and type DYN or EXEC. Every
   version-needs section is held to its counts, and no `GLIBC_` need is above 2.31. The only libraries
   allowed are libc, libm, libpthread, libdl, librt, libgcc_s and the loader. The amd64 binary prints
   `tadoru <version> (<commit>)`, and a run in GitHub Actions refuses to skip that check. The check guards
   against a toolchain mistake, not a hostile binary. The run on glibc 2.31 in task 14 is the end-to-end proof.
4. `tadoru-<version>-linux-<arch>.tar.gz` holds `tadoru`, `install.sh`, the units that it installs, and
   `LICENSE`, with owner 0, sorted names and the commit time. `SHA256SUMS` lists both. The archive is flat,
   with no top directory, in ustar form. gzip uses the best level and writes no name and no time, so its bytes
   depend on the `flate2` version in `Cargo.lock`. The files come from the commit, not the working tree.
5. `packaging/release/Release.Dockerfile` copies the binaries into the layout of `packaging/Dockerfile`.
   `setcap` runs on the build platform, and no stage of the target platform runs a command. The binary is
   copied last, alone, with `--chown=0:0 --chmod=0755`, after the base and the seed directories. The build
   runs with `--provenance=false --sbom=false`, one image name, and gzip or plain layers, never zstd, and it
   exports `tadoru-<version>-image.tar` with `--output type=oci`.
6. `check-payload`: the payload holds exactly the two archives, `SHA256SUMS` and `plan.json`. Each archive
   is the very archive that the build writes from its files. Alone this proves the form only. `--checkout`
   compares the files other than the binary with the planned commit, and `--sums` compares `SHA256SUMS` with
   the digest that `build` hands over by a job output. `publish` passes `--sums`. The image part checks the
   fifth file, `tadoru-<version>-image.tar`. `index.json` names one image index, and the index names exactly
   `linux/amd64` and `linux/arm64`, with no attestation. Every blob matches its digest and size, and every
   inflated layer matches its diff ID. The last layer of each image holds only `usr/`, `usr/bin/` and
   `usr/bin/tadoru`, owned by root at 0755. The binary equals the archive binary and carries only
   `cap_net_bind_service=+ep`. A lower layer may not turn `/`, `usr` or `usr/bin` into anything but a
   directory. Each layer is read as the container runtime reads it, and anything it could read another way is
   refused. `check-payload` prints `image_digest=`, the descriptor digest that GHCR must report, and
   `--image-digest` compares it with the digest that `build` hands over by a job output.

### The tests of the payload

`image`, `unit`, `oldest-libc` and `arm64-emulated` are jobs of `release.yml`, on the self-hosted runner
([ADR-373](../00-project/02-decisions.md)). Each needs `plan` and `build`. It checks out the commit of `plan`,
and takes the payload of `build` by its artifact ID. Each holds `contents: read` alone. An artifact of the same
run downloads without a token, so the jobs need no `actions: read`. The jobs have no group of their own, and
`publish` needs each one. The one runner takes them one at a time, in an order that GitHub picks.

- `image`: every existing step on the loaded amd64 image, the binary equals the archive binary, the version
  line is exact, and port 53 works through the capability.
- `unit`: the archive's `install.sh` and every existing systemd step, on the runner itself.
- `oldest-libc`: the amd64 archive binary in `debian:bullseye` prints its version.
- `arm64-emulated`: the arm64 payload under QEMU user emulation. The binary prints the exact version in
  `debian:bullseye`, the image holds the archive binary, and the image starts and answers one query.

Emulation runs the arm64 binary on the x86-64 kernel. It does not test native arm64 behavior, the unit or the
installer. It does not test port 53 through the file capability, the refusal of `--cap-drop ALL`, the health
check of the image or the restart. The image digest stays checked by `check-payload` and publication. The
Raspberry Pi of the maintainer is a separate manual test, not a gate.

No job compiles or builds an image. Each job first runs the guards and the recovery of
`packaging/runner.sh`, then `packaging/release/unpack-payload.sh`. The script refuses a runner of the wrong
machine and a checkout of another commit. It refuses a plan of another commit, a plan that is not the flat
plan of the helper, and a sum that does not match. It refuses an archive that holds a link or a name other
than its four files. It reads the machine of the archive binary from its ELF header. So an arm64 archive with
the amd64 binary fails, also on a runner with an emulator. `arm64-emulated` passes `--emulated`. The script
then requires a runner of the other machine, and keeps every other check. Docker loads no OCI archive without a
`manifest.json`. So `skopeo` copies the image of one machine into the form that `docker load` reads. The
version line is exact: `tadoru <version> (<commit>)`, with the full commit hash. `debian:bullseye` and
`busybox` are pinned by the digest of their index.

### The guards of the test jobs

The test jobs change the machine that runs them. `packaging/runner.sh` holds each guard, recovery and cleanup
of those jobs.

- A test made a Docker object where the object carries the label key `org.tadoru.test`, or where it is a tag
  of the repository `tadoru-test`. Each job labels each container and volume that it makes with
  `org.tadoru.test=<run>.<attempt>.<job>`. A test made the install of the service where the marker
  `/etc/tadoru-packaging-test` is there. `unit` makes it right before the install, and so does `root-tests` of
  `scheduled.yml`, after a second check for an install that no test made. `differential` of `scheduled.yml`
  labels its container of BIND too.
- The script never removes an object by its name alone. A container `tadoru`, `tadoru-host`, `tadoru-53`,
  `tadoru-arm64` or `tadoru-source`, or a volume `tadoru-data`, `tadoru-arm64-data` or `tadoru-source-data`,
  with no label stops the job. So does an install of tadoru with no marker.
- The marker `/etc/tadoru-disposable-test-host` of decision 822 allows destructive host tests. A release job
  never makes it. `root-tests` of `scheduled.yml` makes it with `runner.sh disposable` right before its
  service test. That command first writes a record in `/var/lib/tadoru-root-tests`, a directory that only
  `root-tests` uses. The small tmpfs of `root-tests` has a fixed mount point in that directory, from
  `runner.sh tmpfs`, of 1 to 1024 MB. Each root test runs in the transient unit `tadoru-root-tests.scope`,
  with every process that it starts. The recovery removes the marker only where its record is there. Then it
  stops that unit, if it is loaded, and waits until it is gone. Then it unmounts the tmpfs. So a server that a
  killed test left cannot keep the tmpfs busy. A tmpfs that stays mounted fails the recovery. A marker with no
  record stays, and `runner.sh disposable` refuses it. A symbolic link or an object of another type at one of
  these paths fails `disposable`, `tmpfs` and the recovery, and so does a directory `/etc` or `/var/lib` that
  does not belong to root. So where a run is killed, the marker, the tests and the tmpfs stay until the
  recovery at the start of the next job that tests on the runner, release jobs included.
- The order in a test job: the tools and 20 GB of free disk, then the recovery, then the refusal of foreign
  objects and the check of the ports, and of sudo and systemd for `unit` or of the emulation for
  `arm64-emulated`. `root-tests` recovers before the tools. Then the steps of the job. Last, with
  `if: always()`, the recovery again.
- The recovery tries each removal, and counts an object that is gone as removed. It reads the label again right
  before each removal, and removes a container with its anonymous volumes. Then it lists what is left. Anything
  left fails the step and keeps its label for the next recovery. It removes the marker only after an
  inspection finds no part of the install. With the marker there and no sudo, it stops the job.
- The last step is best effort. A lost runner, a forced cancel, or a cancel past the five minutes of GitHub
  skips it. The first step of the next test job then does the work.

### The self-hosted runner

runner01 runs every test job, and every job of `scheduled.yml`. It needs a one-time setup, on Debian 13, as
root. No job installs a package on the runner.

1. The packages. The benchmark harness of `scheduled.yml` needs `dnsperf`:

   ```sh
   apt-get update
   apt-get install -y bind9-dnsutils iproute2 diffutils dnsperf
   ```

2. sudo without a password for the user of the runner:

   ```sh
   printf '%s ALL=(ALL) NOPASSWD: ALL\n' "<runner-user>" > /etc/sudoers.d/tadoru-runner
   chmod 0440 /etc/sudoers.d/tadoru-runner
   visudo -cf /etc/sudoers.d/tadoru-runner
   sudo -u "<runner-user>" sudo -n true
   ```

3. arm64 emulation with the flag F, kept over a reboot. Record the digest of the image of binfmt here.

   ```sh
   docker pull tonistiigi/binfmt:<tag>
   docker image inspect --format '{{index .RepoDigests 0}}' tonistiigi/binfmt:<tag>
   cat > /etc/systemd/system/tadoru-binfmt-arm64.service <<'EOF'
   [Unit]
   Description=Register QEMU user emulation for arm64
   After=docker.service
   Requires=docker.service

   [Service]
   Type=oneshot
   RemainAfterExit=yes
   ExecStart=/usr/bin/docker run --privileged --rm tonistiigi/binfmt@sha256:<digest> --install arm64

   [Install]
   WantedBy=multi-user.target
   EOF
   systemctl daemon-reload
   systemctl enable --now tadoru-binfmt-arm64.service
   cat /proc/sys/fs/binfmt_misc/qemu-aarch64
   docker run --rm --platform linux/arm64 debian:bullseye@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9 uname -m
   ```

   The entry says `enabled`, and its `flags:` line holds `F`. The last command prints `aarch64`.

4. The names of the tests are reserved on this Docker: the repository `tadoru-test`, the label key
   `org.tadoru.test`, and the names of containers and volumes above. Nothing else on the runner uses them.
5. The jobs never prune globally. Below the floor of `runner.sh disk`, 30 GB for `build` and 20 GB for a test
   job, the job stops and names the caches. Clear them by hand: `docker image prune`, `docker builder prune`,
   `rm -rf ~/.cargo/registry/cache`. The builders whose name starts with `tadoru-release-` belong to `build`.
6. skopeo 1.13.3 for `publish`, built once from its tag. Record the source commit, the digest of the Go image
   and the digest of the binary here.

   ```sh
   git clone --depth 1 --branch v1.13.3 https://github.com/containers/skopeo /usr/local/src/skopeo-1.13.3
   git -C /usr/local/src/skopeo-1.13.3 rev-parse HEAD
   docker run --rm -v /usr/local/src/skopeo-1.13.3:/src -w /src golang:1.21-bookworm@sha256:<digest> \
     make bin/skopeo DISABLE_CGO=1 GIT_COMMIT=
   install -o root -g root -m 0755 /usr/local/src/skopeo-1.13.3/bin/skopeo /usr/local/bin/skopeo
   /usr/local/bin/skopeo --version
   sha256sum /usr/local/bin/skopeo
   mkdir -p /etc/containers
   printf '%s\n' '{"default":[{"type":"insecureAcceptAnything"}],"transports":{"docker-daemon":{"":[{"type":"insecureAcceptAnything"}]}}}' \
     > /etc/containers/policy.json
   ```

   The version line must be exactly `skopeo version 1.13.3`, so `GIT_COMMIT` is empty. The Makefile of that
   tag can lack `DISABLE_CGO`. Then the same container builds it with this command:

   ```sh
   CGO_ENABLED=0 go build -tags "containers_image_openpgp exclude_graphdriver_btrfs exclude_graphdriver_devicemapper" \
     -ldflags "-X main.gitCommit=" -o bin/skopeo ./cmd/skopeo
   ```

   Before the first publication, a proof by hand runs the real binary: the line of C7 for a missing tag, a
   refused login, and the digest of a push to a throwaway tag.

7. The long fuzz of `scheduled.yml` keeps the corpus of each target on the runner, in
   `~/.cache/tadoru-fuzz-corpus/<target>` of the user of the runner. Each run merges the corpus, so it keeps
   only the inputs that add coverage. A part refuses to start while the directory holds more than 4 GB, and
   fails where it ends above 4 GB. So 4 GB is a threshold at the start of a part, not a cap. Then clear the
   largest corpus by hand with `rm -rf ~/.cache/tadoru-fuzz-corpus/<target>`. The next turn
   of that target starts from its seeds. `root-tests` installs the service and removes it, as `unit` does,
   and uses `/var/lib/tadoru-root-tests` for its record and its tmpfs. No other job writes outside its work
   directory and the caches of cargo, rustup, mise, pnpm and Docker.

8. Where the recovery of the root tests fails, every test job fails, and no release goes out. Its error
   names what stays. Clear it by hand, as root, in this order:

   ```sh
   systemctl kill --signal=KILL tadoru-root-tests.scope   # the tests and their servers
   systemctl reset-failed tadoru-root-tests.scope
   fuser -vm /var/lib/tadoru-root-tests/small-tmpfs       # what still holds the tmpfs
   umount /var/lib/tadoru-root-tests/small-tmpfs
   rm -f /etc/tadoru-disposable-test-host
   rm -rf /var/lib/tadoru-root-tests
   ```

   A command that says the unit or the mount is not there is no error. The service test can leave
   `/tmp/tadoru-service-memory-<pid>` behind as well. Remove it by hand too. Then run the job again.

### Publication

`publish` logs in with `skopeo` before any registry read. Then: the draft and its missing assets, the image,
attestations once public, publication, the check, and pruning.

The job runs on the self-hosted runner, checks out nothing and builds nothing. In each run it downloads
`gh_2.104.0_linux_amd64.tar.gz` of the cli/cli release, whatever gh the runner has. It requires its SHA-256 from
that release's checksums file, and links it into `release-bin`, first on the path. It takes skopeo 1.13.3 of the
one-time setup at `/usr/local/bin/skopeo`: a regular file of root with no write bit for its group or others,
with `/etc/containers/policy.json` beside it. Each program must answer with its version, or the job stops before
any read. gh, skopeo and the helper run with a new home in the temporary directory of the job, with
`GH_CONFIG_DIR` under it and `GH_HOST` set to `github.com`. They have a `TMPDIR` of their own, and the login in
`REGISTRY_AUTH_FILE`. Each such step first unsets the variables of the runner that name another configuration,
login or host: `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR`, `DOCKER_CONFIG`, `CONTAINERS_CONF`,
`CONTAINERS_REGISTRIES_CONF`, `CONTAINERS_STORAGE_CONF`, `REGISTRIES_CONFIG_PATH`, `GH_ENTERPRISE_TOKEN`,
`GITHUB_ENTERPRISE_TOKEN` and `GH_REPO`. So they read no configuration that an earlier job left in the home or
the environment of the runner. The proxy variables stay, because the runner can need them. The last step removes these files. This is best effort: a lost
runner leaves them until the runner tries to empty its temporary directory at its next job. The token in them
ended with the job. Every action of `release.yml` is pinned by its commit.

The `release-publish` group (W3) is the one writer. Every write of publication and pruning runs in that group,
one run at a time. A person or tool that writes releases, tags or images at the same time is outside this
contract.

Publication reads GitHub through lists, which can lag behind a write, and through reads of one release by its
ID, which it takes to show every write that GitHub answered before them. Right before it deletes an asset,
uploads one or publishes, it reads the release by its ID and requires a draft. A second push of the image
pushes the same bytes of the same payload, so it replaces nothing. A list that misses a new draft can lead to a
second draft of the same tag, which the next run refuses as two releases of one tag.

- **C0.** A release with the same tag, commit and bytes exists: check it and complete it. No order rule
  refuses it, so a rerun after a newer tag still finishes and writes no new object. A dev version below the
  floor of P2 is the exception: C8 refuses it first (ADR-366).
- **C1.** A published release whose assets differ: stop.
- **C2.** A draft asset of another digest: stop. **C3.** A draft asset whose `state` is not `uploaded`: delete
  it and upload it again.
- **C4.** The image tag with another digest: stop.
- **C5.** A git tag at another commit: stop. A tag with no release: in a tag run, the triggering tag at the
  planned commit goes on. In a build of main, stop. A tag at the commit with its published release goes on.
- **C6.** A draft whose target is not the planned commit: stop.
- **C7.** A registry read that fails for another reason than "manifest unknown": stop. The publish job pins
  skopeo 1.13.3 and runs it with `LC_ALL=C`. The reader reads "missing" only from the whole error line that
  this version prints for a missing tag:
  `time="<RFC 3339>" level=fatal msg="Error parsing image name \"docker://<image>:<version>\": reading manifest <version> in <image>: manifest unknown"`,
  with exit 1 and no output. GHCR gave it on 2026-11-18 for a package that did not exist yet and for a
  missing tag of a package that exists. That wording is an assumption. Another wording, another version, a
  401 or 403, a network error, a read past its deadline, or an output past its limit stops the run, and
  never counts as missing. A package that this repository cannot read may give the same line. The push that
  follows then fails for want of access.
- **C8.** A dev version needs a run number at or above the floor of P2, in every state and before C0. So a
  rerun of a pruned version never makes it again, and never completes a pruning that stopped. A new dev
  release also needs G8 again, in the group.
- The check after publication requires every asset and digest, the image digest, and the tag at the commit.

Nothing is ever replaced. The recovery is "Re-run failed jobs" within 30 days, with the same artifacts. A
re-run of `publish` alone writes no object of its own release, but its pruning can still delete. While the
repository is private, `SHA256SUMS` and GitHub's digest are the whole check. An image tag can be pulled while
its release is a draft, so a conflict before publication can concern a public image. A published release is
never deleted as a draft cleanup.

### Pruning

The update check reads the 150 newest releases, so dev releases past the newest 20 go.

- **P1.** A dev version has a tag that ends in `-dev.N` or `.dev.N`. A stable, alpha, beta or rc tag never goes.
- **P2.** The 20 dev releases with the highest N stay, and the lowest of them is the floor. A draft stays.
  The floor comes from the dev releases that exist when publication runs, and with fewer than 20 there is none.
  A dev release deleted by hand lowers the floor, and a pruned run can then publish again. So delete dev
  releases only through pruning.
- **P3.** A dev version below the floor goes only where the list shows its published release. A draft keeps
  its whole version. A dev tag or an image version below the floor with no release stays: it can be the rest
  of a pruning that stopped, or a draft that the list missed. The run lists it as an orphan, for deletion by
  hand. A tag that C5 meets is never below the floor. The choice assumes that a list misses only writes of
  the last seconds, and a pruned version is at least 20 releases old.
- **P4.** Per version: the release is read by its ID and must be published, with the same tag. Then the
  image, the release and the tag go, in that order, each read again right before its deletion. An object
  that reads 404 counts as done. The tag goes only where no published release holds it, and only as a
  lightweight tag at the listed commit. An annotated tag stops the run.
- **P5.** `/users/<owner>/packages/container/tadoru/versions/<id>`, or `/orgs/...`. The package must be linked
  to no other repository, or pruning deletes nothing and stops. GitHub names no repository at all in its
  answer to the `GITHUB_TOKEN` of a run, so a missing link passes (task 23), and the refusal works only for
  a token that reads the link. What keeps a run to its own package is the owner of the repository, the
  image name of the plan, and DELETE, which needs the admin role on the package. An image version with
  any other tag stays, and the run lists it as shared. A version that GitHub refuses for its downloads
  (more than 5000) stays whole, and every later run tries it again. The untagged platform images of a
  deleted index stay, because a retained index can share them.
- **P6.** At most 50 versions per run, the lowest first. A version starts only while 1500 s of the 1800 s
  of pruning are left. The next run takes the rest.
- **P7.** A pruning error fails the job, with a message that the release is published and checked. Each line
  of what the run deleted or kept is printed as it happens, so a failure still reports it. The lines are
  `pruned_version=`, `kept_version=`, `orphan_tag=`, `orphan_image=`, `shared_image=`, `pruned_count=` and
  `pruned_remaining=`. A stop at the time limit passes.

### Limits while the repository is private

A download and an image pull need a login. The update check reports `unavailable`. The deferred Pi deployment
will need a read-only token. There are no attestations. Before it goes public, the maintainer sets "Require
approval for all external contributors" and turns the attestation steps on.

Before the attestation steps are turned on, their contract needs a design of its own. The provenance must name
the planned commit as its source, also where the run's `github.sha` is a newer commit of main. Its subjects
must be the archives and the image digest, and `publish --stage final` must require that the attestation steps
succeeded.

### Go-live

1. Tasks 1 to 22b are on main. runner01 runs Debian 13 or Ubuntu 24.04 or later. It has the labels
   `self-hosted, Linux, X64`, rustup, and mise 2026.11.8 or later on the path of its runner. It has GNU
   `readelf`, git, tar, `sha256sum`, and Docker with buildx that its runner user can use. It reaches the pinned
   BuildKit and base images over the network. It has no cargo configuration outside a checkout. On 2026-11-19
   runner01 had this inventory, with Debian 13, rustup 1.29.3, mise 2026.11.9, buildx 0.38.1 and no cargo
   config, so it was not rebuilt. That date covers this inventory alone.
2. Every job of a release now runs on runner01, so it also needs the one-time setup of "The self-hosted
   runner": sudo without a password, arm64 emulation with the flag F, and skopeo 1.13.3 with its policy. It has
   evidence since 2026-11-21: tasks 24 to 30 below hold the run numbers. Publication runs again since that day.
3. A run by hand with `publish` false passes. The maintainer sets `RELEASES_ENABLED`.
4. A run by hand with `publish` and `stop_after_upload` publishes `0.1.0-dev.N` to `bitcldr/tadoru` up to the
   uploads, then fails. "Re-run failed jobs" finishes it with the same artifacts. A re-run of `publish` alone
   then passes.
5. The maintainer gives the repository the admin role on the new image package. The proof of the package API
   in task 23 runs before the first prune, which comes with the 21st dev release.

### The first real run

The move of every job of a release to the self-hosted runner ([ADR-373](../00-project/02-decisions.md) and
[ADR-374](../00-project/02-decisions.md)) needs this run before releases start again. Tasks 24 to 30 hold it.

1. Before the merge, no publication runs: the group `release-publish` is empty. The maintainer sets
   `RELEASES_ENABLED` to `false`. That does not stop a run that already passed its gate, so wait for those.
2. Do the one-time setup of "The self-hosted runner". Record the source commit and the digest of skopeo, and
   the digest of the image of binfmt.
3. Merge. Wait for the push CI of the merge commit to pass on the runner. Where the merge touches a file of the
   image, `image-source` builds there for the first time.
4. Prove the real skopeo by hand, on the runner, before any publication:
   - `skopeo inspect --raw docker://ghcr.io/bitcldr/tadoru:0.0.0-missing` with a login file. The error line
     equals the line of C7 in `xtask/src/registry.rs`.
   - `skopeo login` with a wrong token is refused.
   - Push the image archive of a payload to a throwaway tag with the command of publication, and read it back.
     The digest equals `image_digest=` of `check-payload`. Delete the tag.
5. A run by hand of `release.yml`, with `publish` false. Then check the runner: no labelled container, volume
   or `tadoru-test:*` tag, no marker, no account or group `tadoru`, and nothing on port 53 or 5300.
6. The interruption drills. After each one, a run by hand with `publish` false:
   - D1, a marker alone: cancel the run in "Install it" of `unit`, right after `claim`. Or make the marker by
     hand with `sudo touch /etc/tadoru-packaging-test`.
   - D2, a service that runs: stop the runner service while `unit` is past "Start the service". Start the
     runner again.
   - D3, a container on port 53: stop the runner service while `image` is in "Port 53 with the capability".
   - The next run recovers each state. Read which test job ran first. Repeat until a job other than the one
     that made it recovered each state. `image` or `oldest-libc` recovers D1 and D2, and `unit` or
     `arm64-emulated` recovers D3.
7. A run by hand with `publish` and `stop_after_upload`. Attempt 1 stops after the uploads. Check that
   `registry-auth.json` and `release-home` are gone. "Re-run failed jobs" finishes it, and the same check
   follows. Then a re-run of `publish` alone only checks, and the same check follows again.
8. The maintainer sets `RELEASES_ENABLED` to `true`.

## Tasks

Each task is one commit of about 400 changed lines or less. The estimate is in brackets.

- [x] 1. Docs: ADR-358 and ADR-359. [about 110]
- [x] 2. Docs: this file, `00-phase.md`, `docs/README.md`, a line of task 7 of the update check. [about 300]
- [x] 3. `ci.yml`: R1 to R7, `ci passed`, and `01-wire-format-and-transports/08-fuzzing.md`. Tests: a pull
      request runs all hosted, a push runs all self-hosted, and a skipped job fails `ci passed`. [about 150]
- [x] 4. `tadoru-core`: `dev_version` and `effective_version`. Tests: the version table, the refusals, the
      bounds, and both orders of the Spec. [about 330]
- [x] 5. `tadoru`: `TADORU_RELEASE_VERSION` in `build.rs` and its uses. Tests: `--version`, `GET /api/info` and
      the startup log show the release version. The archive keeps the Cargo version. [about 110]
- [x] 6. `xtask`: the crate, `error.rs`, `release plan` with G1, G4, G6. Tests: each trigger, a run on another
      branch, an owner with capitals. [about 350]
- [x] 7. `xtask`: `run.rs`, G2, G3, G7. Tests: a `workflow_run` of a pull request, of a fork branch `main`, of a
      failure, of another path. A tag that moved, a tag off main. `GITHUB_SHA` and `head_sha` differ with
      different Cargo versions: the plan takes `head_sha`. [about 350]
- [x] 8. `xtask`: G5, G8, V5, V6. Tests: `ci passed` passed, failed, missing, of another commit. G8 at the same
      commit, at an ancestor, at a descendant. V5: a dev build after its stable tag, a tag after many dev
      builds, a beta after `dev.60`. V6 per channel and with no release. [about 380]
- [x] 9. `xtask`: `plan.json`, the helper digest, `check-plan`. Tests: another commit, run or version, a payload
      copy one byte off, a changed helper. [about 250]
- [x] 10. `xtask`: `release build`, `mise.release.toml`, `just release-build`. Tests: archive files, modes,
      owner, and the same bytes twice. One real build of both targets through `just release-build`. [about 300]
- [x] 11. `xtask`: `check-binary` and the archive part of `check-payload`. Tests: `readelf` text of both
      machines, 2.31 passes, 2.34 is refused, a missing, extra or changed file. [about 250]
- [x] 12. `xtask`: the image part of `check-payload`. Tests on a real BuildKit export: the descriptor digest,
      one or three platforms, an attestation manifest, a missing capability, a binary that differs.
      [about 350]
- [x] 13. `release.yml` with `plan` and `build`, `Release.Dockerfile`, and `tadoru/tests/packaging.rs` for both
      Dockerfiles. Tests: jactionlint, and a run by hand that builds a payload of both targets on runner01, with
      `rustup target add` for both targets, GNU `readelf` on the runner, and the digests of `SHA256SUMS` and of
      the image as outputs of `build`. [about 330]
- [x] 14. `packaging.yml` in payload mode on amd64 and arm64. Tests: a run by hand proves the checkout, the
      download and the commit. An arm64 archive with the amd64 binary fails. [about 280]
- [x] 15. `xtask`: the decision of publication over typed observations, C0 to C6, the release marks, and one
      step per write. Tests: each state from nothing to verified, and each refusal. A crash after publication.
      A tag run with its tag and no release, and with its tag gone. An empty draft for another commit. A
      `starter` asset, several unfinished assets, and a deleted asset not yet uploaded again. A hand-made draft
      and a published release with wrong marks. A published release with a missing, a matching and another
      image. [about 1200, in two commits]
- [x] 16. `xtask`: C8, V5 and G8 again in the decision. Tests: a rerun at the floor completes and one below is
      refused, after a complete and after a stopped pruning. A lower version after a higher one. C0: a dev
      rerun after a newer tag or a newer dev release writes nothing new and asks no comparison. A draft and no
      release after a newer stable tag. Releases and tags out of order and past 100 items. The commit of an
      annotated tag. [about 350]
- [x] 17. `xtask`: registry reads with C7, and the check after publication. One deadline for each skopeo
      command and its output, the command killed at the deadline, and limits on the output. Tests: the
      measured "manifest unknown" line is missing; 401, 403, a network error, another envelope, the deadline,
      and an output past its limit stop; another skopeo is refused before any read; a tag at another commit
      fails the check. [about 1250, in three commits]
- [x] 18. `xtask`: the reads of publication. The answers of `gh api --include` with their status, pages and
      rate limits; a private copy of the payload, opened without links and without blocking, and the expected
      bytes from the checked `SHA256SUMS`; the observation of GitHub and the registry with one deadline for each
      phase, read retries with backoff, and the waits of GitHub's rate limits. A failed read is never data. A
      login or permission failure stops at once. [about 2400, in three commits]
- [x] 19. `xtask`: `release publish --stage draft|final` and W4, with the full `check-payload` on the private
      copy. After each write, a bounded read-only observation until the write shows with its expected digest. A
      failed or unanswered write stops the run after a bounded reconciliation read. Right before a deletion, an
      upload or a publication, the release is read again by its ID and must still be a draft. The check after
      publication is the success exit of every path, C0 and a repair of the image alone included, and runs
      before pruning. No write is retried. Tests against fake `gh` and `skopeo`, and real-process tests: a stop
      after each write, and an abrupt stop; each write stopped before GitHub accepts it, and each with its
      answer lost; stale reads after a lost publication and after a push; an image that reads missing after its
      push, then present; a resume to the end; `stop_after_upload` at each boundary, on attempt 1 and off on
      attempt 2, with the same payload; C0 and an image-only rerun that both reach the check. [about 2800, in five commits]
- [x] 20. `release.yml`: `publish` with W2 and W3, `.github/release.yml`, and `manual/install.md`. The job
      takes skopeo 1.13.3 from the image or the Ubuntu archive and checks `skopeo --version`, sets `LC_ALL=C`,
      and keeps its login in `$RUNNER_TEMP/registry-auth.json` through `REGISTRY_AUTH_FILE`, removed in a final
      step that always runs and kept out of every cache and artifact. A failed login stops the job before any
      read. It takes gh from the image where it answers 2.104.0 or later, or installs gh 2.104.0 with a pinned
      SHA-256, and stops before any read where `gh --version` then answers otherwise. Every action is pinned by
      commit. Tests run the real steps against fake `gh`, `skopeo` and helper. [about 1300, in three commits]
- [x] 21. `xtask`: the choice of P1 to P3 and P6. Tests: alpha, beta and rc tags among 30 dev releases, 20
      and 21 dev releases, a dev tag with no release below and above the floor, an image with one more tag, 71
      candidates. A fixture where SemVer order and run number order differ keeps the 20 highest run numbers.
      [about 580]
- [x] 22a. `xtask`: the deletions of P4 and P5 for one version, both endpoints, and the package link. Tests
      against the fakes of task 19: a stop after each deletion, objects already gone, a lagging read by tag,
      a draft that the list misses, an annotated tag, a package of another repository. [about 1000]
- [x] 22b. `xtask`: the step in `publish --stage final`, the time box and the report of P7; `release.yml`
      with the step limit and the summary; `manual/install.md`. [about 560]
- [x] 23. The go-live steps and the first release. One proof by hand on a payload that passed `check-payload`:
      push its image archive with the command of publication to a throwaway tag, read it back by tag and by
      digest, require both to hash to `image_digest=` and that digest to differ from both platform digests and
      from the archive's `index.json`, then delete the tag. Before pruning runs, prove on the hosted runner
      with the real `GITHUB_TOKEN`, against the private user-owned package `ghcr.io/bitcldr/tadoru` with the
      admin role given to the repository: what the package read gives as `repository.full_name`;
      `versions?per_page=100&state=active` pages through more than 30 versions with a `Link` header and
      `metadata.container.tags`; a version reads by its ID; DELETE of a throwaway tagged version answers 204,
      and the version then reads 404 by its ID and leaves the active list. Say whether the two platform
      manifests of a deleted index stay as untagged versions, and whether a retained image that shares them
      still pulls. Record the refusal text and status for a version with more than 5000 downloads, which the
      code matches on `more than 5000 downloads`, or say why it cannot. The code supports `/orgs/` owners,
      but they are unproven. [about 60]

      Done on 2026-11-19. Run 44476802074 passed with `publish` false. Run 44540266571 published
      `0.1.0-dev.31`: attempt 1 stopped after the asset uploads, attempt 2 pushed the image and published,
      and attempt 3, `publish` alone, only checked. The proof ran as run 44549500349 of a one-off workflow on
      the branch `proof/package-api`, on the payload of run 44476802074:
      - The tag and the digest both hashed to `sha256:bba48d01…`, which differs from both platform digests
        and from `index.json`.
      - The package read answers 200 with no `repository` key to `GITHUB_TOKEN`, while a token of the owner
        reads `bitcldr/tadoru`. The list of the owner's packages answers 400, and GraphQL lists no package.
        So P5 now refuses only a link to another repository.
      - The list of 110 versions came in pages of 100, with a `Link` header to page 2 and the tags in
        `metadata.container.tags`. A version read by its ID. Its DELETE answered 204, it then read 404 by
        its ID, and it left the active list.
      - The two platform manifests of a deleted index stay as untagged versions. A second index that shares
        them still pulls with both platforms.
      - No version of a private package reaches 5000 downloads, so that refusal stays unproven.
- [x] 24. The one-time setup of "The self-hosted runner" on runner01: the packages, sudo without a password,
      arm64 emulation with the flag F kept over a reboot, and the reserved names. Step 2 of "The first real
      run". Tests: `sudo -n true` as the runner user, the entry of `qemu-aarch64` with `F`, and `uname -m` of
      an arm64 container. Done on 2026-11-21. All three tests pass, and the flags of `qemu-aarch64` are `POCF`.
      The guards of `packaging/runner.sh` pass on the runner, called as the jobs call them. The image of
      binfmt is `tonistiigi/binfmt@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0`.
- [x] 25. skopeo 1.13.3 of the setup, and its proof by hand (step 4 of "The first real run"). Record the
      source commit, the digest of the Go image and the digest of the binary here. The source commit is
      `9e29e4cede9bdaa4a54aa5b0af86efedb823bde4`, the Go image is
      `golang@sha256:c6a5b9308b3f3095e8fde83c8bf4d68bd101fce606c1a0a1394522542509dda9`, and the SHA-256 of the
      binary is `8564e1cfd931ad036de0edfdb89c19d8ddf62c1dc0e2daec75f550b8e6ba05cd`. The version line is
      `skopeo version 1.13.3`. The proof by hand did not run as a separate step. The first publication
      (run 44911166094) is the proof: the real binary read the missing tag, logged in, and pushed the image,
      and the digest of the push equals `image_digest`.
- [x] 26. The merge and the push CI of the merge commit on the runner, with the first build of `image-source`
      where it builds (step 3). Run 44851153735 is the push CI of the merge commit `6c50bdb55`. It passed on
      the runner, and `image-source` built the image from source there in 4 minutes.
- [x] 27. A run by hand with `publish` false, and the check of the runner after it (step 5). Run 44873668608
      passed in 10 minutes. The runner held no labelled object, marker, account or listener afterward.
- [x] 28. The interruption drills D1 to D3, each recovered by a job other than the one that made it (step 6).
      Run 44876174024 holds them. D1: `unit` recovered a marker made by hand at its start. D2: the runner
      was killed in `unit` with the service running, and `image` recovered the service, the marker and the
      account. D3: the runner was killed while the container `tadoru-53` held port 53, and `arm64` recovered it. The run
      after the drills, 44885798910, passed on every job, and the runner was clean.
- [x] 29. The rehearsal of the stop after the uploads, its re-run, and a re-run of `publish` alone, each
      followed by the check of the login and of `release-home` (step 7). Run 44911166094: attempt 1 stopped
      after the uploads on purpose, attempt 2 finished `0.1.0-dev.67`, and attempt 3 re-ran `publish` alone
      and changed nothing. After each attempt the login file and `release-home` were gone.
- [x] 30. `RELEASES_ENABLED` back to `true` (step 8), with the run numbers of tasks 26 to 29 recorded here.
      Set to `true` on 2026-11-21. The run numbers are in tasks 26 to 29.
- [x] 31. The workflows of ADR-375. `ci.yml` builds each fuzz target and replays its seeds on a push, runs the
      checks of the console, and runs a pull request on hosted runners with no fuzz. `scheduled.yml` runs the
      checks of the night on the self-hosted runner as one chain, for `main` alone: the lists, the forwarders,
      the three root tests, the smoke fuzz, the fuzz rotation, and the weekly suites. It replaces
      `extended-checks.yml` and `nightly-fuzz.yml`, and `.github/workflows/README.md` is the map. Tests:
      `ci passed` needs each job, a pull request runs each job on a hosted runner, each job of the night needs
      the one before it and runs for `main` alone, and each target has one turn a week. A swap of a corpus
      that fails or is cut keeps a whole corpus. `runner.sh` stops the unit of the root tests before it
      unmounts their tmpfs, refuses a symbolic link at their paths, and recovers the marker of a disposable
      host and the tmpfs of a killed run. [about 2500, five commits]
- [ ] 32. The first night of `scheduled.yml` on runner01, with every job passed, and the check of the runner
      after it: no marker, no tmpfs in `/var/lib/tadoru-root-tests`, no unit `tadoru-root-tests.scope`, no
      install and no labelled object. Record the run number here, and the times of the night, of a push and of
      a part of the rotation. That run also closes the open task of the root tests in
      `11-console-parity/04-logs-and-stats.md`.
- [ ] An install script that downloads and checks a release (not designed yet).
- [ ] A Homebrew formula (postponed by the maintainer on 2026-11-19). It goes to the tap
      `bitcldr/homebrew-tap`. It waits for a public repository, because Homebrew cannot download
      a release asset of a private one. The design must also choose macOS builds or Linux alone, the
      token that writes to the tap, and whether the formula follows each `dev.N` release.
- [ ] A Debian package (not designed yet).
- [ ] A seccomp profile in the systemd unit (not designed yet).

## Testing

The tests of each task are on its line. Above them: jactionlint in CI, a run by hand of `release.yml`, and the
go-live proof. Last, `tadoru --version` on a Raspberry Pi with the 64-bit Raspberry Pi OS 11.

## Deferred work

- Nightly builds, the mapping of Pi hosts, `ansible-pull` roles, timers, health reports and a rollout.
- A moving image tag, an SBOM (software bill of materials), and musl builds, which need a measurement first.
- Attestations while the repository is private.

## References

- [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
- [Events that trigger workflows](https://docs.github.com/en/actions/writing-workflows/choosing-when-your-workflow-runs/events-that-trigger-workflows#workflow_run)
- [Control the concurrency of workflows and jobs](https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/control-the-concurrency-of-workflows-and-jobs)
- [Re-running workflows and jobs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)
- [OCI Image Layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
- [REST endpoints for packages](https://docs.github.com/en/rest/packages/packages)
- [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)
- [jactionlint](https://github.com/jdx/jactionlint)
