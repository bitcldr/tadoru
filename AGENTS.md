# Ariadne — Agent Steering

Ariadne is a DNS + DHCP server written in Rust from scratch (Technitium-inspired,
homelab-targeted, learning-focused). **The `docs/` directory is the source of truth
for what to build and how.** Read before coding:

1. `docs/README.md` — map of the design tree, and where each phase stands.
2. `docs/00-project/01-architecture.md` — crate layout and dependency rules
   (which crate may depend on which; violations are design bugs).
3. `docs/00-project/02-decisions.md` — ADR log. Do not contradict an ADR without
   appending a new one that supersedes it.
4. `docs/00-project/05-storage-layout.md` — where every file and database lives, and
   per file: whether the cluster converges on its content, what deleting it costs, and
   whether it is secret.
5. `docs/00-project/06-rust-style.md` — naming conventions, type and error style,
   test rules. Read before adding a method to an existing type.
6. `docs/NN-*/00-phase.md` of the current phase — goal, exit criteria, and the
   ordered feature files. Implement feature files in order.

## Two documentation trees

`docs/` and `manual/` have different readers, and a page belongs to one of them.

- `docs/` is for whoever changes the code: phases, feature designs, ADRs, and the
  reasoning behind each decision. This is the source of truth for what to build.
- `manual/` is for whoever runs the server: the API, the configuration, the CLI,
  accounts, the query log, backup, and what a refusal means. It says what the server
  does, and the reason only where the reason changes what somebody does. Design history
  stays in `docs/`. `manual/README.md` is its index, and it lists only pages that exist.

Rules:

- Do not write a design in `manual/`, and do not write operator instructions in
  `docs/`. A `docs/` page that a user needs is a `manual/` page in the wrong tree.
- The two trees do not link to each other (ADR-028). A `manual/` page never points into
  `docs/`, never cites an ADR, and never names a numbered design file. A decision number
  means nothing to whoever runs the server. Put the reason in the page's own words, or
  leave it out. A `docs/` page does not link into `manual/` either. The exception is a task
  that says to write or update a manual page, which names the file.
  `ariadne/tests/manual.rs` fails on a page that carries `docs`, `ADR-` or a name like
  `06-config-cli.md`. That covers the generated page too, and
  `crates/api/src/reference.rs` takes each citation out of a doc comment on the way there.
- Generate a reference page where the code already holds the facts. `manual/api.md`
  comes from the OpenAPI document (`crates/api/src/reference.rs`), and a test refuses a
  difference. Never hand-edit a generated page. Change the code it comes from.
- A written manual page whose subject is a list the code owns gets a test that holds it to
  that list. `manual/configuration.md` names every setting (`crates/config/src/raw.rs`),
  and `manual/cli.md` names every command and flag (`ariadne/src/main.rs`). Add the page
  entry in the same commit as the setting or the command, or the build fails.
- A `manual/` page starts with the answer and stays in the plain English of the
  `simple-english` skill, the same as `docs/`.

## Work order

Phases are the numbered `docs/` directories; work them in directory-name order.
Current phase: **08 (encrypted transports)**. Phases 05 and 06 are done. Phases 04 and 07 keep a
few open tasks. They wait for a second machine, a release, outside tools or phase 08, and
`docs/README.md` names them.

## Change workflow

Every task goes through a pull request (PR), and the maintainer's review of it is the gate. Follow
this loop for every change. Do not shortcut it, and do not merge without approval.

1. **Branch.** Start from an up-to-date `main`, on a branch named after the task, such as
   `08.02-doh-manual`. One task is one branch and one PR.
2. **Make the change.** Code, plus the doc updates the change requires: ticked
   tasks, ADRs, the status table. "Keep docs up to date" below lists them.
3. **Verify it.** Run `cargo test`, `RUSTFLAGS="-D warnings" cargo clippy --all-targets`,
   and `cargo fmt --all -- --check`. Fix what they find. Clippy passes only with no
   warning anywhere in the workspace, including a warning in code you did not touch.
4. **Have Codex review it as a judge.** Give it the actual diff or file list. Ask
   it to find what is wrong or fragile, not to approve. Fix what is valid, and
   say plainly which findings you rejected and why. After a round of fixes, ask again,
   until a round finds nothing valid.
5. **Commit, push, and open the PR.** "Commit messages" below gives the format. The PR title
   is the commit subject. The body says what changed and why, the test and lint result, and
   what Codex found, with the findings you rejected and why. Its first line links the issue of
   the feature: `Part of #N`, with the number from the link under the title of the feature file.
   A change that belongs to no feature file, such as a CI fix, leaves that line out. Nothing goes
   after the last paragraph, as in a commit. Assign the PR to `bitcldr`
   (`gh pr create --assignee bitcldr`). In the chat, give the PR link and a short summary.
6. **Wait for the review on the PR.** Do not start the next task. The maintainer approves,
   asks for changes, or comments. Answer each comment on the PR. A fix is a new commit on the
   branch, verified and reviewed as in steps 3 and 4. Then say in the PR what changed.
7. **On approval: merge, then move on.** Squash-merge the PR with the commit message of step 5
   as the message, and delete the branch. Pull `main`. Tick the task on GitHub with the hash of
   the merge commit on `main`, as "Tracking on GitHub" below describes. Then start the next task of
   the feature file, without asking.

Notes:

- The PRs open as `bitcldr`, the maintainer's own account, and GitHub refuses an approval of
  one's own PR. Read the comments and the reviews with
  `gh pr view N --json state,comments,reviews`, and the reactions on the PR description with
  `gh api repos/bitcldr/ariadne/issues/N/reactions`. Approval is one of these by the maintainer:
  - a comment or a review whose whole text is `lgtm`, in any case;
  - a thumbs-up (`+1`) or a rocket (`rocket`) reaction on the PR description.

  It counts only when no other comment on the PR, from anybody, is still open. A comment is open
  until your reply on the PR answers it, with the commit of the fix where there is one. If an
  approval arrives while a comment is open, answer the comment and wait for a new approval. A
  reaction stays on the description, so a new one means a reaction added after your answer.
  A formal approval counts where GitHub allows one. Any other comment or reaction, and silence,
  are not approval.
- A merge by the maintainer is approval too, with or without a comment. Then skip the
  squash-merge of step 7. Pull `main`, tick the task, and start the next task.
- A PR closed without a merge is a rejection. Stop, and ask what to do.
- One PR is open at a time. The next task starts from `main` after the merge.
- A trivial edit (a typo, comment wording, formatting) skips the Codex review. It
  still goes through a PR.

## Tracking on GitHub

Tasks live in two places, and the two must agree: the checklists in `docs/`, and the GitHub
project <https://github.com/users/bitcldr/projects/4> of the repository `bitcldr/ariadne`. The
docs are the source of truth. GitHub mirrors them, so a task is ticked in the doc first.

- **One milestone per phase**, titled `NN Phase title`. The `00-phase.md` of the phase links it
  on the line under its title.
- **One issue per feature file**, titled `[Type] NN.FF Feature title`. `Type` is `Feat`, `Docs`,
  `Test`, `CI`, `Fix`, `Chore` or `Perf`, with the matching lowercase label. It is assigned to
  `bitcldr`, sits in the milestone of its phase, and is an item of the project. The feature file
  links it on the line under its title: `Tracked in [#N](https://github.com/bitcldr/ariadne/issues/N).`
- **The issue body lists the tasks of the file** as a checklist, in the order of the file. A done
  task carries the short hash of the commit that ticked it, such as `(1431dd4)`.

The rules:

- After the merge of a PR that ticks a task, tick the same line in the issue. Add the short hash
  of the merge commit on `main`, which `gh pr view N --json mergeCommit` names. A hash of the
  branch stops existing with the branch.
  When the last task of a file is done, close the issue as completed.
- A task added to a file is added to its issue. A task deleted from a file is deleted from it.
- A new feature file gets its issue in the commit that adds the file, and the link under its
  title. A new phase gets its milestone the same way.
- Use `gh` as `bitcldr`. Adding an item to the project needs the token's `project` scope. If
  `gh` refuses for want of it, say so and leave the item for the maintainer.

## Consulting Codex

Use Codex as a reviewer on every non-trivial change, which is step 3 above. Use
it also for a second opinion before a design decision that would write an ADR or
reverse one.

```bash
codex exec --sandbox read-only --skip-git-repo-check \
  -c stream_idle_timeout_ms=600000 "PROMPT" < /dev/null
```

Notes learned the hard way:

- Omit `-m` and let `~/.codex/config.toml` choose the model. Read that file
  rather than trust a model name written down here. This note named a stale
  model twice, because the setting moves and the note did not.
- `--skip-git-repo-check` is needed when the working directory is not a git repo.
- `< /dev/null` is required, or the process hangs reading standard input.
- Codex auto-loads `AGENTS.md` and nothing else. Name the other files it must
  read: `docs/00-project/02-decisions.md`, `docs/00-project/06-rust-style.md`,
  and the feature docs the change touches.
- Ask it to challenge the reasoning rather than approve it. Include the argument
  you are making, so it can attack it. Tell it not to pad the review with what is
  already fine.
- Report its findings honestly, including where they contradict what you said
  earlier. Do not apply a suggestion without saying what it was.

## Hard rules

- Protocol logic (DNS/DHCP wire, resolver, cache, zones, DNSSEC logic) is always
  hand-rolled. Runtime/TLS/QUIC/HTTP/crypto primitives come from tokio, rustls,
  quinn, hyper/h3, ring/RustCrypto (ADR-001).
- `dns-proto` and `dhcp-proto`: no IO, no async, no tokio; never panic on network
  input; unknown record types round-trip losslessly (RFC 3597).
- A trait is introduced only when a second implementation is real; otherwise
  concrete types and crate boundaries (ADR-006).
- Every Rust decision follows the idiomatic Rust approach, never patterns ported
  from Java/C#/Go: enums + `Result` + `match`, ownership over defensive clones,
  newtypes, invalid states unrepresentable, no DI containers or factories (ADR-011).
- Naming must be consistent within a type. Match the names already there before
  adding a method; if the new name needs an exception, rename the set instead
  (`docs/00-project/06-rust-style.md`).
- Every config mutation goes through the command write path (ADR-005) and commits as
  a durable generation (ADR-013); the config manager is the sole writer of config
  files. API handlers never write files or databases directly.
- A store's boundary is what has to commit, restore, replicate and change identity
  together (ADR-022). Configuration is TOML text you can edit, and the active
  generation is what the server runs, so the config root is an editable checkout of it
  rather than the source of truth (ADR-013). Accounts are not configuration (ADR-021).
  Secrets are never in configuration (ADR-012). Blocklist content, signed zones and
  cache snapshots are generated state.
- Whose file it is and whether the content replicates are two questions. `auth.sqlite`
  is one node's file, and its accounts are the same on every node. Secret commands carry
  them, rather than config generations. Its sessions stay on the node that issued them
  (ADR-023). The storage layout has a column for it, per file.
- Workspace lints: `unsafe_code` and `clippy::unwrap_used` are denied. Do not
  weaken them.
- Every crate says what it is. Each `Cargo.toml` carries a `description`: one or
  two sentences, in the plain English the `simple-english` skill produces, that
  say what the crate does and what it does not touch. It is the first thing a
  reader meets, so write it for somebody who has not seen the crate map.

## Docs style (docs/00-project/04-doc-style.md)

- No section-sign character; write "RFC 1035 section 4.1.1".
- Simple, technical-book phrasing; each file self-contained.
- Expand every abbreviation on first use with a link.
- New feature docs follow the template in the style guide.

## How to write

Use the `simple-english` skill for replies to the user, for prose in `docs/`, and
for code comments, including doc comments.
It applies ASD-STE100 (the controlled English that aerospace uses), which keeps
sentences short and removes the marks of machine writing.

The rules that matter most here:

- Lead with the answer. State the result in the first sentence.
- One idea per sentence. Maximum 20 words in an instruction, 25 in an explanation.
- Active voice. Name the actor.
- Use `can` and `must`. Do not use `should`, `may`, `might`, or `could`.
- One name per thing. Do not write `config` here and `settings` there.
- Say what is true, not how important it is.

Code, identifiers, commands, file paths, and quoted errors stay exact. The rules
change the prose around them, never the technical text itself. A comment that
names a type or a function keeps that name as it is written in the code.

## Commands

```bash
cargo build              # build everything
cargo test               # run all tests
cargo test -p dns-proto  # tests for one crate
RUSTFLAGS="-D warnings" cargo clippy --all-targets   # the way CI runs it
cargo fmt --all          # required before committing
cargo run                # run the server
```

Verify with all three of `cargo test`, `RUSTFLAGS="-D warnings" cargo clippy --all-targets`,
and `cargo fmt --all -- --check` before considering a change finished. CI sets
`RUSTFLAGS: -D warnings`, so every clippy warning fails the build. Run clippy the same
way. A plain `cargo clippy` prints a warning and passes, and a new toolchain adds
lints, so a warning that is not yours still fails the next push. Fix it in the same
change, or in a commit before it. Never push with a clippy warning. CI runs the
same three on every push, plus a one-minute smoke fuzz per target
(`.github/workflows/`). Two jobs are scheduled nightly instead: a longer fuzz run
per target, and a fetch of the four published blocklists that holds the reader to
them (`crates/blocklist/tests/lists/README.md`). A nightly job fails because a
publisher changed something, so it does not run on a push.

Fuzzing needs nightly and runs from the crate that owns the target:
`crates/dns-proto/` for the wire format, `crates/pipeline/` for the request
pipeline, `crates/server/` for a DNS over HTTPS request, and likewise for `blocklist`, `cache`,
`zone` and `resolver`. Each has its own
`fuzz/` cargo workspace.

```bash
cargo +nightly fuzz run name_parse fuzz/seeds/name_parse -- -runs=0   # seeds only
# Fuzz for real. Corpus directory FIRST: libFuzzer writes to it and treats the
# rest as read-only, so naming only seeds/ buries the curated seeds.
cargo +nightly fuzz run name_parse fuzz/corpus/name_parse fuzz/seeds/name_parse \
  fuzz/regressions/name_parse -- -max_total_time=300
```

`regressions/` holds every input that ever crashed a target. Those inputs also
run under `cargo test` (`crates/*/tests/regressions.rs`), so a fixed bug cannot
come back quietly between fuzz runs. A new crash file becomes a test by being
copied into `fuzz/regressions/<target>/`; add a named test saying what that
input must now do, because the generic replay skips an input that no longer
parses.

Targets in `dns-proto`: `name_parse`, `rdata_parse`, `header_parse`,
`record_parse`, `message_parse`, `write_within`, `client_subnet_parse`, `extended_error_parse`,
`canonical_write`, `freshness`. In
`pipeline`: `pipeline`. In `server`: `doh_request`. In
`blocklist`: `read_line` and `artifact_decode`. In `cache`: `snapshot_decode`. In `zone`:
`zone_read`. In `resolver`: `step_read`,
`signature_check` and `plan_denial`. See
`docs/01-wire-format-and-transports/08-fuzzing.md`.

`artifact_decode` reads a binary format, so its seeds are written by the encoder
rather than by hand: `ARIADNE_WRITE_FUZZ_SEEDS=1 cargo test -p blocklist seeds`.
The seeds of `step_read`, `signature_check` and `plan_denial` come the same way, from `cargo test -p resolver seeds`, and
those of `snapshot_decode` from `cargo test -p cache seeds`.
Refresh them in the same commit as a change to the format.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):
`type(scope): description`, all lower case, no trailing period, at most 72
characters on the subject line.

| Type       | For                                                          |
| ---------- | ------------------------------------------------------------ |
| `feat`     | A capability the server did not have                         |
| `fix`      | A defect in behavior that shipped                            |
| `refactor` | A change that leaves behavior alone                          |
| `perf`     | A change made for speed, with a measurement in the body      |
| `test`     | Tests and fuzz targets                                       |
| `docs`     | `docs/`, `manual/`, `AGENTS.md`, and code comments           |
| `build`    | Cargo manifests, the workspace, dependencies                 |
| `ci`       | `.github/workflows/`                                         |
| `chore`    | Everything else, such as `.gitignore` and tooling            |

The scope is the crate: `dns-proto`, `pipeline`, `server`, `core`, `cache`,
`resolver`, `config`. Leave it out when a change spans the workspace or touches
no crate, which is most `docs`, `ci`, and `chore` commits.

Choose the type from what the commit **changes**, not from what the work felt
like. A commit that adds a fuzz target is `test` even when finding a bug was the
point. A commit that fixes the bug the target found is `fix`.

The subject says what changed. The body says why, and what was considered and
rejected. A commit whose body is a restatement of its subject is a commit whose
body should have been written.

Nothing goes after the last paragraph: no `Co-Authored-By`, no `Claude-Session`,
no generated-by line.

## Keep docs up to date

Docs are the source of truth, so stale docs are bugs. Doc updates belong in the
**same commit** as the change that makes them necessary:

- **Design changed during implementation?** Update the feature file's Design
  section to describe what was actually built, and note why the plan changed.
- **New or reversed decision?** Append an ADR to `docs/00-project/02-decisions.md`
  (append-only; supersede, never edit old entries).
- **Crate added, removed, or dependency direction changed?** Update the crate map
  and rules in `docs/00-project/01-architecture.md`, and give a new crate a
  `description` in its `Cargo.toml` (see "Every crate says what it is" in the
  hard rules).
- **Crate's job changed?** Update its `description` in the same commit. A
  description that describes the crate it used to be is worse than none.
- **Phase scope changed?** Update that phase's `00-phase.md` (features list, exit
  criteria) so it stays the truthful plan.
- **Phase started, finished, or feature docs written?** Update the status table in
  `docs/README.md`.
- **Behavior an operator sees changed? Update `manual/` in the same commit.** This is
  not optional and it is not a follow-up. The page to open, by what changed:

  | Changed                                            | Page                       |
  | -------------------------------------------------- | -------------------------- |
  | A setting, its default, its range, its file         | `manual/configuration.md`  |
  | A command, a flag, what needs the server stopped    | `manual/cli.md`            |
  | A route, a parameter, an answer                     | `manual/api.md` (generated) |
  | A role, a password rule, a token, a session         | `manual/accounts.md`       |
  | A query log column, retention, privacy              | `manual/query-log.md`      |
  | What the archive holds, what a restore does         | `manual/backup.md`         |
  | A new refusal, or a different message               | `manual/troubleshooting.md` |
  | Where a file lands, a flag for a root, startup      | `manual/install.md`        |

  A new page goes in the table in `manual/README.md` and in the table in the repository
  `README.md`. A generated page is regenerated rather than edited. Two written pages are
  held to the code by a test, so a setting or a command without its page entry fails the
  build. The rest are held by nothing but this rule.
- **Task done? Tick it immediately**, in the same commit as the code. Never leave a
  finished task unticked and never tick one that is not finished and tested. If a
  task turns out to be blocked, say so inline (`- [ ] X (needs Y from file NN)`)
  rather than leaving it silently undone; if it is no longer needed, delete it and
  note why. If work produced a task the file does not list, add it. The checklists
  are the record of where the phase actually stands, so a stale one misleads the
  next session into redoing or skipping work. The feature's GitHub issue follows the
  file, as "Tracking on GitHub" says.
- **RFC behavior landed?** Update the status column in
  `docs/00-project/03-rfc-index.md`, in the same commit as the code
  (`planned` -> `partial`/`done`). `partial` needs an owner: the feature file says which
  part landed, which part did not, and every deviation from the RFC. The index carries
  the status alone. An RFC or a draft the work implements or cites gets a row where the
  index does not list it yet: the link, the title, the phase and the status. A row that
  claims more than the code does is worse than `planned`, because the next session trusts
  it and skips the work.
- **Benchmark run?** Record results in `docs/99-reference/benchmarks.md` with the
  commit hash.
- **New term or abbreviation used across docs?** Add it to
  `docs/99-reference/glossary.md`.

Before ending a work session, verify the current phase's `00-phase.md` and the
touched feature files still match reality; fix them if not. The status column of
`docs/00-project/03-rfc-index.md` is part of that check.
