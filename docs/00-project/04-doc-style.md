# Documentation Style Guide

Rules for every text that a person reads in this repository: the files of `docs/` and `manual/`,
the READMEs, code comments, commit messages and pull request bodies. These are hard rules, not
suggestions. `AGENTS.md` points here and holds no style rule of its own.

## Rules

1. **No special characters that cannot be typed on a keyboard.** Never use the section
   sign character. Write "RFC 1035 section 4.1.1" instead.
2. **Each file is self-contained.** A feature file must hold everything needed to
   implement its scope: what to build, why, the relevant spec parts, the Rust design,
   tasks, and how to test. The reader should not need to open the RFC to start working.
3. **Write like a technical book.** Clean, concise, simple phrasing. Short sentences.
   Avoid complex wording. Explain the idea first, the detail second.
4. **Expand every abbreviation on first use** and link to more details. Example:
   "EDNS (Extension Mechanisms for DNS, [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891))".
   For general terms link to Wikipedia, for protocol terms link to the RFC.
5. **A link reads `[Title](target)`.** The text is the title of what the link opens: the
   heading of the page or of its section, such as `[Configuration](configuration.md)` or
   `[RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555)`. A file name or a path is the
   target, and stays in the parentheses. This holds in every Markdown file of the repository,
   `manual/` and the READMEs included.

## Two documentation trees

`docs/` and `manual/` have different readers, and a page belongs to one of them.

- `docs/` is for whoever changes the code: phases, feature designs, ADRs, and the reason behind
  each decision. It is the source of truth for what to build.
- `manual/` is for whoever runs the server: the API, the configuration, the CLI, accounts, the query
  log, backup, and what a refusal means. It says what the server does, and the reason only where
  the reason changes what somebody does. Design history stays in `docs/`. `manual/README.md` is its
  index, and it lists only pages that exist.

The rules:

- Do not write a design in `manual/`, and do not write operator instructions in `docs/`. A `docs/`
  page that a user needs is a `manual/` page in the wrong tree.
- The two trees do not link to each other (ADR-028). A `manual/` page never points into `docs/`,
  never cites an ADR, and never names a numbered design file. A decision number means nothing to
  whoever runs the server. Put the reason in the page's own words, or leave it out. A `docs/` page
  does not link into `manual/` either. The exception is a task that says to write or update a
  manual page, which names the file. `tadoru/tests/manual.rs` fails on a page that carries `docs`,
  `ADR-` or a name like `06-config-cli.md`. That covers the generated page too, and
  `crates/api/src/reference.rs` takes each citation out of a doc comment on the way there.
- Generate a reference page where the code already holds the facts. `manual/api.md` comes from the
  OpenAPI document (`crates/api/src/reference.rs`), and a test refuses a difference. Never edit a
  generated page by hand. Change the code it comes from.
- A written manual page whose subject is a list that the code owns gets a test that holds it to
  that list. `manual/configuration.md` names every setting (`crates/config/src/raw.rs`), and
  `manual/cli.md` names every command and flag (`tadoru/src/main.rs`). Add the page entry in the
  same commit as the setting or the command, or the build fails.
- A `manual/` page starts with the answer and stays in the plain English below, the same as
  `docs/`.

## Plain English

Use the `simple-english` skill for prose in `docs/` and `manual/`, for code comments including doc
comments, and for commit messages and pull request bodies. It applies ASD-STE100, the controlled
English of the aerospace industry, which keeps sentences short and removes the marks of machine
writing.

The rules that matter most here:

- Lead with the answer. State the result in the first sentence.
- One idea per sentence. At most 20 words in an instruction, 25 in an explanation.
- Active voice. Name the actor.
- Use `can` and `must`. Do not use `should`, `may`, `might`, or `could`.
- One name per thing. Do not write `config` here and `settings` there.
- Say what is true, not how important it is.

Code, identifiers, commands, file paths, and quoted errors stay exact. The rules change the prose
around them, never the technical text itself. A comment that names a type or a function keeps that
name as it is written in the code.

## File naming

- Phase directories: `NN-phase-name/` where NN is the work order (01, 02, ...).
- Feature files inside a phase: `NN-feature-name.md`, ordered by implementation order.
- `00-phase.md` in each phase directory states the phase goal and exit criteria. The line under
  its title links the GitHub milestone of the phase, and a feature file links its GitHub issue the
  same way. `AGENTS.md` says how the two stay in step.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `type(scope): description`,
all lower case, no trailing period, at most 72 characters on the subject line.

| Type       | For                                                          |
| ---------- | ------------------------------------------------------------ |
| `feat`     | A capability the server did not have                         |
| `fix`      | A defect in behavior that shipped                            |
| `refactor` | A change that leaves behavior alone                          |
| `perf`     | A change made for speed, with a measurement in the body      |
| `test`     | Tests and fuzz targets                                       |
| `docs`     | `docs/`, `manual/`, steering and agent Markdown, code comments |
| `build`    | Cargo manifests, the workspace, dependencies                 |
| `ci`       | `.github/workflows/`                                         |
| `chore`    | Everything else, such as `.gitignore` and tooling            |

The scope is the crate: `dns-proto`, `pipeline`, `server`, `core`, `cache`, `resolver`, `config`.
Leave it out when a change spans the workspace or touches no crate, which is most `docs`, `ci`, and
`chore` commits.

Choose the type from what the commit changes, not from what the work felt like. A commit that adds
a fuzz target is `test` even when finding a bug was the point. A commit that fixes the bug that the
target found is `fix`.

The subject says what changed. The body says why, and what was considered and rejected. A body that
restates the subject is a body that was never written.

Do not wrap the body. Each paragraph of the body is one line, however long, and so is each item of a
list. A blank line separates two paragraphs. The maintainer chose this on 2026-11-05.

Nothing goes after the last paragraph: no `Co-Authored-By`, no `Claude-Session`, no generated-by
line. A pull request body follows the same rule.

## Feature file template

```markdown
# Feature name

Tracked in [#N](https://github.com/bitcldr/tadoru/issues/N).

## What

One paragraph, plain words.

## Why

Purpose. What breaks without it.

## Spec

The RFC distilled: only the MUST and SHOULD rules that apply to us, with section
references (written as "section X.Y").

## Design

The Rust plan: which crate, key types and traits, concurrency notes, allocation notes.

## Tasks

- [ ] Small, ordered steps.
- [ ] Tick each one the moment it is done and tested, in the same commit as the
      code. Mark blocked steps inline with what they wait on.

## Testing

How to prove it works: dig commands, test vectors, fuzz targets, conformance checks.

## References

RFC links, related docs, useful articles.
```
