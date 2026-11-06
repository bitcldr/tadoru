# Documentation Style Guide

These rules cover every text that a person reads in this repository: the files of `docs/` and
`manual/`, the README, code comments, commit messages, pull request bodies, and the replies of an
agent to the maintainer. They are hard rules. `AGENTS.md` points here and holds no style rule of its
own.

## Rules

1. Use no character that a keyboard cannot type. Write "RFC 9110 section 13.1.1", not the
   section sign.
2. Each file stands alone. A feature file holds everything needed to build its scope: what to
   build, why, the routes it calls, the design, the tasks and the tests.
3. Write like a technical book. Short sentences, simple words, the idea first and the detail
   second.
4. Expand an abbreviation at its first use, and link to more detail. Example: "CSP (content
   security policy, [MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP))".
5. A link reads `[Title](target)`. The text is the title of the page or section that the link
   opens. A path stays in the parentheses.

## Two documentation trees

`docs/` and `manual/` have different readers, and a page belongs to one of them (ADR-011).

- `docs/` is for whoever changes the code: phases, feature designs, ADRs, and the reason for each
  decision.
- `manual/` is for whoever uses the console: what each page shows, how to do a task, and what an
  error means. It says what the console does. It gives a reason only where the reason changes what
  the user does.
- The two trees do not link to each other. A manual page never cites an ADR or names a design file.
  A task that says to write or update a manual page is the exception, and it names the file.
- `manual/README.md` is the index of the manual, and it lists only pages that exist.
- A manual page names a control by the words on the screen, and those words come from
  `i18n/locales/en/common.json`. A change of a label changes the manual page in the same commit.

## Plain English

Use the `simple-english` skill for the prose of `docs/` and `manual/` and for code comments. Use
it for commit messages, pull request bodies and every reply to the maintainer too. It applies
ASD-STE100, the controlled English of the aerospace industry. The rules that matter most:

- Lead with the answer. State the result in the first sentence.
- One idea per sentence. At most 20 words in an instruction, and 25 in an explanation.
- Active voice. Name the actor.
- Use `can`, `will` and `must`. Never `should`, `may`, `might` or `could`.
- One name per thing. Do not write `config` in one place and `settings` in another.
- No semicolons and no em-dashes.
- Say what is true, not how important it is.

A reply to the maintainer is prose with no headings, no lists and no bold, in five sentences at
most.

Code, identifiers, commands, file paths and quoted errors stay exact. The rules change the prose
around them, never the technical text. Text in the interface follows the "Words" section of
`03-design-system.md`.

## File naming

- Phase directories: `NN-phase-name/`, where `NN` is the work order.
- Feature files inside a phase: `NN-feature-name.md`, in the order they are built.
- `00-phase.md` of each phase states the goal and the exit criteria.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `type(scope): description`,
all lower case, no final period, at most 72 characters on the subject line.

| Type       | For                                                      |
| ---------- | -------------------------------------------------------- |
| `feat`     | A capability that the console did not have               |
| `fix`      | A defect in behavior that shipped                        |
| `refactor` | A change that leaves behavior alone                      |
| `perf`     | A change made for speed, with a measurement in the body  |
| `test`     | Tests                                                    |
| `docs`     | `docs/`, `manual/`, steering files, code comments        |
| `build`    | `package.json`, the lock file, the configuration of Vite |
| `ci`       | `.github/workflows/`                                     |
| `chore`    | Everything else                                          |

The scope is the area of the console: `shell`, `session`, `api`, `feedback`, `release`,
`overview`, `query-log`, `cache`, `blocking`, `blocklists`, `devices`, `settings`, `history`,
`accounts`, `zones`, `search`. The scope `lint` is for the configuration of ESLint and its rules.
The scope `plans` is for a plan in `docs/plans/`. A change that spans the console has no scope.

The subject says what changed. The body says why, and what was considered and rejected.

Do not wrap the body. Each paragraph of the body is one line, however long, and so is each item of a
list. A blank line separates two paragraphs. The maintainer chose this on 2026-11-05.

Nothing goes after the last paragraph: no `Co-Authored-By`, and no generated-by line. A pull request
body follows the same rule.

## Feature file template

```markdown
# Feature name

## What

One paragraph, plain words.

## Why

What the user cannot do without it.

## Routes

Each API route the feature calls, with the method, the role it needs, and what the page does with
the answer. Name each route that does not exist yet, and its server request.

## Design

The pages and components, the hooks, the states (loading, empty, error), and the words on the
screen.

## Tasks

- [ ] Small, ordered steps.
- [ ] Tick each one in the same commit as its code.

## Testing

The tests, and the checks by hand: widths, themes, keyboard, and each state.
```
