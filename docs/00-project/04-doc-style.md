# Documentation Style Guide

Rules for every file in `docs/`. These are hard rules, not suggestions.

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

## File naming

- Phase directories: `NN-phase-name/` where NN is the work order (01, 02, ...).
- Feature files inside a phase: `NN-feature-name.md`, ordered by implementation order.
- `00-phase.md` in each phase directory states the phase goal and exit criteria. The line under
  its title links the GitHub milestone of the phase, and a feature file links its GitHub issue the
  same way. `AGENTS.md` says how the two stay in step.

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
