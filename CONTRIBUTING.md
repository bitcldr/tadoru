# Contributing to Tadoru

Thank you for your interest in Tadoru. One maintainer reads every issue and pull request in their own time, so an
answer can take some days.

## Before you start

- Everyone who takes part follows [the code of conduct](CODE_OF_CONDUCT.md).
- To report a vulnerability, do not open an issue. Follow [the security policy](SECURITY.md).
- To report a bug, open an issue with the bug report form. Name the version (`tadoru --version`), how you run the
  server, and the smallest configuration that shows the problem.
- Before you write a large change, open an issue that describes it. The maintainer can then say whether it fits the
  plan before you spend time on it.

## Build and test

The server builds with the Rust version that `rust-toolchain.toml` names. It builds and runs on Linux.
[Build and test from source](manual/server/building.md) has the full steps.

Run these three commands at the root of the repository before you send a change. Continuous integration (CI) runs the
same commands, so a change that fails them cannot land.

```bash
cargo test
RUSTFLAGS="-D warnings" cargo clippy --all-targets
cargo fmt --all -- --check
```

The web console lives in `console/` and has its own tools.
[Building and Testing the Console from Its Source](manual/console/building.md) has its steps. Run these commands in
`console/`:

```bash
pnpm type-check
pnpm lint
pnpm format:check
pnpm test:run
pnpm build
```

## What a change holds

- Each change has tests for the behavior that it adds or fixes.
- A change to behavior that an operator or a user sees updates its page in `manual/` in the same commit.
- Two lints are denied in the whole workspace: `unsafe_code` and `clippy::unwrap_used`. Do not weaken them.
- Code comments describe what the code does and why. They do not point at issues, pull requests or other documents.
- The console takes its API types from the OpenAPI document of the server with `pnpm api:types`. Do not write them by
  hand.

## Commit messages

Write the subject as `type(scope): what the change does`, in lower case, with no period at the end. The types in use
are `feat`, `fix`, `refactor`, `test`, `docs`, `ci` and `build`. The scope is the crate or the area, such as `zone`,
`api`, `console` or `packaging`. The body says why the change is needed.

```text
fix(packaging): read the value of --version and --from with an if
```

## Pull requests

A pull request runs CI on GitHub-hosted runners. The workflows of a pull request from an outside contributor wait for
the approval of the maintainer. Keep each pull request to one change, and say in its description how you tested it.

By sending a pull request, you agree that your work is licensed under the [Apache License 2.0](LICENSE), as the rest
of the project is.
