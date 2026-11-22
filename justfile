# The commands of the repository: the server is the Rust workspace at the root, and the web
# console is in console/. Run `just` for the list. manual/server/building.md says what each one needs.
#
# `cargo build` never builds the console. `--features console` embeds what console/out/ holds at
# that moment, so after a pull `just build-all` is the way to a server with the console of the checkout.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Node and pnpm come from mise.toml at the root, through mise.
pnpm := "mise exec -- pnpm"

# List the recipes.
default:
    @just --list

# Build the web console into console/out/.
build-console:
    cd console && {{pnpm}} install --frozen-lockfile
    cd console && {{pnpm}} build

# Build the server, with no console in it.
build-server:
    cargo build --release

# Build the console, then the server that embeds it.
build-all: build-console
    cargo build --release -p tadoru --features console

# The checks of the console: types, lint, format, tests and the build.
check-console:
    cd console && {{pnpm}} install --frozen-lockfile
    cd console && {{pnpm}} type-check
    cd console && {{pnpm}} lint
    cd console && {{pnpm}} format:check
    cd console && {{pnpm}} test:run
    cd console && {{pnpm}} build

# The checks of the server: tests, clippy with warnings as errors, and the format.
check-server:
    cargo test
    RUSTFLAGS="-D warnings" cargo clippy --all-targets
    cargo fmt --all -- --check

# Every check of the repository.
check-all: check-server check-console

# Build a release payload from plan.json, at the top of a clean checkout of its commit. It needs
# GNU binutils readelf on PATH, which reads each binary before the archives are written.
release-build plan out:
    MISE_ENV=release MISE_LOCKFILE=true MISE_LOCKED=true mise install zig aqua:rust-cross/cargo-zigbuild
    mise exec -- cargo xtask release build --plan {{quote(plan)}} --out {{quote(out)}}
