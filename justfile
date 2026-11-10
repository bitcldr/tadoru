# The commands of the repository: the server is the Rust workspace at the root, and the web
# console is in console/. Run `just` for the list. manual/building.md says what each one needs.

set shell := ["bash", "-euo", "pipefail", "-c"]

# The tools of the console come from console/mise.toml, through mise.
pnpm := "mise exec -- pnpm"

# List the recipes.
default:
    @just --list

# Build the web console into console/out/.
console:
    cd console && {{pnpm}} install --frozen-lockfile
    cd console && {{pnpm}} build

# Build the server, with no console in it.
server:
    cargo build --release

# Build the console, then the server that embeds it.
all: console
    @echo "just all: the server cannot embed console/out/ yet. Today a build with the feature 'console' embeds the release that crates/console-files/console.toml pins (manual/building.md). The build from source comes with a later change." >&2
    @exit 1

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
check: check-server check-console
