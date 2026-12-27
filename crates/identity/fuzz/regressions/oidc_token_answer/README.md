# Regressions for `oidc_token_answer`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

The unit tests of `crates/identity/src/tests/seeds.rs` replay every file here through the check of
`crates/identity/src/fuzzing.rs`. Nothing is here yet: the target has found no crash.
