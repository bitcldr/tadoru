# Regressions for `secret_body`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions/secret_body.rs` replays every file here through the oracle of
`tests/support/secret_body.rs`, and a named test there says what each input must now do.
Nothing is here yet: the target has found no crash.
