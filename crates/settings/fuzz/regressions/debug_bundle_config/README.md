# Regressions for `debug_bundle_config`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays every file here through the rules of the target, and a named test
there says what each input must now do. Nothing is here yet: the target has found no crash.
