# Regressions for `zone_read`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed
bug cannot come back quietly between fuzz runs (`AGENTS.md`).

Nothing is here yet. The target found no crash, so there is nothing to replay and no
`tests/regressions.rs` in this crate. The first crash file arrives with the named test that
says what that input must now do.
