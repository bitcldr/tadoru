# Regressions for `frame_read`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays every file here through the oracle of
`tests/support/frame_read.rs`. Nothing is here yet: the target has found no crash.
