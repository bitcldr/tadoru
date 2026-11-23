# Regressions for `tcp_frames`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`src/tcp_fuzzing.rs` replays every file here through the checks of the target, and a named test
there says what each input must now do. The first octet of an input says how the rest is written:
all at once, or in pieces of 1, 2 or 7 octets. Nothing is here yet: the target has found no crash.
