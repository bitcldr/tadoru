# Regressions for `client_header`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions/client_header.rs` replays every file here through the oracle of
`tests/support/client_header.rs`, and a named test there says what each input must now do. The
first octet of an input picks the header and the decoy, and the rest is the fields of the header,
cut at each line feed. Nothing is here yet: the target has found no crash.
