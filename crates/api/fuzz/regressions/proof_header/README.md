# Regressions for `proof_header`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back between fuzz runs (`AGENTS.md`).

`tests/regressions/proof_header.rs` replays every file here through the oracle of
`tests/support/proof_header.rs`, and a named test there says what each input must now do. Where the
first octet of an input is odd, the rest is the JSON of the header. Else the rest is the value
itself. Nothing is here yet: the target found no crash.
