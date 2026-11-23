# Regressions for `presented_parse`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays every file here through the oracle of
`tests/support/presented_parse.rs`, and a named test there says what each input must now do. The
first octet of an input says whether the text is trimmed first, as the reader of the bearer token
does, and the rest is the text. Nothing is here yet: the target has found no crash.
