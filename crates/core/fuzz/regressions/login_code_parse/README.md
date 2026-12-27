# Regressions for `login_code_parse`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/login_code.rs` replays every file here through the oracle of
`tests/support/login_code_parse.rs`. The octets of an input are the text that a person typed. Nothing
is here yet: the target has found no crash.
