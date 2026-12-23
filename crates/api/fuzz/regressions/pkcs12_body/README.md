# Regressions for `pkcs12_body`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions/pkcs12_body.rs` replays every file here through the oracle of
`tests/support/pkcs12_body.rs`, and a named test there says what each input must now do.
`not-ascii-digit-then-long` is the one input that the target found. The fault was in the oracle,
not in the reader: the oracle read a byte past ASCII as the hex digit `a`, so a `\u` with such
bytes for its digits looked like an escape, and the long password after it looked too long. The
test `a_digit_past_ascii_is_a_fault_before_the_bound` says what it must now do: be unreadable.
