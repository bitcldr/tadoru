# Regressions for `pkcs12_read`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays every file here through the rules of the target, and a named test
there says what each input must now do. Nothing is here yet: the target has found no crash.

The replay runs with the bounds of a server, 100,000 iterations for each KDF and 400,000 in all,
and the fuzzer with those of a fuzz build, 16 and 64. So a crash that hangs on the bounds of a fuzz
build may take another path in the replay. Its named test goes in `src/pkcs12/tests`, and opens the
input with `open_within(&input, &secret(..), Bounds::FUZZ)`, which runs the judge of the bags too.
