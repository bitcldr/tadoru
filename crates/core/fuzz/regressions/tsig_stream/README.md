# Regressions for `tsig_stream`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

The unit tests of `crates/core/src/tsig/fuzzing.rs` replay every file here through the oracle of
that module. The octets of an input choose a request, a stream that answers it, and at most one
changed octet. Nothing is here yet: the target has found no crash.
