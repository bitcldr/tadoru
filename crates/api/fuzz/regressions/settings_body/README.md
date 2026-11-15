# Regressions for `settings_body`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays every file here through the rules of the target, and a named test
there says what each input must now do.

The raw-value tag inputs caused the model to require 400 where JSON deserialization returns
data errors. The route returns 422. The model keeps that refusal apart from syntax and payload
refusals, and reads the body as a JSON value before it asks for an object.
