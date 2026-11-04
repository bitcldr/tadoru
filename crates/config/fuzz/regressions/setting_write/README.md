# Regressions for `setting_write`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays every file here through the rules of the target, and a named test
there says what each input must now do.

| File | What it was | What it must now do |
| --- | --- | --- |
| `crash-7608c50cc9e799a250509c601ede29fb8f6c2734` | The first crash: a text of `clients.toml` with a dotted key over a value that does not read, which panicked `toml_edit` 0.23.10 | The refusal of the content |
| `dotted-key-over-broken-value` | The same crash in five bytes of text, `==\n.=` | The refusal of the content |
