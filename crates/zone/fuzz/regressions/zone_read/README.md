# Regressions for `zone_read`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed
bug cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays them, and a named test there says what each input must do.

- `wildcard-in-the-middle`: an owner with `*` in a middle label. The zone answered right, and the
  target counted a wildcard only in the first label.
