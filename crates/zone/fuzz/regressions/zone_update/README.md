# Regressions for `zone_update`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed bug
cannot come back quietly between fuzz runs.

`tests/regressions.rs` replays them, and a named test there says what each input must do.

- `caa-with-a-reserved-flag`: an update that adds a CAA with a reserved flag. `Update::parse` took
  it, the zone held it, and the export of the zone did not read back. The parse refuses it now, as a
  zone file refuses it.
