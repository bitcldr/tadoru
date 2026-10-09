# Regressions for `zone_update`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed bug
cannot come back quietly between fuzz runs.

`tests/regressions.rs` replays them, and a named test there says what each input must do.

- `caa-with-a-reserved-flag`: an update that adds a CAA with a reserved flag. `Update::parse` took
  it, the zone held it, and the export of the zone did not read back. The parse refuses it now, as a
  zone file refuses it.
- `a-record-deleted-and-added-back`: an update of a zone whose `nas A` set holds `192.0.2.10`. It
  adds `192.0.2.11`, deletes `192.0.2.10` and adds it back unchanged. The re-added record was in no
  change, and the update moved it to the end of its set, so the replay of the change gave another
  order. The update now builds the zone after by replaying its own change, and the set is
  `.10, .11`.
