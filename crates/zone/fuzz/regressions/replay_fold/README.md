# Regressions for `replay_fold`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed bug
cannot come back quietly between fuzz runs.

`tests/regressions.rs` replays them, and a named test there says what each input must do.

- `mended-break`: no crash. It holds the one difference of the fold (`05-dynamic-updates.md`). The
  first transaction adds an alias at `www`, which holds an address, so the zone after it breaks a
  rule. The second removes the address. The replay one by one refuses the first transaction, and
  the fold gives the zone after the second, which keeps every rule.
- `broken-last`: no crash. The first transaction of `mended-break` alone, so the run ends at its
  break. The fold and the replay one by one both refuse it. A fold that served the zone it started
  from, or skipped the rules at the head, would pass it.
