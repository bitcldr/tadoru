# Regressions for `replay_fold`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed bug
cannot come back quietly between fuzz runs.

`tests/regressions.rs` replays them, and a named test there says what each input must do.

- `mended-break`: no crash. It holds the one difference of the fold from the replay one by one: a
  run where one transaction breaks a rule and a later one mends it folds to the mended zone, which
  keeps every rule. A journal of this build never holds such a run, so it comes from a build with
  looser rules or from another writer (`server/09-authoritative-zones/05-dynamic-updates.md` of
  bitcldr/tadoru-docs). The first transaction adds an alias at `www`, which holds an address, so the
  zone after it breaks a rule. The second removes the address. The replay one by one refuses the
  first transaction, and the fold gives the zone after the second, which keeps every rule.
- `broken-last`: no crash. The first transaction of `mended-break` alone, so the run ends at its
  break. The fold and the replay one by one both refuse it. A fold that served the zone it started
  from, or skipped the rules at the head, would pass it.
- `off-line-added-again-timed`: a crash of the check of the text bound, a defect of the target and
  not of the replay. The frame deletes the line `;off old` while off, and adds the same record again
  as new with a time. A new record of the journal carries its time, so the replay serves it with its
  time, and the bound of the zone counts its mark. The target read the frame as a change, and a
  change reads that line and that add as a turn on, which has no time, so it judged a bound 32
  octets short. No change writes that add, so `tests/support/replay_rules.rs` keeps it out of the
  change and counts its line and its mark by hand. `every_journal_folds_as_it_replays` runs that
  rule on it.
