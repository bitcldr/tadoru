# Regressions for `zone_rewrite`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed bug
cannot come back quietly between fuzz runs.

`tests/regressions.rs` replays them, and a named test there says what each input must do.

- `a-mark-before-a-later-word`: the NS record at the apex has a comment with no mark, and a later
  word of that comment starts `;refreshed=`. A step of time set the time of the NS, and `apply`
  put the mark right after the `;`, which made the later word a second mark. The reader refused
  that text. Now `apply` gives `Rewrite::Canonical` for a time on such a line, and a time on a
  record of another line still takes its mark (A2b-2 of `10-dynamic-updates-later.md`).
