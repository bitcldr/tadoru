# Regressions for `zone_read`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed
bug cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays them, and a named test there says what each input must do.

- `wildcard-in-the-middle`: an owner with `*` in a middle label. The zone answered right, and the
  target counted a wildcard only in the first label.
- `ns-below-a-dname-at-the-apex`: an NS target below a DNAME at the apex. The zone reads alone, and
  a set of one refuses the target. The target took that refusal for a crash.
- `aname-owner-above-a-cut`: a wildcard name that holds an ANAME alone, above a cut. The zone left
  the owner out of its names, so the owner answered NXDOMAIN while a cut stood below it.
- `a-mark-before-a-url-with-a-mark`: a record whose comment has a mark and then a later word that
  holds `;refreshed=` twice. The reader treats that text as comment. The oracle `second_mark` of the
  target took it for a second mark, so the target failed on a correct read.
