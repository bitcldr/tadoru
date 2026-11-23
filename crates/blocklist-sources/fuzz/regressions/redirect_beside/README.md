# Regressions for `redirect_beside`

Every input that ever crashed the target goes here, and `cargo test` replays it, so a fixed bug
cannot come back quietly between fuzz runs (`AGENTS.md`).

`src/fetch/redirect_fuzzing.rs` replays every file here through the checks of the target, and a
named test there says what each input must now do. An input is the address that was asked, a line
feed, and the value of the `Location` header. 
- `rootless-pop-first-segment`: a reference `o:a/../b` with a scheme and a path with no root. The crash was in
  the second reader of the checks, not in `beside`: the steps of RFC 3986 section 5.2.4 give `o:/b`, and the
  stack of segments gave `o:b`.
- `bracketed-name-host`: the address `https://[[]/48)3:4/`, whose host `[` sat in brackets. `Address::of` took it,
  `authority` wrote it back with no brackets, and a redirect beside it gave a URL that did not read. `Address::of`
  now refuses a bracketed host that is no IPv6 address.
