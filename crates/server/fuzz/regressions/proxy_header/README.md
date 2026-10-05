# Regressions for `proxy_header`

Every input that ever crashed the target goes here. `cargo test` replays each one, so a fixed
bug cannot come back quietly between fuzz runs (`AGENTS.md`).

`tests/regressions.rs` replays them, and a named test there says what each input must do. The
first octet of an input is the carrier, as the target reads it: bit 0 set is a datagram.

- `datagram-prefix-broken-late`: a datagram of `P`, then octets that break the `PROXY ` prefix.
  Fed one octet at a time, the reader refused it as `unsupported` after the `P`. Read whole, it
  refused it as `missing`.
