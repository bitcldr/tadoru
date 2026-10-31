# Phase 07: DNSSEC Validation

Milestone: [07 DNSSEC validation](https://github.com/bitcldr/tadoru/milestone/7). Its checklist is tracked in [#136](https://github.com/bitcldr/tadoru/issues/136).

## Goal

Tadoru is a validating resolver: forged answers are rejected, the AD (Authenticated
Data) bit is honest. This completes the resolver started in phase 05.

## Exit criteria

- [x] `dig +ad` returns AD=1 for signed zones; known-bad test zones
      (dnssec-failed.org and similar) return SERVFAIL with an Extended DNS Error.
- [ ] Validation works for RSA, ECDSA, and EdDSA signed zones, with both NSEC and NSEC3
      denial proofs. RSA, ECDSA and Ed25519 are done. This waits on Ed448, which waits on a
      stable crate.
- [x] Root trust anchor rollover simulation (RFC 5011) passes.
- [x] Validation also applies to forwarders and conditional forwarders, over every
      transport. The ordinary upstream list validates over UDP, TCP, DoT, DoH and DoQ, and
      `dnssec_transports` in `crates/resolver/src/resolution.rs` holds the client to one verdict
      over each. A validating `[[forward]]` gives the same verdict through the pipeline, over UDP
      and over DoT, DoH and DoQ (`encrypted_forward` in `crates/pipeline/src/lib.rs`): AD set on a
      Secure answer, and SERVFAIL on a Bogus one.
- [x] A name under a negative trust anchor answers without validation, and the answer carries
      Extended DNS Error 33 naming that name.

## Features

1. `01-chain-of-trust.md` - DNSKEY/DS walking, RFC 4033/4034/4035, RFC 6840
   clarifications, CD/DO flag handling.
2. `02-signature-validation.md` - RSA (RFC 5702), ECDSA (RFC 6605), EdDSA (RFC 8080);
   crypto via ring/RustCrypto only.
3. `03-denial-of-existence.md` - NSEC, NSEC3 (RFC 5155), RFC 7129; aggressive negative
   caching considerations.
4. `04-trust-anchors.md` - root anchor storage, RFC 5011 automated updates.
5. `05-clock-sanity-gate.md` - the clock-versus-DNSSEC bootstrap problem: a
   Raspberry Pi has no RTC (real-time clock), so signature validity checks fail
   before NTP (Network Time Protocol) sync. This is a **read-only sanity gate**: on a
   clearly implausible clock, report the condition on the health endpoint and in
   Extended DNS Errors, and apply the documented grace policy instead of validating
   against a wrong time. Tadoru never sets the system clock and never runs an
   embedded time client for this purpose - external review rejected that on privilege
   and unauthenticated-time grounds. Integration with chrony or systemd-timesyncd is
   documented instead, and DHCP option 42 (NTP servers) is handled in phase 15.
6. `06-extended-dns-errors.md` - RFC 8914: tell clients why validation failed. The same
   path returns code 33 for a name under a negative trust anchor (RFC 7646), which
   [draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta)
   defines.

## Key design notes

- Cache entries switch their validation-state field (reserved since phase 02) to
  Secure/Insecure/Bogus/Indeterminate.
- Differential validation testing against Unbound is the acceptance bar before calling
  the recursive path production-ready.
- A negative trust anchor (NTA) is a list of its own, `[[negative_trust_anchor]]` in
  `server.toml`, and not a `[[forward]]` (ADR-051, `04-trust-anchors.md`). The first plan made an
  NTA a forwarder with validation turned off. The feature docs found two things a forward cannot
  give it. RFC 7646 asks that an NTA lasts a limited time, a week at most, and ends by itself, and a
  `[[forward]]` has no end date. A forward also needs a destination, and an NTA says what the
  validator does, not where a query goes. So each entry has a `suffix`, an `until`, a `note` and a
  `probe`. The probe tries the name again while the entry stands.
- A `[[forward]]` with `dnssec = "insecure"` is never an NTA. It states for good that a private
  suffix such as `home.lan`, or a split horizon, has no chain to the root. Nothing is distrusted
  there, so nothing is disclosed, and its `note` is not sent to a client.
- The answer for a name under an active NTA carries Extended DNS Error 33, and the entry's suffix,
  end time and `note` become its extra text (`06-extended-dns-errors.md`). The draft asks the
  operator to keep that text readable and to leave private information out of it, so the note is
  published text.
- Code 33 belongs to answers this server resolved. An answer from a zone this server holds never
  carries it, because an NTA is a resolver's decision. The code is a disclosure and nothing else,
  so no client behavior turns on it.
