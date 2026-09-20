# Phase 07: DNSSEC Validation

## Goal

Ariadne is a validating resolver: forged answers are rejected, the AD (Authenticated
Data) bit is honest. This completes the resolver started in phase 05.

## Exit criteria

- `dig +ad` returns AD=1 for signed zones; known-bad test zones
  (dnssec-failed.org and similar) return SERVFAIL with an Extended DNS Error.
- Validation works for RSA, ECDSA, and EdDSA signed zones, with both NSEC and NSEC3
  denial proofs.
- Root trust anchor rollover simulation (RFC 5011) passes.
- Validation also applies to forwarders and conditional forwarders, over every
  transport.
- A name under a negative trust anchor answers without validation, and the answer carries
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
   against a wrong time. Ariadne never sets the system clock and never runs an
   embedded time client for this purpose - external review rejected that on privilege
   and unauthenticated-time grounds. Integration with chrony or systemd-timesyncd is
   documented instead, and DHCP option 42 (NTP servers) is handled in phase 13.
6. `06-extended-dns-errors.md` - RFC 8914: tell clients why validation failed. The same
   path returns code 33 for a name under a negative trust anchor (RFC 7646), which
   [draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta)
   defines.

## Key design notes

- Cache entries switch their validation-state field (reserved since phase 02) to
  Secure/Insecure/Bogus/Indeterminate.
- Differential validation testing against Unbound is the acceptance bar before calling
  the recursive path production-ready.
- A negative trust anchor is a forwarder with validation turned off, rather than a
  setting of its own. Phase 04 already writes `dnssec = "insecure"` on a `[[forward]]`
  entry (`04-blocking-and-first-deploy/12-reverse-forwarding.md`). Phase 09 grows the
  same thing into a Conditional Forwarder zone (`09-authoritative-zones/00-phase.md`).
  So the operator turns validation off for one broken name, and this phase says so out
  loud in the answer.
- Not every `insecure` forward is a negative trust anchor, and this phase has to tell them
  apart. A private suffix such as `home.lan` has no chain to the root, so there is nothing
  to distrust and nothing to disclose. A negative trust anchor is a name the public tree
  holds signed, where the operator turned validation off because the chain is broken. So
  the answer for such a name carries code 33, and the answer for the private one carries
  nothing. Review found the earlier note calling every `insecure` forward a negative trust
  anchor.
- Two things a negative trust anchor needs that phase 04 does not give it, and this phase
  owns both. RFC 7646 section 2.1 says an NTA must last a limited time. Section 4 says it
  must expire by itself, with a lifetime of a week at most. A `[[forward]]` has no end date,
  so this phase adds one for the signed case, or it refuses to call that case an NTA.
  Section 4 also recommends trying the name again while the anchor stands, which is work
  this phase schedules rather than something a configuration file states.
- A `[[forward]]` also needs a destination, so today an operator cannot turn validation off
  for one name without sending it somewhere. RFC 7646 describes an NTA as what a validator
  does, not as where a query goes. This phase decides whether an NTA is a `[[forward]]` with
  no `to`, or a list of its own. Review raised it, and phase 04 does not answer it.
- The `note` on that entry becomes the extra text of Extended DNS Error 33. A client then
  reads which name is unvalidated and why. The draft asks the operator to keep that text
  readable and to leave private information out of it. The note is published text rather
  than a private one.
- Code 33 belongs to answers this server resolved. An answer from a zone this server
  holds never carries it, because a negative trust anchor is a resolver's decision. The
  code is a disclosure and nothing else, so no client behavior turns on it.
