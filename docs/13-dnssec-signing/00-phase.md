# Phase 13: DNSSEC Signing

Milestone: [13 DNSSEC signing](https://github.com/bitcldr/tadoru/milestone/11). Its checklist is tracked in [#140](https://github.com/bitcldr/tadoru/issues/140).

## Goal

Zones hosted on Tadoru are signed and validate publicly.

## Exit criteria

- [ ] A zone signed by Tadoru validates via external checkers (DNSViz, delv) with RSA,
      ECDSA, and EdDSA keys.
- [ ] NSEC and NSEC3 (with RFC 9276 parameters) both supported.
- [ ] A ZSK (Zone Signing Key) rollover completes without validation failures.
- [ ] Signed zone transfers correctly to an external secondary.
- [ ] Each route of this phase is in the OpenAPI document, and the console uses it.

## Features

1. `01-signing-engine.md` - RRSIG generation, key storage, signing on zone change,
   re-signing before expiry (RFC 4034/4035).
2. `02-nsec-chains.md` - NSEC and NSEC3 chain maintenance on record add/delete;
   RFC 9276 guidance (iterations 0, no salt). The TTL of each NSEC and NSEC3 record is
   the smaller of the SOA TTL and the SOA MINIMUM (RFC 9077 sections 3.1 to 3.3).
3. `03-key-management.md` - KSK/ZSK, generate/import/publish/retire keys via API,
   DS record info for the parent, DNSKEY TTL updates.
4. `04-rollovers.md` - RFC 7583 timing, automated ZSK rollover, manual KSK rollover
   flow, RFC 6781 operational practices.
5. `05-signed-updates.md` - dynamic updates and record aging interacting with
   signatures and denial chains.

## Key design notes

- The algorithms follow the columns "Use for DNSSEC Signing" and "Implement for DNSSEC Signing"
  of the IANA registry of
  [DNSSEC algorithm numbers](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml),
  which [RFC 9904](https://datatracker.ietf.org/doc/html/rfc9904) made the source of these
  requirements. On the registry of 2026-08-10, the server must implement RSASHA256 (8) and
  ECDSAP256SHA256 (13) for signing, must not sign with RSASHA1 (5, 7) or with any algorithm that
  is `MUST NOT`, and treats RSASHA512 (10) as `NOT RECOMMENDED`. The feature file of the signing
  engine names the algorithms it signs with and checks that table again, because the registry
  changes without a new RFC. Validation already follows the registry, in
  `07-dnssec-validation/02-signature-validation.md`.

- Signing policy lives in the zone's `zone.toml`; signed output is a generated
  artifact (`STATE_ROOT/zones/<zone-id>/signed.zone`) and never overwrites the
  unsigned master file. Compiled zone snapshots include precomputed denial chains.
- Private keys live in `STATE_ROOT/secrets/dnssec/<zone-id>/` with mode 0600, never in
  a config file (ADR-012). In a cluster they replicate only through explicit secret
  commands, not as part of an ordinary config generation. Key material handling is
  documented in the secrets plan (phase 16).
- A zone that holds an ANAME is not signed (ADR-068). Its flattened set changes on a timer of its
  own, and each change needs a new signature. This phase can lift the refusal with a design of its
  own.
- The serial witness digests the records that a transfer sends, so signing extends that digest to
  the records that it generates and moves the SOA serial before generated DNSSEC records change
  (`12-zone-replication/01-serial-witness.md`).
