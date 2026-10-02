# Phase 11: DNSSEC Signing

Milestone: [11 DNSSEC signing](https://github.com/bitcldr/ariadne/milestone/11).

## Goal

Zones hosted on Ariadne are signed and validate publicly.

## Exit criteria

- A zone signed by Ariadne validates via external checkers (DNSViz, delv) with RSA,
  ECDSA, and EdDSA keys.
- NSEC and NSEC3 (with RFC 9276 parameters) both supported.
- A ZSK (Zone Signing Key) rollover completes without validation failures.
- Signed zone transfers correctly to an external secondary.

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

- Signing policy lives in the zone's `zone.toml`; signed output is a generated
  artifact (`STATE_ROOT/zones/<zone-id>/signed.zone`) and never overwrites the
  unsigned master file. Compiled zone snapshots include precomputed denial chains.
- Private keys live in `STATE_ROOT/secrets/dnssec/<zone-id>/` with mode 0600, never in
  a config file (ADR-012). In a cluster they replicate only through explicit secret
  commands, not as part of an ordinary config generation. Key material handling is
  documented in the secrets plan (phase 14).
