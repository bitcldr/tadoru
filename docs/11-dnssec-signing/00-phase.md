# Phase 11: DNSSEC Signing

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
   RFC 9276 guidance (iterations 0, no salt).
3. `03-key-management.md` - KSK/ZSK, generate/import/publish/retire keys via API,
   DS record info for the parent, DNSKEY TTL updates.
4. `04-rollovers.md` - RFC 7583 timing, automated ZSK rollover, manual KSK rollover
   flow, RFC 6781 operational practices.
5. `05-signed-updates.md` - dynamic updates and record aging interacting with
   signatures and denial chains.

## Key design notes

- Signing state lives with the zone in the store; compiled zone snapshots include
  precomputed denial chains.
- Private keys never leave the node unencrypted; key material handling documented in
  the secrets plan (phase 14 doc).
