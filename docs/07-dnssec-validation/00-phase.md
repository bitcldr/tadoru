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

## Features

1. `01-chain-of-trust.md` - DNSKEY/DS walking, RFC 4033/4034/4035, RFC 6840
   clarifications, CD/DO flag handling.
2. `02-signature-validation.md` - RSA (RFC 5702), ECDSA (RFC 6605), EdDSA (RFC 8080);
   crypto via ring/RustCrypto only.
3. `03-denial-of-existence.md` - NSEC, NSEC3 (RFC 5155), RFC 7129; aggressive negative
   caching considerations.
4. `04-trust-anchors.md` - root anchor storage, RFC 5011 automated updates, the
   clock-vs-DNSSEC bootstrap problem (Raspberry Pi has no RTC; document the grace
   strategy for validation before NTP sync).
5. `05-extended-dns-errors.md` - RFC 8914: tell clients why validation failed.

## Key design notes

- Cache entries switch their validation-state field (reserved since phase 02) to
  Secure/Insecure/Bogus/Indeterminate.
- Differential validation testing against Unbound is the acceptance bar before calling
  the recursive path production-ready.
