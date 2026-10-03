# Test Services

Public services that test a resolver from outside, beside the tests in `cargo test`. Each entry
says what the service holds, which part of Ariadne it checks, and when to use it.

## dnstest.dev

[dnstest.dev](https://dnstest.dev/) holds public zones with controlled combinations of valid and
broken DNSSEC data. A resolver that asks for a name in one of them shows how its validation
answers. The site also runs two checks in the browser.

The zones use the Elliptic Curve Digital Signature Algorithm (ECDSA) on the P-256 curve, which is
DNSSEC algorithm 13, and the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) of
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), a post-quantum algorithm. The rollover
check asks about KSK-2024, the new key signing key (KSK) of the root zone.

| Zones or check                           | What it holds                                                        | Part of Ariadne                     |
| ---------------------------------------- | -------------------------------------------------------------------- | ----------------------------------- |
| Algorithm 13 (ECDSA P-256) zones         | A valid zone, and zones with a bad signature, an expired signature or a broken key | `07-dnssec-validation/02-signature-validation.md` |
| ML-DSA-44 zones                          | A post-quantum algorithm: valid and broken zones, zones with two algorithms, and upgrade and downgrade cases | `07-dnssec-validation/02-signature-validation.md`, the part on an algorithm this server does not support |
| "Is your DNS resolver post-quantum ready?" | Validation, ML-DSA-44 support and downgrade protection, from a browser | The same two parts                   |
| "Is your resolver ready for the 2026 root key rollover?" | Whether the resolver trusts KSK-2024 | `07-dnssec-validation/04-trust-anchors.md` |

Use it once a server with validation on answers a client that reaches the internet: point a
client at the server and ask for the names of each zone. The zones are a check of the
recursive mode and of a validating forwarder. Read the zone list on the site before each use,
because the site can add zones, and this page was written from its front page on 2026-10-03.
