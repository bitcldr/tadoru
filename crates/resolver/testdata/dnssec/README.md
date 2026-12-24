# DNSSEC test data

Each `.bin` file is one DNS message or one record data in wire form, and the `.zone` file is lines of
a zone file. The tests read them with `include_bytes!` and `include_str!`.

- `root-dnskey.bin` is the reply of a root server to `. DNSKEY` with DO set, captured with `dig`.
  It holds four keys: KSK-2017, KSK-2024 and two zone keys. One RRSIG by KSK-2017 signs them, from
  2026-09-19T00:00:00Z to 2026-10-10T00:00:00Z. `the_root_zone_rsa_sha256` in `src/crypto.rs`
  reads it. So does `the_real_root_validates_with_the_built_in_keys` in `src/anchors/tracker.rs`.
- `root-dnskey-2026-12-23.zone` is the DNSKEY set of the root after the key rollover of 11 October
  2026, with its RRSIG. It holds KSK-2017, KSK-2024 and two zone keys. KSK-2024 signs them, from
  2026-12-20T00:00:00Z to 2027-01-10T00:00:00Z. The five lines are copied unchanged from the root zone
  file of IANA, <https://www.internic.net/domain/root.zone>, with the SOA serial 2026122302. The file
  was fetched on 2026-12-24 at 01:39 UTC. Its SHA-256 is
  `08ba142c15cad69d389065deae2db687bb175d603514222ac705d3bcf908adb7`.
  `the_real_root_after_the_rollover_validates_with_ksk_2024_alone` in `src/anchors/tracker.rs` reads
  it.
- `root-soa.bin` is the reply of a root server to `. SOA` with DO set, captured with `dig`. Its
  RRSIG starts at 2026-09-27T16:00:00Z. `the_root_zone_rsa_sha256` reads it.
- `sha1-dnskey.bin` and `sha1-rrsig.bin` are a DNSKEY and an RRSIG over
  `www.example.test A 192.0.2.1`. The test signed it with a key of 2048 bits that openssl made.
  `rsa_sha1_signed_for_the_test` in `src/crypto.rs` reads them.

- `rfc4035-appendix-a.zone` is the signed zone of RFC 4035 appendix A, copied from the text of the RFC
  without its page breaks and its margin. Its RSA/SHA-1 signatures run from 2004-04-09T18:36:19Z to
  2004-05-09T18:36:19Z. The tests of `src/signature/rfc_4035.rs` read it.

The day of the captures `root-dnskey.bin` and `root-soa.bin` is not recorded. Both files came into the
repository on 2026-09-27. A new capture of the root goes in a new file. The tests in
`src/anchors/tracker.rs` read the root files on fixed days inside the window of the signature. A
capture that replaces a file breaks them.
