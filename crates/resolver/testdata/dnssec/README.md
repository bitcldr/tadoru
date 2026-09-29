# DNSSEC test data

Each file is one DNS message or one record data in wire form. The tests read them with
`include_bytes!`.

- `root-dnskey.bin` is the reply of a root server to `. DNSKEY` with DO set, captured with `dig`.
  It holds four keys: KSK-2017, KSK-2024 and two zone keys. One RRSIG by KSK-2017 signs them, from
  2026-09-19T00:00:00Z to 2026-10-10T00:00:00Z. `the_root_zone_rsa_sha256` in `src/crypto.rs`
  reads it. So does `the_real_root_validates_with_the_built_in_keys` in `src/anchors.rs`.
- `root-soa.bin` is the reply of a root server to `. SOA` with DO set, captured with `dig`. Its
  RRSIG starts at 2026-09-27T16:00:00Z. `the_root_zone_rsa_sha256` reads it.
- `sha1-dnskey.bin` and `sha1-rrsig.bin` are a DNSKEY and an RRSIG over
  `www.example.test A 192.0.2.1`. The test signed it with a key of 2048 bits that openssl made.
  `rsa_sha1_signed_for_the_test` in `src/crypto.rs` reads them.

The day of the two root captures is not recorded. Both files came into the repository on
2026-09-27. A new capture of the root goes in a new file. The tests in `src/anchors.rs` read the
root files on fixed days inside the window of the signature. A capture that replaces a file breaks
them.
