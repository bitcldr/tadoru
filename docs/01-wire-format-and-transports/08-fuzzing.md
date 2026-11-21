# Fuzzing

Tracked in [#9](https://github.com/bitcldr/tadoru/issues/9).

## What

Continuous automated testing of the parsers with random and mutated inputs,
using cargo-fuzz (libFuzzer). Set up in phase 01 and kept running for the life
of the project.

## Why

`dns-proto` reads attacker-controlled bytes at line rate. Hand-written tests
cover the mistakes we can imagine; fuzzing covers the ones we cannot. Every
serious DNS implementation has shipped parser CVEs (see RFC 9267 for a catalog);
a from-scratch parser without a fuzzer is negligence.

## Spec

Not an RFC feature - engineering practice with concrete deliverables:

1. Fuzz targets that exercise every parse entry point.
2. A seed corpus of real DNS packets.
3. CI integration: a replay of the seeds on every push to `main`, short and long runs at night.
4. A crash-triage habit: every finding becomes a named regression test.

## Design

Directory: `crates/dns-proto/fuzz/` (cargo-fuzz convention).

### Requirements

`cargo-fuzz` drives libFuzzer, which needs a nightly toolchain:

```bash
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz
```

The fuzz crate lives at `crates/dns-proto/fuzz` and declares its own empty
`[workspace]`, keeping nightly and its profile out of the main workspace. Every
command below runs from `crates/dns-proto`.

### Targets

Each target checks a round trip as well as absence of crashes, because a silent
misparse that produces wrong-but-plausible output is worse than a panic: it
poisons whatever caches the value downstream.

| Target          | What it does                                                                                                                                                    | Status         |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| `name_parse`    | `Name::parse` at **every offset** into the input; asserts the end offset stays in the buffer and that writing then reparsing gives an equal name. Its text form reads back as the same name | done           |
| `rdata_parse`   | `RData::parse` with the record type and declared range taken from the first four input bytes, so type-and-range interactions get fuzzed, not just payload bytes. `RData::wire_len` is the length of what the writer writes, and `RData::heap_bound` of the owned payload is never below its `RData::heap_size` (`12-zone-replication/02-axfr.md`). Its seeds hold one payload of each type a zone holds, which `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds` writes | done           |
| `header_parse`  | `Header::parse`, then asserts the written bytes equal the input with only the reserved Z bit cleared - a mistyped flags mask shows up here                      | done           |
| `record_parse`  | `Question::parse` and `Record::parse` at every offset, each with a write and reparse                                                                            | done           |
| `message_parse` | `Message::parse` on arbitrary bytes, then write, reparse, and write again: the round trip must preserve the value and the second write must be byte-identical   | done           |
| `write_within`  | `Message::write_within`, with the limit taken from the first two input bytes. The answer must fit the limit, parse, split no record set, and reorder nothing. No record is dropped while an Extended DNS Error remains, and a dropped error means TC set (`07-dnssec-validation/06-extended-dns-errors.md`) | done |
| `client_subnet_parse` | `ClientSubnet::parse` on arbitrary bytes: an option that reads writes back to exactly its input, because the reader refuses every form the writer would change (`05-recursive-resolver/08-ecs.md`) | done |
| `extended_error_parse` | `ExtendedError::parse` on arbitrary bytes: an option that reads writes back to exactly its input. The same bytes as the one option of an OPT record leave the message readable and read the same through `Edns::extended_errors` (`07-dnssec-validation/06-extended-dns-errors.md`) | done |
| `canonical_write` | `RData::write_canonical`, with the type from the first two input bytes. It never panics. A parsed canonical form writes the same bytes again. A listed name in another case writes the same bytes (`07-dnssec-validation/02-signature-validation.md`) | done |
| `freshness` | `dns_proto::freshness`, the cache lifetime of a DoH answer read from its octets. It never panics. Where `Message::parse` reads the input, it equals the lifetime the parsed records give (`08-encrypted-transports/02-doh.md`) | done |
| `svcb_parse` | `ServiceBinding::parse` on the data of an SVCB record: data that reads writes back to exactly its input, because the reader refuses keys out of order or twice, a compressed target, and a typed value of the wrong format. Its parameters build the same value through `ServiceBinding::new`. One seed is a record of 60,007 octets whose `mandatory` lists 10,000 keys, which the check of self-consistency walks in linear steps (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`) | done |
| `rdata_text` | `RData::from_text` on words cut from the input the way the tokenizer of `zone` cuts them, with the type from the first two bytes. Text that the tokenizer refuses, or that holds a comment or a parenthesis, is passed over. It never panics. Data that reads writes its wire form and parses back to the same bytes. The text it writes is one line of words that reads back to the same bytes, where the type has a text form. Bytes rather than equality, because a name compares without case. Its seeds hold one record of each type a zone holds, which `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds` writes (`09-authoritative-zones/02-record-catalog.md`) | done |
| `update_parse` | `Update::parse` on any bytes: an update or a refusal, and never a panic. The zone section of an update that reads asks for SOA, with a class other than ANY and NONE. A condition that holds a record and an add carry the class of the zone, and a condition and a deletion of one record carry no lifetime. Where `Message::parse` reads the same bytes, the two agree on the owner and the type at each place, on each record that both read, and on the additional section. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds` (`09-authoritative-zones/05-dynamic-updates.md`) | done |
| `message_parse_keeping` | `Message::parse_keeping_classes` on any octets. Where every record is of class IN, it gives what `Message::parse` gives, the error included. A record of another class keeps its type, its payload is what the typed reader gives for that payload alone, written out, where that reader reads it, and the octets of the input otherwise, and each name of a type that a sender can compress is written out in full. A message that reads writes, or fails with `MessageTooLong` or `RdataTooLong` alone, and a message that writes reads again as itself. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds` (`11-console-parity/03-dns-client.md`) | done |
| `name_offsets` | The table of offsets of the name writer against the scan it replaced (`compress/scan.rs`), on steps decoded from the input: names written with and without pointers, octets that are not names, checkpoints, rewinds, and cuts of the buffer anywhere. Until a cut, both write the same bytes and record the same count after every step; every name written reads back as itself, case included. Its seeds, one for each limit of the table, come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds` (`02-name-compression.md`) | done |
| `transfer_pack` | `transfer::Pack` on a question and records read from the input, after eight octets of choices: the RD bit, an OPT record and its DO bit, the ID, the aim, and a record of type 65280 of up to 65,536 octets of data at a chosen place. Each message reads, is at most 65,535 octets, and has the header of RFC 5936 section 2.2.1. The first holds the question as given and the OPT record the query asks for, with no option, and a later one neither. Each holds a record, one of two or more records stays inside the aim, and each is the octets that `Message::write` gives for its parts. A message ends only where the next record passes the aim or would pass 65,535 in full. The records of the messages are the records given, in order, octet for octet in full, and `Record::wire_len` is the length of each. An `Oversized` names the next record with the exact length of a message that holds it alone, and ends the messages. The checks live in `src/transfer/fuzzing/pack.rs`, so `cargo test` replays the seeds and the regressions through them. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds` (`12-zone-replication/02-axfr.md`) | done |
| `transfer_read` | `transfer::Reader` on a stream of whole frames, after eleven octets of choices: the mode, AXFR or IXFR over TCP or UDP, the serial of the client, the ID, the limits of records, messages and octets, and whether the harness passes over a frame of another ID; then an apex and the frames. A frame that the input cuts short ends the stream, through `finish`. A model of its own, with its own map of copies and its own serial order, reads the same frames by the order of the checks and predicts the outcome to the variant and its fields, the records in their case included, and the frame at which the answer ended. A whole answer also holds each rule on its own: the ID of each message, the question of the mode, no authority record, the SOA first and last, no record twice by a rule built apart from the key of the reader, the form of an IXFR answer, and the limits. The model reads the incremental form of RFC 1995 by its own order of serials, and compares each SOA that must be the same octet for octet after its owner, which compares in any case. Its rule of copies walks the layout of each opaque type whose names fold, such as AFSDB, by code of its own. An incremental answer also holds the start at the serial of the client, each boundary in full, the climb to the serial of the server, the closing SOA, and each list as the records of its part of the stream (`12-zone-replication/03-ixfr.md`). After a `Done`, a later frame of the same ID is a trailing frame, which the harness reports and the reader never sees, and the target works it out from the frames apart from the flag of the harness. Empty messages, early ends and trailing frames are among its seeds, in each mode and form, from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`, and `cargo test` replays the seeds and the regressions through it (`12-zone-replication/02-axfr.md`) | done |
| `notify_read` | `notify::Received::read` on any octets as a NOTIFY request, and `Notify::check_reply` on the same octets as a reply to a fixed request. It never panics. A model of its own reads the header with masks written by hand, and predicts each outcome by the order of the checks, to the variant and its fields. A request that reads has QR 0, OPCODE 4, AA 1, TC, RD, RA and Z 0, the code NOERROR and one question of SOA and IN. Its hint is the serial of the one SOA of class IN at the apex of its answer section, and it is signed where its additional section holds a TSIG record. Written again by `Notify::new` with its hint, it reads back with its ID, its apex and its serial, or with no hint where the hint passes 512 octets, and the request with QR set passes `check_reply`. A reply that passes holds the question of the request, has TC, RD, RA and Z 0, and has AA with NOERROR. The model walks the records after the question for an OPT record as far as they read, and the walk finds one exactly where `Message::parse` reads the reply whole and lifts one out. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`, and `cargo test` replays the seeds and the regressions through it, every cut of each seed, and every flags word (`12-zone-replication/04-notify.md`) | done |
| `pipeline`      | `DnsService::handle` with the transport and the server's UDP limit taken from the input: a dropped query writes nothing, an answer parses, echoes the id and the question, and fits the budget. A stream mode, for TCP and TLS, goes through `DnsService::handle_stream`: every answer keeps the rules of the mode of `handle`, padding included, a stranger gets no transfer and only REFUSED, FORMERR or BADVERS with every section empty to one, equal in its header bits, its code and its EDNS record to the answer for a name outside every zone, a transfer comes over TCP alone, and its messages read back through `Reader` to the records of the zone, with nothing after the message that ends it (`12-zone-replication/02-axfr.md`). With the gate `Settings::ixfr` open, over zones whose lists `Zones::with_published` built, the stream mode takes UDP too: each answer to the named client is the one that the fixture expects, from each serial of the lists, inside the whole-zone time, for a zone with a descendant below it that refuses the client, and under a tight budget, a run of differences applies strictly to the version at the serial of the client and gives the zone, one message reads back through `Reader` too, and a query over UDP reads no list (`12-zone-replication/03-ixfr.md`). The checks of both modes live in `crates/pipeline/src/transfer/fuzzing.rs`, and those of the gate open in `crates/pipeline/src/transfer/fuzzing/ixfr.rs`. `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds` writes the seeds of the stream mode, and `cargo test -p pipeline` replays every seed and regression of the stream mode | done |
| `doh_request` | `server::https::request::read` on a request built from the input: the rules and the method from the first byte, then the target, header lines and body. Two more bits of that byte pad the body to 65535 or 65536 octets, so the limit is reached at the default input size. It never panics. A proxy listener refuses an untrusted peer first, an accepted message is 12 to 65535 octets, a client is named exactly where the peer is trusted, and an accepted GET value is the one encoding of its message (`08-encrypted-transports/02-doh.md`). Bit 6 of the first byte turns the help page on. The page changes no other answer, and it comes exactly where a second reader in the target says so: a GET that passes the checks of trust, path, method and client, with no variable that decodes to `dns`, and an `Accept` that prefers the page (`11-console-parity/07-web-service.md`) | done |
| `proxy_header` | `server::proxy::read`, fed as a transport feeds it: as many octets as the last call asked for, over the carrier that the first byte chooses. It never panics, never asks for zero octets or for an octet past 512, and a complete header names exactly the octets it was given. Where the feed ends, a read of the whole input gives the same header or the same refusal, and where the feed waits for more octets, the whole input gives no header (`08-encrypted-transports/07-proxy-protocol.md`) | done |
| `plain_route` | `server::https::plain` and `server::https::challenge`: the way of a connection of a plain HTTP address at its accept and after its PROXY header, what a request of a proxy asks for, and the answer of the challenge path. An address that serves nothing closes, the responder alone reads no header and serves no proxy, no sender outside `http_trust` is served as a proxy, a request takes the challenge only under its path on an address that answers it, and the challenge answers 200 exactly for a GET of a pending token of the base64url form, with no lookup of a token of another form (`11-console-parity/07-web-service.md`) | done |
| `read_line`     | One line of a blocklist, in each of the formats the reader knows: a rule or a refusal, and never a panic                                                        | done           |
| `artifact_decode` | A compiled artifact's bytes: the decoder either gives a revision or refuses, and a checksum mismatch never reads past the buffer                              | done           |
| `list_compile` | A whole body, compiled with each format, each `subtree` rule and each action. It never panics. An allow compile has empty block sets, and its allow sets, by shape, are the union of the four sets of the block compile of the same body, without the names that a `$badfilter` line of either side cancels in that shape. The counts of the lines are the same for both actions, and the gates answer for each action (`11-console-parity/02-allow-and-block-lists.md`) | done |
| `snapshot_decode` | A cache snapshot's bytes, half of them sealed with a correct checksum: the decoder gives a snapshot or refuses, and a snapshot it gives writes back to exactly its input (`06-advanced-cache/03-persistent-cache.md`) | done |
| `bands_decode` | The decoder of the bands of time of an hour, `stats_hourly.bands`, on any bytes: bands or a refusal that says why, and never a panic. Bands that it accepts encode back to the same bytes, so it takes only what the encoder writes. Each count that it accepts is under its limit, so the sum of a range cannot pass the end of its integer, and the band of each share holds the count at its rank. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p state seeds` (`03-config-store-and-api/13-stats.md`, `10-web-console/07-hourly-stats.md`, ADR-329) | done |
| `archive_head` | The reader of the head of an archive, the manifest and the MAC after it, on any bytes as the decompressed `tar` stream: a head or a refusal that says why, and never a panic. It reads at most `HEAD_LIMIT` bytes of the stream whatever its headers say, a head that it takes has a MAC exactly where its manifest names keys, and settings that the check takes stay within the cost that the build writes, with one lane. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds and regressions come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p state seeds` (`03-config-store-and-api/14-backup-restore.md`, ADR-380) | done |
| `proxy_head` | `outbound::http::read`, the reader of the head of the answer of an HTTP proxy to `CONNECT`, on any bytes: a head, a call for more bytes, or a refusal, and never a panic. A head that it reads ends with an empty line within its input and within 8 KiB, its status is final, and the head alone reads the same. It asks for more only below 8 KiB. A refusal at a byte is what the bytes up to it give, and a decision does not change with a later byte. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds are written by hand (`11-console-parity/08-outbound-proxy.md`, decision 483) | done |
| `proxy_reply` | `outbound::socks::read`, the reader of the replies of a SOCKS5 proxy, on any bytes: the first byte chooses one of the four replies (the method with no authentication, the method with a user, the login, the reply of `CONNECT`) and the rest is the input. Each property of the oracle stands alone (`outbound::socks::properties`): it never panics on the input or on a prefix, fed one byte at a time or in the counts that it asks for it ends where it ends fed whole, it never asks for no byte or for a byte past the end of the reply, and the length that it takes is more than 0, within the input, and read the same by the prefix of that length. The property that it takes only its own length, and not the tunnel bytes after it, needs the length that a generator wrote, so the unit tests hold it. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds are written by hand (`11-console-parity/08-outbound-proxy.md`) | done |
| `zone_read`     | `Zone::read_files` on arbitrary text, with the apex chosen by the first byte, which also turns `record_expiry` on where its quotient by 3 is odd, so the `;expires=` mark reads (ADR-334), and up to four files split at the first three NUL bytes, which `$INCLUDE` lines can name. The lookup is then held record by record to what the zone holds, rather than to a second lookup, and the export of the zone reads back to the same records (`09-authoritative-zones/04-zone-files.md`). The records of a transfer of each zone that reads keep the rules of `tests/support/transfer_rules.rs`: the SOA at both ends and nowhere else, each record once, and the transferable part of the digest (`12-zone-replication/02-axfr.md`) | done           |
| `zone_update` | `Zone::update` on a zone read from the text before the first NUL byte, and the records of an update after it, behind a header and a zone section that the target writes. It never panics, and a refusal carries a code of RFC 2136. The change accounts for every record: the records before, less those removed, plus those added, are the records after. The ANAME sets and the apex stay, the SOA after is the one a second reading gives, byte for byte: the last add of a SOA that lands, or the SOA before with its serial moved by the scheme on a change and kept on none, the zone after passes the checks of its targets, its export reads back to the same records, and the same update gives the same zone and the same change. A second reading of RFC 2136, which shares no code with `Zone::update`, explains the change. Each added record comes from an add, or is a record the zone held, and each set holds the lifetime of its last add. Each removed record is at an owner and a type that the update names. The section is read in order: a deletion that nothing protects leaves only what a later add names, and an add that no rule ignores and no later deletion reaches lands. Each condition holds, and a refusal carries the code of the first check that fails, in order. Where the text holds a line `;aging <R|H|U> <hours> <seconds>`, the same update goes through `Zone::update_aged` at a running, a held or an unavailable reading, with a no-refresh interval of those hours. It refuses as `Zone::update` does. Where it applies, it holds the same records and serial, its change is that of `Zone::update` and then time changes of records served as written, and its times are exactly those of a model of its own of ADR-156, ADR-165 and ADR-167: kept times, new records stamped, and the groups of RFC 4703 that an add triggers moved past the interval, each member that a rule of the sender covers. It runs under a policy of every type and under one that leaves DHCID and PTR out, over TCP and over UDP, and for a sender that no rule names, and holds every moved time to a reading of the policy of its own. Its frame, written and read through the bytes of a journal, replays to its zone, times and records turned off included. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`09-authoritative-zones/05-dynamic-updates.md`, A3a4 of `10-dynamic-updates-later.md`) | done |
| `journal_read` | `zone::journal::read` in four modes that the first octet chooses: any bytes as the journal of a zone, a valid header with the input sealed as the fields of one frame, up to four valid transactions built from the input, which must read back whole, octet for octet, with the checksums the writer gave, or the input sealed as the fields of a header. Each record of the built transactions comes from a template of one variant of `RData`. The input picks the template and puts octets in it. The record must read as that variant and write back, or the target fails. A built change holds notes too: a comment that the input picks, an expiry time, both or neither, and they read back with it. It never panics. A header that does not read gives the reason a second reading of the layout gives. What reads writes back to the same octets, each transaction with the checksum the reading gave, and each sequence number is one more than the one before. Each stop is the one a second reading of the frame gives: short, a length that fails its check, a size no transaction has (a length past the largest frame of the writer is none), a checksum that fails, or damage in the fields or the sequence. Where the fields or the sequence decide, the kind of damage is the one that a second reading of the form gives (ADR-171). That reading takes a field that does not read first, then the sequence. Then it takes a record that does not write again to its octets, a mark with a record, or a freeze that moves its serial. Every frame that reads passes that second reading too. The second reading reads the section of notes after the adds: a count that is not 0, then each record, a comment that is text with no blank at either end and no line feed, and a time of 0 or within the range of a mark, or it is a field that does not read, so a frame has one form (ADR-334 point 4). A freeze, a thaw and a base that read hold no record and no note, a freeze that reads holds one serial, and `Outline::state` gives the order that a second reading of the marks gives. `journal::Frames`, the reader of one frame at a time, reads the same frames and stops as the second reading says, over reads of sizes that the input picks, with interrupted reads, from any whole frame, with a ceiling or a failure of the source at any offset. It reads no octet past a ceiling, and a source that fails stops it with its error after the frames that end before the failure. `journal::outline`, `journal::extent` and `journal::decode` give what the reading gives, or its refusal of the header. Each summary of a frame gives the fields and the checksum of its transaction, and the count of its records of each flag, which the target counts a second time. It also gives the length of the frame, which the target reads from the length field. With the header, the lengths add up to where the reading stopped. No bound of a frame comes from the writer, whose bound a frame that reads can pass. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`09-authoritative-zones/05-dynamic-updates.md`) | done |
| `zone_rewrite` | `Document::apply` on the text of `records.zone` before the first NUL byte, and up to 16 steps after it: remove a record, add a TXT at an owner, give a set a new lifetime, or move the serial on. Each step builds the change so far and replays it through `Zone::replay`, and a step that the replay refuses is skipped. It never panics. An empty change gives the text back byte for byte. `Rewrite::Canonical` comes only for a text that ends in a lone backslash. Every other text that `apply` writes reads with no refusal, and holds the records of the replayed zone by identity, with the ANAMEs unchanged. After the byte 0xB1 and a byte whose low bit gives the zone `record_expiry`, a step can set or clear the comment and the expiry time of a record. The target holds the notes of the replay to a model of its own, and the text that `apply` writes, read back with the key, to the notes of the replay. Without the key, a step that sets an expiry time gives `Canonical`. A change of notes gives `Canonical` only where the zone holds a comment that the export writes with a space after the `;` of a word of a mark (decision 269). Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`09-authoritative-zones/04-zone-files.md`) | done |
| `stub_learn` | `zone::Learning` against any replies: one byte chooses the apex, and each reply is a byte of choices, two bytes of length and the message, with the asked question written into it where the low bit is set. It never panics. A model of its own, which shares no code with it, reads each reply and predicts the next question, the stub or the failure, and the target compares the two. Each question is the one the model expects: the SOA and the NS set of the apex, then A and AAAA of each server inside the zone in the order of the NS set, 18 at most. A learned stub holds what the model learned: the apex, the servers in order, the addresses of the answers without repeats, and the timers of the SOA, and no glue or record of another class. It reads back from its text equal and keeps the time given. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`09-authoritative-zones/07-zone-types.md`) | done |
| `replay_fold` | `Zone::replay_all` against `Zone::replay` one by one, on a zone read from the text before the first NUL byte and the transactions after it: two octets of length and the fields of a frame each, which the target seals with its sequence and reads with the reader of the journal. Both give the same zone or the same error. The fold gives a zone only where the replay one by one finds a zone that breaks a rule at a transaction that is not the last, and the run up to that transaction folds to the same refusal (`09-authoritative-zones/05-dynamic-updates.md`). Each frame carries the bound of the text of ADR-094, with the mark of each timed record and the notes of the frame, read in its order as the replay reads it. At each frame that replays, the notes of the zone after it are those of a model of the target's own, the comment of the SOA stays, and a frame that keeps its serial changes no record (ADR-334 point 4). Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` | done |
| `zone_edit` | `Zone::edit` on a zone read from the text before the first NUL byte, and the lines of a record change after it, each led by the byte of its list and read as a line of a master file. The request with each list in the reverse order gives the same result: the same refusal naming the same line, or the same change, zone after and outcome of each line. Each result holds one outcome per line, in the order of the lists. A refusal is one of the closed set of rule tokens, and no request reaches a guard of the engine (`unreplayable`) or of the zone. A request whose every line is in effect is unchanged with the serial of the zone. A change moves the serial once by the scheme in use, and its replay onto the zone before gives the zone after whole. It carries the bound of the text of ADR-094, with the mark of each timed record. The same request again is unchanged, with every line in effect and the serial of the zone after. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`09-authoritative-zones/07-zone-types.md`, ADR-095) | done |
| `edit_line` | `zone::read_line` and `zone::read_owner` on any text, the lines of a change of records through the API. They never panic. A line with a line end, or with a `;`, `(` or `)` that no backslash escapes and no quote holds, never reads as a record: the target reads the escapes and the quotes itself. A record that reads gives a line of `Zone::master_line` that reads back into the same owner in its case, the same lifetime and the same octets of the data, and `zone::record_line` gives that line, or `soa` for a SOA. An owner that reads reads back from its text. Where the text names no `invalid`, no name of a read record ends in `a.invalid.` or `b.invalid.`, the origins of the reader. One seed is a line of about 100 KiB of quoted `;`, so a campaign takes inputs of that length; a run on the longest lines of the route, 1 MiB, takes `-max_len=1048576`. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`09-authoritative-zones/07-zone-types.md`, ADR-095) | done |
| `zone_expire` | `Zone::expire` on a zone read from the text after thirteen bytes of choices: the serial scheme, the two intervals of aging, the time of the clock of aging and the time of the serial, and a count and a pattern of generated A and TXT lines with marks, some of one age and some large, so a sweep can pass its bound of 1,000 records or 1 MiB. A model of its own of ADR-156 point 8 gives the protected records, the stale groups, the order and the bound, and the sweep matches it: the kept counts, and `Nothing` where the model takes nothing. The change of the model removes the SOA as held and the records of the model in the order of the zone, and adds the SOA with the serial of the scheme. Where its replay onto the zone breaks a rule, the sweep is a refusal with that change and that error, and else it removes with that change and the zone of that replay. Its frame has the octets that the model counts, the zone after keeps every other time, and the bound of the text that the change carries is the bound of the zone after. A second sweep takes nothing where the first left nothing. Two reads of one input, and the generated lines in the other order, give the same outcome, change, error and frame. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`09-authoritative-zones/10-dynamic-updates-later.md`, ADR-156) | done |
| `record_expiry` | `Zone::remove_expired` on a zone read with `record_expiry` from the text after twelve bytes of choices: the serial scheme, the limit, the time of the serial, a count and a pattern of generated A and TXT lines with expiry times, some of one time, some large, some turned off, some with a time of aging, and cuts whose glue expires at, before or after their NS, and the key. A model of its own gives the groups (the timed records of a delegation together, due at the latest of their times, and every other record alone), the order, the bound of 1,000 records or 1 MiB and `left`. The change of the model removes the SOA as held and the served and the off records of the model in the order of the zone, and adds the SOA with the serial of the scheme. A refusal has the change of the whole prefix, no note, no time and the octets of the model, its own frame replays into its error, every shorter prefix breaks a rule where the bound left groups, and the same sweep again gives it again. A removal takes a prefix of whole groups, and the zone of the replay of its change. A shorter prefix than the bound takes comes only where each longer prefix, the whole one included, breaks a rule, so the sweep took the longest that passes (decisions 503 and 507). Past 64 groups the target replays a sample of the prefixes, the 16 longest, the shortest and every 64th, and a large refusal whose bound left groups runs once. After a removal, each record that went has no notes and no times, each other record keeps its own, the frame has the octets that the model counts, the bound of the text that the change carries is the bound of the zone after, and a second sweep is held to the model in the same way. A sweep at an earlier limit removes a part of what this one removes, and a zone without the key is `ExpiryOff`. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`11-console-parity/01-zone-editing.md`, task 19, decisions 496, 503 and 507) | done |
| `zone_differences` | `Zone::update` and `Zones::with_published` on a zone read from the text before the first NUL byte, and up to 32 steps after it, each the byte of how it publishes (a journal command with the owners of its change, a generation, or a start), the count and the length of its update records, and the records. After each step that applies, two versions whose serial moved give a difference with no limit, and the difference over the owners of the change equals the one over every owner, octet for octet. Each step publishes as a journal command and as a generation, and the two agree: the same reasons and the same lists. The target keeps a model of the list: a difference that fits the room of a list of it alone joins its end, and its oldest go while more than 1,000 stay, while the differences pass the whole answer, or while their steps reach half the circle. One that does not fit empties it, with the reason `bound`, and a start empties it. After each step, whatever publish the input picks, the list is the model, difference for difference, of its length and from its oldest start. No publish refuses two versions that served, and a step that leaves the serial keeps the same list. The list ends at the SOA record of the zone in exact form, with its digest and the octets of its whole answer as a transfer of it adds them up, and keeps within them, within 1,000 differences and within half the circle of serials. Each difference starts where the one before ended, and the last ends at the zone. From each older serial, `since` gives the list from there, and its strict apply (`testing::apply_strict`) to the copy of the version that served at that serial gives the copy of the zone. The serial of the zone, and a serial one past a start that no difference starts at, give nothing. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`12-zone-replication/03-ixfr.md`, ADR-195 and ADR-311) | done |
| `record_line` | `zone::record_line` on one record of a reply, read by `Record::parse` from the octets after the first, which says where the record starts, so its names can point back into the message. It never panics. A line is `Zone::master_line` of the record, and `zone::read_line` reads it back into the same owner in its case, the same lifetime, the same type and the same octets of the data. A record of a class other than IN is `class`, and one of a type that `zone::addable` refuses has that reason. `data` comes only where the generic line of the record, which the target writes itself, does not read back either, where the owner reads back as itself, and where the same data at `x.example.` with a lifetime of 300 gives `data` too, so `data` is never a writer that fails a record that a zone can hold. One seed is an SVCB of 60,007 octets whose `mandatory` lists 10,000 keys, and one an SVCB in AliasMode of 65,535 octets whose line is the longest, about 284 KB. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`11-console-parity/03-dns-client.md`, ADR-066) | done |
| `record_import` | `zone::RecordImport::read` on any text after a byte of choices, `replace` and a zone with `record_expiry`, then `Edit::of_import` and `Zone::edit` against a fixed zone with notes, timed records, records turned off and two apex NS records. It never panics. A refusal of the parse that names a line names a line of the text, and a file that the parse takes always makes an edit. The planner refuses with a rule of its closed set, and never with `unreplayable`. A file with an expiry time on a record that it adds never merges into a zone without `record_expiry`. Where the merge applies, each record of the file is served at its lifetime, each replaced set serves the records of the file alone, every set that the file does not name and every record turned off stays as it was, the notes follow the table of `Edit::of_import`, each record that stays keeps its time of aging, the change replays onto the zone before, and the same file again is unchanged. Where it is unchanged, the serial stays and the same holds of the zone before. `ci.yml` replays its seeds on each push, and `scheduled.yml` runs it a minute each night and 30 minutes once a week. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` (`11-console-parity/01-zone-editing.md`, ADR-095, ADR-334) | done |
| `step_read`     | `Step::read` on a reply, with the kind of query and the zone asked chosen by the first byte. A referral goes strictly deeper with in-bailiwick glue alone. Every other outcome holds records inside the zone asked, and the alias count stays inside the bound. An answer to any type but CNAME and ANY holds a record of that type at the end of its chain | done |
| `signature_check` | The DNSSEC check on a reply, at a time from the first four bytes. It never panics. No set passes `per_set` crypto calls, and no resolution passes `calls` or `failures` (`07-dnssec-validation/02-signature-validation.md`) | done |
| `plan_denial` | The planner of NSEC and NSEC3 proofs, with the claim from the first byte and the evidence from a reply. It never panics, names three sets at most, and never passes the hash bound (`07-dnssec-validation/03-denial-of-existence.md`) | done |
| `order_step` | The ACME order machine, fed any list of answers: status, nonce, location, `Retry-After` and body. It never panics, never waits past a minute, asks to serve only a base64url token for a name of the order, and fails every step after it ended (`08-encrypted-transports/06-acme.md`) | done |
| `certificate_read` | The reader of an issued certificate in `acme`: the serial number, the two dates and the Authority Key Identifier. It never panics, a date it reads lies between 1950 and 9999, and a field it reads is a slice of the input (`08-encrypted-transports/06-acme.md`) | done |
| `setting_write` | `config::edit_text`, the edit of one setting of the write path, on a text, a setting and a TOML value or none, with the file chosen by the first byte, modulo 8 with the spare slots read as the last file: `server.toml`, `node.toml`, `blocking.toml`, a `zone.toml` or `clients.toml`. Slot 4 read a `zone.toml` until `clients.toml` joined the list, and now reads `clients.toml`. No input of `regressions/` was in that slot, and the seeds of `clients.toml` are. It never panics. A text it gives reads as TOML. A `Set` reads back the value sent at the setting, and an `Unset` leaves no such key. An array of tables that changes holds one block per entry sent, each key as sent, and a key sent and left out at the default of its rule. Every other value of the file is as it was. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds` (`10-web-console/03-settings-forms.md`) | done |
| `blocking_read` | The whole text of `blocking.toml`, which `PUT /api/blocking` takes from the network, through `config::check_file` and through `config::check_set` with every other file at its default, under a config root of which no step exists. An input that is not UTF-8 is skipped, as the route refuses it before any read. It never panics. A text that the set passes, the file passes. A text that the file passes, the set passes, unless a `[[regex]]` names a group other than `default`, the one group of the default `clients.toml`. A refusal of either names `blocking.toml`. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds` (`10-web-console/05-blocking-and-clients.md`) | done |
| `clients_read` | The whole text of `clients.toml`, which `PUT /api/clients` takes from the network, through `config::check_file` and through `config::check_set` with every other file at its default, under a config root of which no step exists. An input that is not UTF-8 is skipped, as the route refuses it before any read. It never panics. A text that the set passes, the file passes. A text that the file passes, the set passes, unless a `[[group]]` names a source by its id, because the default `blocking.toml` defines none. Then the set refuses it, at `group.<name>.sources` of such a group. A refusal of either names `clients.toml`. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds` (`10-web-console/05-blocking-and-clients.md`) | done |
| `list_import` | The import of a file into `blocking.toml`, which `POST /api/blocking/import` takes from the network, through `config::list_import`: `names_in` or `rules_in`, then `with_names` or `with_rules`. The first byte chooses the list, modulo 3: allow, block or regex. The bytes up to the first `0xFF` are the text of `blocking.toml`, and the rest is the file, any bytes. An input whose text is not UTF-8 is skipped. It never panics. A refusal of one line names a line of the file, and a refusal of the whole file names none and says that the file holds no names or no rules. A list past its bound names a total past the bound. Where the import takes the file, it counts each entry once, as added or held already. Its text differs where it adds something, and means the same TOML where it adds nothing. The same file imported again into its result adds nothing. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds` (`11-console-parity/02-allow-and-block-lists.md`, task 25) | done |
| `pkcs12_read` | `config::pkcs12::open_noting`, the reader of a PKCS #12 file that `tls_pkcs12_file` will name, on the whole file, any bytes, with three passwords: `secret`, the password of most seeds, the empty text, which tries both of its forms, and `another-password`, the password of one seed. Each open says whether its preflight passed and whether its MAC passed (decision 668). A fuzz build bounds each KDF to 16 iterations and a file to 64 iterations in all, so an input costs little. It never panics. A file past 64 KiB is refused as too large, with its size, no other file is refused so, and no such file opens. No refusal holds a password. The preflight passes for all three passwords or for none, and where it fails, all three get the same refusal. An open whose MAC failed is `Refused`, or for the empty text `OverBudget` where the budget allows no second try. An open whose MAC passed opens, or is refused after it with something else. At most one password passes the MAC. A file that opens is refused with a byte more or a byte less. It hands on a key and a chain of at least one certificate, the places of the chain and of the certificates left out are each place from 1 to their count once, and a copy names an earlier place that is not itself a copy. Its seeds are files of OpenSSL with `-iter 8`, and files that the encoder of the tests makes of `openssl3-iter-8.p12` and `openssl3-empty-iter-8.p12`: truncations, a length too long, trailing bytes, a MAC that matches no password, the bare form of the empty password, a file of exactly 64 KiB that opens, and one of a byte more, so libFuzzer can reach the bound. The seeds `bags-*` are the files that the sealer of `pkcs12_inside` makes of its seeds that reach the bags. They come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds`. The replay under `cargo test` runs with the bounds of a server, so the named test of a crash opens it with `open_within(.., Bounds::FUZZ)`, the whole reader, in `src/pkcs12/tests` (`11-console-parity/07-web-service.md`, task 11c) | done |
| `pkcs12_inside` | `config::pkcs12::open_noting` behind a valid MAC. The first byte of an input says how to seal the rest: the password (`secret`, the empty text in each of its two forms, or `another-password`), the digest of the MAC (SHA-256 or SHA-1), and the way. In the first way the rest is the authenticated safe as it stands. In the other three it is the bags of one safe, which the sealer encrypts under PBES2 with AES-256-CBC, under Triple DES of PBES1, or under RC2-40. The sealer (`tests/support/pkcs12_seal.rs`) computes the MAC, with one iteration for each of its KDFs, so a change reaches the decryption, the bags, the keys and the chain. The file holds every rule of `pkcs12_read`. The MAC takes the password of the seal wherever the preflight passes, and only the bare form of the empty text can be refused there, as `OverBudget`. What comes after the MAC does not hang on its digest: the same rest under the other digest opens with the same chain, places, notes and key, or gets the same refusal, where both files are within 64 KiB. A file whose one safe is under RC2 never opens, because RC2 guards no key (rule 8). Where the sealer encrypted the safe, the input holds each certificate of the chain as the whole content of an OCTET STRING. Its seeds are the authenticated safes of the files of OpenSSL with `-iter 8` and of the file of large names (`large-names`), and the bags that the encoder of the tests writes for rules 4b, 6, 8, 9, 10 and 11, in the clear or in a safe that the sealer encrypts. They come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds`. The replay under `cargo test` runs with the bounds of a server, as for `pkcs12_read`, so the named test of a crash makes the file with `seeds::pkcs12_seal::seal` and opens it with `open_within(.., Bounds::FUZZ)` in `src/pkcs12/tests` (`11-console-parity/07-web-service.md`, task 14) | done |
| `settings_body` | `api::routes::settings_payload`, the read of the JSON body of a `PATCH` of settings, on a body with the file and the content type chosen by the first byte: `server.toml`, `node.toml` or a `zone.toml`, and JSON, merge patch JSON, none or `text/plain`. It never panics. A payload holds one `Set` or `Unset` per member of the object, in the order that `serde_json` gives them, sorted by name, at the name sent: an `Unset` for a `null`, and one `Set` of a list of tables of the file for a list of objects. Each value reads as TOML and is the value sent. A problem is 415 for a body not sent as JSON and 400 for one that was, with a detail at most 512 bytes longer than the body. A non-empty object of `null`, strings, booleans, numbers that TOML holds, and lists of those with no `null` and no object, is never refused. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds` (`10-web-console/03-settings-forms.md`) | done |
| `dns_client_reply` | `api::dns_client::convert`, the conversion of the octets of a reply of the DNS client into the answer of the route, on any octets. It never panics. A slice past 65,535 octets and octets that `Message::parse_keeping_classes` refuses are refused with that error. The header part, the joined response code and the counts are those of the octets. Past 4,096 questions and records, past 4,096 options, or past 1 MiB of text as JSON writes it (names, data, zone lines and the texts of the Extended DNS Errors), the reply is too large and holds the header part alone. Otherwise each section holds the records of the reader, with their text. A record has a `zone_line` only where it is of class IN and `zone::addable` takes its type, and then `zone::read_line` reads the line to the same owner in its case, TTL, type and octets of the data. A record of class IN whose type is taken, with no line, has the reason `data`, and its generic line does not read back either. Every other record has the reason `class` or that of `addable`. The options of the OPT record are its Extended DNS Errors that read and every other option, in order. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds` (`11-console-parity/03-dns-client.md`) | done |
| `secret_body` | `api::node_secrets::body::read`, the read of the body of `PUT /api/node/secrets/{name}`, on any bytes. It never panics. It reads a value exactly where the bytes are one JSON object with whitespace alone after it, with one member, `value`, whose value is a string, and then the value is that string. Every other body is the one refusal, which holds nothing of the input. A second reader of `serde_json` that keeps each member, a duplicate too, is the oracle. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds` (`11-console-parity/07-web-service.md`, task 8a) | done |
| `feed_page` | `release_check::body::page` of the binary, the reader of a page of the release feed that the update check runs on each body that answers 200, on any bytes. It never panics. A body that is an array of at most 30 elements, nested at most 32 deep, is never refused, and one that is no array, or holds more elements, or nests deeper, always is. A refusal is the reason `body`, and its message is a kind of failure and numbers, never a byte of the input. The page counts every element, and its releases are those of the first 30 that read: an object with one `tag_name` that passes the grammar, one `draft` and one `prerelease`, both booleans, whatever else it holds. A second reader of `serde_json`, which keeps each member of an object, a duplicate too, is the oracle (`tadoru/src/release_check/body/oracle.rs`). Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p tadoru seeds`. Its fuzz workspace is `tadoru/fuzz/`, not under `crates/`, so `ci.yml` and `scheduled.yml` name it as the crate `tadoru` with a `dir` of `tadoru` (`11-console-parity/09-update-check.md`, tasks 10 and 10a, decision 591) | done |
| `frame_read` | `http3_quic::frames::Reader`, the reader of the heads of frames of HTTP/3 that sees each octet of a stream of the peer before `h3` does, on a request stream or a unidirectional stream that the first byte picks, with each read cut to the second byte. It never panics. No read crosses the end of a frame, each frame but DATA goes on whole, each part of DATA lies inside its frame, and the glue never gathers past 16 octets and 17 KiB. Its breach, where it stops, and its count of empty DATA frames are those of a second reader of the whole stream: HEADERS past 17 KiB, another frame past 16 KiB, every frame of the control stream past 16 KiB, a GOAWAY, CANCEL_PUSH or MAX_PUSH_ID that is not one varint, the type 0x41, and a stream of another type past 16 KiB in its life. Its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p http3-quic seeds` (`11-console-parity/07-web-service.md`, task 18a, ADR-367) | done |
| `head_read` | `http3_quic::head`, the reader of the names of the field section of the first HEADERS frame of a request, which the glue runs before `h3` folds its pseudo-header fields, on any section. It never panics, always reads a whole HEADERS frame to a verdict, and never reads one cut short of its length. The Huffman code of RFC 7541 goes both ways: a string that it takes encodes back to the same octets, and any octets come back from their encoding. Its seeds are written by the writer of field sections of `tests/support/head_read.rs`, with the verdict of each: a GET, a pseudo-header field twice in each form of a name, one after a regular field, `:status`, an undefined one, the dynamic table and a cut line. They come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p http3-quic seeds` (`11-console-parity/07-web-service.md`, task 19, ADR-369) | done |

The targets live with the crate they fuzz: `crates/dns-proto/fuzz/` for the
targets of the wire format, then `crates/pipeline/fuzz/`, `crates/server/fuzz/`, `crates/blocklist/fuzz/`,
`crates/cache/fuzz/`, `crates/outbound/fuzz/`, `crates/zone/fuzz/`, `crates/resolver/fuzz/`, `crates/acme/fuzz/`, `crates/config/fuzz/`, `crates/http3-quic/fuzz/` and `crates/api/fuzz/`. The one target of the binary, `feed_page`, lives in `tadoru/fuzz/`, because the binary has no library, and the target compiles the reader with `#[path]`. The table says
which crate each target reads. Each is its own cargo workspace. They are split because the
crate map forbids `dns-proto` from depending on `pipeline`, and a fuzz crate that
reached across would invert that.

`zone_read` reads a file somebody typed, so its oracle has a hole the byte parsers do not. The target
returns as soon as the reader refuses. A reader that refuses a valid file is a pass, and review found
one such refusal by reading the code rather than by fuzzing. Closing the hole needs a second reader
to disagree with, which is the differential work below. Until then the unit tests carry the cases
where a valid file is at risk, one per rule the reader adds beyond syntax.

`write_within` is the only target that fuzzes a writer rather than a parser, and
it is there because the truncating writer is what the UDP path calls on every
answer (`crates/pipeline/src/lib.rs`). Its rules are invisible in its output, so
the target states them: the message fits, it parses, no record set is written in
part, and what survives is a subsequence of what went in. The writer drops an Extended
DNS Error before a record. The target holds that order, and the TC bit that a
dropped error sets. The limit comes from
the input for the same reason the record type does in `rdata_parse` - the bugs
live at the boundary, where a limit lands one byte inside a record or exactly on
the edge of a set.

Deriving the record type and range from the input, rather than fixing them, is
what makes `rdata_parse` useful: most RDATA bugs live in the interaction between
a declared length and the fields that fill it.

### Corpus and seeds

Two different things, kept apart:

- **Seeds** are curated inputs committed to the repo under
  `fuzz/seeds/<target>/`: a plain name, the root name, a compressed name, a
  pointer chain, a real `dig` query header, and one payload per interesting
  record type. Small, reviewable, meaningful.
- **The corpus** is what libFuzzer grows from those seeds. It is
  machine-specific and large, so `fuzz/.gitignore` excludes `corpus/`,
  `artifacts/`, and `target/`.

**Pass the corpus directory first and the seeds second.** libFuzzer writes newly
discovered inputs into the _first_ directory it is given and treats the rest as
read-only. Naming only the seed directory makes it write there, which quietly
buries the curated seeds under hundreds of hash-named files - it happened here,
and the `message_parse` seed directory had grown to 428 files before it was
noticed.

Run a target against the seeds only, the fast check that they still parse:

```bash
cargo +nightly fuzz run name_parse fuzz/seeds/name_parse -- -runs=0
```

Fuzz for real, growing the corpus while leaving the seeds alone:

```bash
cargo +nightly fuzz run name_parse fuzz/corpus/name_parse fuzz/seeds/name_parse \
  -- -max_total_time=3600
```

### Structure-aware mutation (later, phase 05+)

libFuzzer mutates bytes blindly; most mutations die at the header. When coverage
plateaus, add an `arbitrary`-based target that builds semi-valid messages
structurally so mutations reach RDATA and compression logic. Not needed for the
first pass.

### Differential fuzzing (phase 05+, noted now)

Parse the same input with `dns-proto` and with hickory-proto; flag disagreements
(one accepts, other rejects). Finds spec-interpretation bugs no single-parser
fuzz can. Planned for the resolver phase where correctness stakes rise.

## What calibration found

The question was simple: can this setup fail on demand? Fuzzing had found three
real things by then, all by accident, and an accident is not evidence that the
next bug will be caught.

The answer is yes, in three seconds. Getting there took four planted bugs,
because the first three measured nothing, and what they measured instead is
worth more than the answer.

| Planted in `Name::parse` | Unit tests | Fuzzer | Why |
| ------------------------ | ---------- | ------ | --- |
| `label_end > bound` widened by one | pass | not found in 21.4M runs | inert |
| `segment_end = pos + 1` becomes `pos + 2` | **80 fail** | not run | too loud to measure |
| Label limit 63 raised to 64 | pass | not found in 9.0M runs | unreachable |
| Total name limit 255 raised to 256 | pass | **found in 3 seconds** | reachable and asserted |

**The first was inert.** The bound is checked twice: once when the label's
extent is computed, and again by `pos < bound` at the top of the next loop pass.
Widening one check changes nothing, because the other stops the read. The fuzzer
found nothing because there was nothing to find.

**The third was unreachable.** A length byte above 63 has bit 6 or bit 7 set, so
the label-type mask rejects it as a reserved type before the length check ever
runs. `len > limit::LABEL` is dead code. It is harmless and it documents intent,
but no input reaches it.

Both are the same shape: the parser guards its bounds twice, so a single
off-by-one in one guard is invisible. That is a good property. It also means an
off-by-one is a poor probe for this parser.

**The fourth exposed a real gap in the target, not in the parser.** A name of 256
bytes passed every assertion `name_parse` had. Parse accepted it, writing
produced 256 bytes, and reparsing accepted it again, because the parse and the
reparse run the same relaxed code. A round trip is self-consistent under any
parser, so it cannot see a limit that moved.

The fix was to assert the numbers rather than the behavior:

```rust
assert!(name.wire_len() <= 255, ...);
for label in name.labels() {
    assert!(!label.is_empty() && label.len() <= 63, ...);
}
```

With those two lines the same planted bug fails in three seconds. Without them it
survived 9 million executions. **A round-trip assertion catches a parser that
computes the wrong value, and never catches a parser that accepts the wrong
input.** Any target asserting only a round trip has this hole.

The unit tests have the same hole: all 210 passed with a 256-byte name accepted.

## Workflow entry points

`ci.yml` is the gate (ADR-375). A pull request runs on hosted runners and runs no fuzz, not even a build. A push to
`main` runs on the self-hosted runner. There the job `fuzz-replay` builds the targets of each fuzz workspace, one job per
workspace. Then it runs each input of the seeds and of the regressions of each target once (`-runs=0`). That takes
seconds for each target, and it proves that each target builds and that no past crash came back. The job fails where its
list of targets in `ci.yml` and the targets of the crate differ.

`scheduled.yml` does the searching, on the self-hosted runner, from 03:00 UTC. Each night, the job `smoke-fuzz` runs
each target for a minute, a crate at a time, with the targets of a crate side by side. Each crate job runs at most
half as many fuzzers as the host has cores, and one for each 2.5 GB of free memory. Each night, the job `fuzz-rotation`
takes a seventh of the targets, by their place in its list `ROTATION`. The night is the day of the week on which GitHub
made the run, so a run that starts late takes the same targets. It runs each one for 30 minutes. So each target has its
turn once a week. The corpus of each target stays on the runner, in `~/.cache/tadoru-fuzz-corpus/<target>`. After each
run, libFuzzer merges it, so it keeps only the inputs that add coverage. A run by hand can choose the night and the
minutes. Each job uploads a crash and its logs as an artifact, because a crash you cannot reproduce is not a finding.

`crates/dns-proto/tests/fuzz_schedule.rs` holds the matrix of `ci.yml`, the matrix of `scheduled.yml` and the list
`ROTATION` to every fuzz workspace, `tadoru/fuzz/` too. So a new target or a new fuzz crate needs its name in all three.
The test also runs the plan of the rotation for each night, and checks that each target has one turn a week.

The cost is time to a finding. A crash that only a mutation finds shows up the next morning, not on the push.

## Tasks

- [x] Consolidate the workflow entry points into CI, packaging, extended checks and long fuzzing (ADR-350).
- [x] Run the smoke fuzz as one job per fuzz workspace, and cancel an older run on `main` (the maintainer,
      2026-11-13).

- [x] `cargo fuzz init` with its own workspace; nightly and cargo-fuzz
      installed.
- [x] `name_parse`, `rdata_parse`, and `header_parse` targets, each asserting a
      round trip rather than only absence of crashes.
- [x] Committed seed corpus under `fuzz/seeds/<target>/`.
- [x] First run: 45 seconds per target, about 85 million executions total, no
      crashes.
- [x] `record_parse` target. It paid for itself on its first run: within a
      minute it found that `Record` canonicalized the TTL on write rather than
      on parse, so two records that meant the same thing compared unequal while
      producing identical bytes, and parse-write-parse was not stable. Fixed by
      canonicalizing on the way in. This is the calibration evidence the task
      below asks for, arrived at by accident rather than by design - the
      deliberate check is still worth doing.
- [x] `message_parse` target. The outermost entry point, and the exact call the
      transports will make on bytes off the network. First run: 10.7 million
      executions, no crashes.
- [x] Second finding, in the legacy RFC 3597 types. `rdata_parse` and
      `message_parse` both found it within four minutes: a payload whose layout
      did not parse fell back to the raw bytes, and a pointer among those bytes
      resolved differently once the payload was written on its own. The record
      parsed to one value and reparsed to another. Fixed by refusing such a
      payload instead. Both crash inputs are now regressions. This is the second time
      a target has paid for itself, and the second time by accident rather than
      by the calibration below.
- [x] `write_within` target, the first one aimed at a writer. It was built to
      answer a design question - does the truncating writer ever need a third
      measuring pass - and it gave a wrong answer: 188 million messages in 55 minutes
      with an assertion that fails on a third pass, and none found. A third pass is
      reachable, by a message with enough name suffixes to fill the table of 256 entries,
      which the target did not find (`01-dns-message-format.md`). The assertion is gone. A unit test pins the
      message, and a seed of 751 bytes (4 control bytes and a message of 747)
      reaches the third pass. Where the writer
      refuses a limit, the target now asserts that the header, the question and
      the OPT record without its errors do not fit, because that is what the
      bound of three passes rests on. The target still covers the writer the UDP path
      calls on every answer, which nothing fuzzed before.
- [x] `pipeline` target, in `crates/pipeline/fuzz/`. It paid for itself in
      seconds: a query with nine questions produced a 586 byte answer against a
      budget of 512. The SERVFAIL path wrote its response unbounded, and that
      response echoes the question section, so a client could make this server
      send a datagram larger than it asked for and amplify by the size of the
      questions it sent. The failure now goes through the same budget as any
      other answer, and is dropped when even that does not fit.
- [x] CI (`.github/workflows/`). A push to `main` runs every job of `ci.yml` on
      the self-hosted runner with the `Linux` and `X64` labels, and a pull
      request runs them on hosted runners (ADR-358). The runner needs Rustup and
      the tools that the workflow uses. `ci.yml` runs fmt, clippy and the full
      test suite on a push to `main` and on every pull request, and
      independently a fuzz per target, a minute on a push and 10 seconds on a
      pull request. A minute is not a
      search: it checks the target still builds and that the committed seeds and
      regressions still pass. `nightly-fuzz.yml` does the searching, an hour
      per target each night, with the corpus cached between runs so a night
      starts where the last one stopped. Either way a crash is uploaded as an
      artifact, because a crash you cannot reproduce is not a finding. The
      schedule of `nightly-fuzz.yml` is paused for now, because the free
      minutes of GitHub Actions ran out. It runs by hand from the Actions tab.
      ADR-375 changed this later: a push now replays the seeds once, a pull
      request runs no fuzz, and the smoke fuzz and the long fuzz run at night
      in `scheduled.yml`. `nightly-fuzz.yml` is gone.
- [x] `fuzz/regressions/<target>/` holds every input that ever crashed a
      target, and `tests/regressions.rs` in each crate replays them under
      `cargo test`, in two layers. A named test per input
      states what that input must now do, because a generic round trip stays
      green when a parser starts rejecting everything: a rejected input is
      skipped, not checked. A replay of the whole directory then mirrors what
      the matching fuzz target asserts, so a new crash file joins by being
      copied in, and a directory with no replay fails the suite rather than
      sitting there untested.

      Read at run time from `CARGO_MANIFEST_DIR` rather than through
      `include_bytes!` as the task first said. Copying a file in is then the
      whole job, which matters because the copying happens while somebody is
      busy chasing a bug and a second step is what gets skipped. What
      `include_bytes!` would have given is a build failure when a file is
      deleted; the loader replaces that by failing on a directory it cannot
      read, a file it cannot read, an empty file, and reading nothing at all.
      The named tests cover the deletion case: they name their file.
- [x] Calibration. Done, and it took four attempts to plant a bug worth
      measuring. See "What calibration found" below.
- [x] One-hour clean run on all targets, a phase 01 exit criterion. Run on
      2026-09-06 at commit `2c431b0`, all six in parallel on a ten-core machine,
      one hour each:

      | Target | Executions |
          | -------------- | ---------: |
          | `header_parse` | 1,867,263,215 |
          | `rdata_parse` | 1,651,271,997 |
          | `message_parse` | 569,477,967 |
          | `write_within` | 166,241,444 |
          | `name_parse` | 105,706,766 |
          | `record_parse` | 18,306,807 |

          4.38 billion executions, no crashes, no artifacts. The spread is worth
          reading: `record_parse` and `name_parse` do the most work per input, so
          they run thousands of times slower than `header_parse`, which parses
          twelve bytes. Execution count alone does not say which target searched
          hardest.
- [x] `crates/pipeline/fuzz/Cargo.lock` lags the workspace: `state` now depends
      on `dns-proto`, so each build of the target rewrites the lock. Refresh it in
      a commit of its own. Found by the review of the stream mode of `pipeline`
      (`12-zone-replication/02-axfr.md`).
- [x] The nightly toolchain of a fuzz build warns that `AtomicU64::fetch_update`
      at `crates/pipeline/src/rate.rs:818` is deprecated, in favor of
      `try_update`. Move to it once the toolchain of `rust-toolchain.toml` has
      it. Found by the same review.
- [x] The same warning held for the other 16 calls of `fetch_update` in `cache` (`sketch.rs`,
      `spans.rs`) and `resolver` (`allowance.rs`, `budget.rs`, `client.rs`, `health.rs`). The
      toolchain of `rust-toolchain.toml` has `try_update`, so each moves with the same orderings.

## Testing

This file is the testing. Meta-check: introduce a deliberate off-by-one in the
name parser on a branch and confirm the fuzzer finds it within minutes
(calibrates trust in the setup).

## References

- [cargo-fuzz book](https://rust-fuzz.github.io/book/cargo-fuzz.html)
- [RFC 9267](https://datatracker.ietf.org/doc/html/rfc9267) - DNS parser
  vulnerability catalog
- [Arbitrary crate](https://docs.rs/arbitrary) - structure-aware fuzzing
