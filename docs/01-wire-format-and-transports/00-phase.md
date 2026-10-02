# Phase 01: Wire Format and Basic Transports

Milestone: [01 Wire format and basic transports](https://github.com/bitcldr/ariadne/milestone/1). Its checklist is tracked in [#1](https://github.com/bitcldr/ariadne/issues/1).

## Goal

Parse and build DNS messages, and answer them over both UDP (User Datagram Protocol)
and TCP (Transmission Control Protocol). The request pipeline is transport-neutral from
the first line of code.

## Why TCP and EDNS now

External review flagged that a UDP-only start bakes in assumptions that later break
truncation handling, TCP fallback, and large DNSSEC responses. EDNS (Extension
Mechanisms for DNS, RFC 6891) decides the maximum UDP payload size, so it belongs to
the wire format, not to a later feature.

## Exit criteria

- [x] `dig @localhost example.test` returns a valid answer over UDP and over TCP
      (+tcp).
- [x] A response larger than the EDNS payload size is truncated (TC bit) and dig
      retries over TCP successfully. Checked against `dig` 9.10.6; the run is
      recorded in `07-request-pipeline.md`.
- [x] Fuzzing (cargo-fuzz) runs against the parser with no crashes for 1 hour. All
      six targets ran an hour each, in parallel, on 2026-09-06 at commit
      `2c431b0`: 4.38 billion executions, no crashes. The numbers are in
      `08-fuzzing.md`.
- [x] The pipeline crate compiles with no dependency on any transport.

## Features (files in this directory)

1. `01-dns-message-format.md` - header, question, resource records, RFC 1035 section 4.
2. `02-name-compression.md` - pointer compression, loop defenses, decompression limits.
3. `03-core-record-types.md` - A, AAAA, CNAME, NS, SOA, PTR, TXT, MX, SRV; unknown RR
   round-tripping (RFC 3597).
4. `04-edns.md` - OPT pseudo-record, payload size (default 1232), flags, options.
5. `05-udp-transport.md` - listener, SO_REUSEPORT workers, buffer pooling.
6. `06-tcp-transport.md` - length-prefixed framing, timeouts, out-of-order processing
   (RFC 7766 section 7), connection limits.
7. `07-request-pipeline.md` - the transport-neutral DnsService, resource limits,
   response-size budgeting.
8. `08-fuzzing.md` - cargo-fuzz targets, corpus, differential fuzzing plan.
9. `09-observability-skeleton.md` - tracing setup, first metrics.

## Key design notes

- `dns-proto` does no IO and allocates predictably; zero-copy parsing where the borrow
  checker allows it. This is the first big Rust lesson of the project.
- Compression-loop and resource-exhaustion defenses are part of the parser, not an
  afterthought: max name length 255, max labels, max pointer jumps.
- Every message type we do not know must round-trip unchanged (RFC 3597).
