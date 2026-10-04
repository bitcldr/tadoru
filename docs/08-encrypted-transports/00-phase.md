# Phase 08: Encrypted Transports and ACME

Milestone: [08 Encrypted transports and ACME](https://github.com/bitcldr/tadoru/milestone/8). Its checklist is tracked in [#137](https://github.com/bitcldr/tadoru/issues/137).

## Goal

Tadoru serves and consumes encrypted DNS: DoT (DNS over TLS), DoH (DNS over HTTPS),
DoQ (DNS over QUIC), with certificates managed automatically.

## Order inside the phase (review finding)

Stable first: DoT and DoH over HTTP/1.1 and HTTP/2. Then DoQ and DoH over HTTP/3
(both ride quinn). PROXY protocol last.

## Exit criteria

- [ ] A phone uses Tadoru DoH/DoT as private DNS from outside the LAN (waits on the live check,
      which needs a public host name and a phone).
- [x] Forwarders work over Tls/Https/Quic protocols upstream. The live check of
      `04-encrypted-forwarders.md` asked the four large services over each protocol.
- [ ] Certificates issue and renew automatically via ACME HTTP-01 or TLS-ALPN-01.
- [ ] PROXY protocol v1/v2 works for UDP and TCP behind a load balancer.

## Features

1. `01-dot.md` - RFC 7858, rustls server, out-of-order processing shared with TCP.
2. `02-doh.md` - RFC 8484 over HTTP/1.1 and HTTP/2 (hyper), plain DNS-over-HTTP mode
   behind a reverse proxy with real-IP header, Unix domain socket option.
3. `03-doq.md` - RFC 9250 via quinn; DoH3 via h3. Per-transport tuning: QUIC idle
   timeout, max streams, listen backlog.
4. `04-encrypted-forwarders.md` - client side for Cloudflare/Google/Quad9/AdGuard
   upstreams; connection reuse and session resumption.
5. `05-padding.md` - EDNS Padding (RFC 7830) policy for encrypted transports.
6. `06-acme.md` - RFC 8555 client: HTTP-01 and TLS-ALPN-01 now; DNS-01 self-solve
   arrives with the authoritative engine (phase 09). Key storage and rotation.
7. `07-proxy-protocol.md` - HAProxy PROXY v1/v2 for UDP and TCP, reverse-proxy ACL.
   The client address recovered from the PROXY header feeds the asserted-identity
   field of the client model (ADR-015), so group policies work behind a load balancer.
8. `08-discovery-of-designated-resolvers.md` - answer `resolver.arpa` queries by
   advertising our own DoT/DoH/DoQ endpoints (Discovery of Designated Resolvers, DDR,
   [RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462)). Clients that would
   otherwise silently upgrade to a public resolver stay on ours. This is the correct
   answer to the bypass problem that phase 04 only blocks.

## Key design notes

- Each transport is an adapter in `server` onto the same pipeline; no transport-specific
  logic below the adapter layer.
- DoQ and DoH3 share quinn endpoint configuration.
