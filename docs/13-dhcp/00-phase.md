# Phase 13: DHCP Server

## Goal

Ariadne hands out IPv4 addresses for multiple networks and registers client names in
DNS automatically - the main payoff of running DNS and DHCP together.

## Exit criteria

- Router DHCP turned off; Ariadne serves leases on the LAN.
- A new device appears as `hostname.lan` (A and PTR) within seconds of its lease.
- Leases survive restart (durable lease store, own write path).
- Reserved leases, exclusions, and multiple scopes work.
- Documented clearly: DHCP is not highly available until lease replication exists
  (review finding).

## Features

1. `01-dhcp-wire-format.md` - `dhcp-proto`: BOOTP framing, options (RFC 2131/2132),
   long options (RFC 3396). Fuzz targets like dns-proto.
2. `02-raw-sockets.md` - broadcast handling: raw socket differences across Linux,
   macOS, and Docker (host networking required); this is the platform-risk file.
3. `03-lease-engine.md` - DORA state machine backed by `leases.sqlite`: persist the
   offer reservation **before** sending the OFFER and the lease **before** sending the
   ACK, inside transactions, with uniqueness constraints on (scope, address) and on
   client identity. That is what prevents a double allocation after a crash (external
   review). WAL mode with `synchronous=FULL`. Also: clock-change safety, conflict
   detection, ping-check before offer (with timeout and retries), offer delay.
4. `04-scopes.md` - ranges, exclusions, reserved leases, reserved-only mode, block
   locally-administered MAC addresses (defeats phone MAC randomization),
   ignore-client-identifier (audit of the reference server).
5. `05-options.md` - router, DNS, domain search (RFC 3397), static routes (RFC 3442),
   NTP/WINS/TFTP (RFC 5859), CAPWAP (RFC 5417), vendor info, generic options.
6. `06-dns-integration.md` - client FQDN option (RFC 4702), auto A/PTR registration,
   overwrite policy, TTL, DHCID-style ownership rules to prevent name hijacking.
   Registration uses a **transactional outbox** in `leases.sqlite`: the lease and the
   idempotent registration request commit together, the ACK goes out, then the DNS
   command is retried until it applies (external review). No cross-store transaction
   is needed or attempted.
7. `07-client-identity.md` - MAC address and lease data feed the asserted-identity
   field of the client model from phase 04 (ADR-015), so groups can select devices by
   MAC. A DHCP scope change must explicitly reject or grandfather conflicting leases.

## Key design notes

- `dhcpd` never depends on `zone`; DNS registration requests go through the
  application coordinator (architecture doc).
- Scope *definitions* are configuration (`dhcp.toml`); leases are state
  (`leases.sqlite`). The two never mix (ADR-012).
