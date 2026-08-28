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
3. `03-lease-engine.md` - DORA state machine, lease durability, clock-change safety,
   conflict detection, ping-check before offer (+ timeout/retries), offer delay.
4. `04-scopes.md` - ranges, exclusions, reserved leases, reserved-only mode, block
   locally-administered MAC addresses (defeats phone MAC randomization),
   ignore-client-identifier (audit of the reference server).
5. `05-options.md` - router, DNS, domain search (RFC 3397), static routes (RFC 3442),
   NTP/WINS/TFTP (RFC 5859), CAPWAP (RFC 5417), vendor info, generic options.
6. `06-dns-integration.md` - client FQDN option (RFC 4702), auto A/PTR registration
   through the command write path, overwrite policy, TTL, DHCID-style ownership rules
   to prevent name hijacking.

## Key design notes

- `dhcpd` never depends on `zone`; DNS registration requests go through the
  application coordinator (architecture doc).
- Lease writes use their own store path, never redb's config writer.
