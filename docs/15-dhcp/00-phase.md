# Phase 15: DHCP Server

Milestone: [15 DHCP server](https://github.com/bitcldr/tadoru/milestone/13). Its checklist is tracked in [#142](https://github.com/bitcldr/tadoru/issues/142).

## Skipped for now

This phase is deferred. The project stays on DNS, and the work order goes past this
directory to phase 16. Nothing below is cancelled, and nothing below is being built.

So this build ships no `dhcp-proto` crate, no `dhcpd`, no `leases.sqlite` and no raw
sockets. A reader who wants to know what this server does today can stop here.

Three things stay undone while this phase waits, and each one belongs to another phase's
checklist:

- `LeaseStore` and the lease store's schema, which phase 03 lists as an open task in
  `03-config-store-and-api/08-state-stores.md`. The backup list carries a row for
  `leases.sqlite` that stays empty.
- The derived half of the client model, which is a MAC address out of the lease table
  (`04-blocking-and-first-deploy/05-client-identity.md`). A group selects a device by
  address, by subnet or by the listener it reached, and not by its MAC address.
- Lease replication, which `18-ops-polish/00-phase.md` already lists as deferred.

Nothing runs the other way. No DNS phase waits for this one, so skipping it costs
features rather than progress. The one an operator notices is names for the machines in
the house. The router hands those out and knows them, so
`04-blocking-and-first-deploy/12-reverse-forwarding.md` sends the router's suffixes to
the router. That is the answer for as long as this phase waits, rather than a stopgap.

To start this phase, delete this section and read the rest as written.

## Goal

Tadoru hands out IPv4 addresses for multiple networks and registers client names in
DNS automatically - the main payoff of running DNS and DHCP together.

## Exit criteria

- [ ] Router DHCP turned off; Tadoru serves leases on the LAN.
- [ ] A new device appears as `hostname.lan` (A and PTR) within seconds of its lease.
- [ ] Leases survive restart (durable lease store, own write path).
- [ ] Reserved leases, exclusions, and multiple scopes work.
- [ ] Documented clearly: DHCP is not highly available until lease replication exists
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
8. `08-dhcp-api.md` - routes that list the scopes and their leases, and that change a scope, through
   the command write path. The DHCP page of the web console needs them. Issue #351.

## Key design notes

- `dhcpd` never depends on `zone`; DNS registration requests go through the
  application coordinator (architecture doc).
- Scope *definitions* are configuration (`dhcp.toml`); leases are state
  (`leases.sqlite`). The two never mix (ADR-012).
