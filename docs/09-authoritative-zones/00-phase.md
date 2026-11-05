# Phase 09: Authoritative Zone Engine

Milestone: [09 Authoritative zone engine](https://github.com/bitcldr/tadoru/milestone/9). Its checklist is tracked in [#138](https://github.com/bitcldr/tadoru/issues/138).

## Goal

Host real domains. The local-zone-lite core from phase 04 grows into a full
authoritative engine.

## Exit criteria

- [x] Wildcards and DNAME behave per spec, verified against BIND with the same zone data. ANAME
      answers as `03-aname.md` defines it, because BIND has no ANAME to compare with.
- [x] Zone files import and export in RFC 1035 master file format.
- [x] Dynamic updates (RFC 2136) work with security policies.

## Live checks

Two goals of the phase need the real internet, so no test of this repository can hold them. They
are no exit criteria, so they do not hold the end of the phase. The maintainer chose this on
2026-10-19. Both are parked until Tadoru starts to serve the homelab, after phase 09 and the
console of phase 10. Then the maintainer runs them by hand, on a machine with a public address,
and ticks them here. The maintainer chose this on 2026-10-22:

- [x] A real public domain is served by Tadoru with correct SOA/NS/glue (check 1 below).
- [x] ACME DNS-01 self-solve issues a certificate using our own hosted zone (check 2 below).

Both moved to `99-reference/manual-tests.md`, where they stay open until a run passes, and the
phase is done (the maintainer, 2026-11-05). The steps of each check stay below.

The live checks of `01-zone-lookup.md` and `09-acme-dns01.md` point here, and they do not hold
the end of the phase either.

### What both checks need

- A domain that you own, such as `example.net`, at a registrar that lets you set its name servers
  (NS records) and their glue. Glue is the address of a name server, kept in the parent zone.
- One machine that serves the domain, with a public IPv4 address and a public IPv6 address. Both
  checks use this layout: `ns1.example.net` is its IPv4 address, and `ns2.example.net` is its IPv6
  address. Zonemaster reports fewer than two name servers, or two on one address, as errors. Check
  2 needs one machine, because before phase 12 only this server gets the record of a challenge.
- UDP and TCP port 53 open to that machine from the internet: a port forward for IPv4 behind a
  router, and an inbound firewall rule for IPv6.
- A second server at a public address for the subdomain `lab.example.net`. It can be another
  machine with BIND or Tadoru, or a free DNS host such as deSEC or dns.he.net. This server cannot
  be it: a zone of this server below another zone of this server answers itself, with no referral.
- A build of Tadoru on the machine, installed as `manual/install.md` says. The unit of systemd
  gives it the right to bind port 53.

### Check 1: a public domain with its SOA, NS and glue

This check holds the first live check above and the live check of `01-zone-lookup.md`. A resolver on
the internet finds the domain through the parent zone, asks this server, and gets the answers of
its zone. It proves what no local test can prove:

- the NS set and the glue at the registrar agree with the zone;
- the SOA record, which holds the serial, is the same on both name servers;
- a delegated subdomain gives a referral;
- the server answers over UDP, over TCP and with EDNS (RFC 6891), as resolvers expect.

Steps:

1. In `server.toml`, set `query_from` of `[zones]` to the networks of the house. Each other zone
   then stays private once port 53 is open (`manual/zones.md`, "A private zone on a public
   listener").
2. Keep `allow_recursion` at its default of private networks, so the server is no open resolver.
3. In `node.toml`, put each address of the machine on port 53 in `listen`: the IPv4 address that
   the router forwards to, and the IPv6 address of `ns2`. A wildcard address is refused.
4. Write the zone `example.net` as one `records.zone`, with no `$INCLUDE`, because check 2 refuses
   a zone that `$INCLUDE` splits. It holds the SOA, the NS records `ns1` and `ns2`, the A record of
   `ns1`, the AAAA record of `ns2`, and the A and AAAA records of `host`.
5. Delegate `lab` in that file: an NS record at `lab` that names the second server, with its glue
   where the name of that server is inside `lab`.
6. In the `zone.toml` of the zone, write `query_from = ["0.0.0.0/0", "::/0"]`.
7. Set up `lab.example.net` on the second server, with its own SOA and NS records.
8. At the registrar, set the name servers of the domain to `ns1.example.net` and
   `ns2.example.net`, with their addresses as glue.
9. Wait until `dig +trace example.net SOA` shows the new delegation.
10. Run Zonemaster at <https://zonemaster.net> on `example.net`. It must report no error. The two
    addresses on one machine give warnings, which are no errors.
11. Run DNSViz at <https://dnsviz.net> on `example.net` and on `lab.example.net`. Neither may
    report an error. A zone with no DNSSEC gets a note that it is insecure, which is no error.
12. From another network, run `dig @ns1.example.net www.lab.example.net A +norecurse`. The answer
    must be a referral: no AA bit, the NS set of `lab` in the authority section, and its glue
    where it has any. The AA bit marks an authoritative answer.

If all of it passes, tick the first live check above and the live check of `01-zone-lookup.md`.

### Check 2: a certificate through DNS-01 from our own zone

This check holds the second live check above and the live check of `09-acme-dns01.md`. An authority of
ACME (RFC 8555) proves that we control a name by a TXT record in a zone that this server serves to
the internet. It proves the whole path with a real authority:

- the server writes the TXT record at `_acme-challenge` and waits until both name servers answer it;
- the authority asks for the record from several places on the internet;
- the certificate comes back, and the server removes the record.

An authority issues a wildcard name only through DNS-01, so the check asks for one too. The staging
directory of Let's Encrypt has wide rate limits. Its certificates are not trusted by browsers,
which is expected here.

Steps:

1. Pass check 1 first. The authority finds the zone through the same delegation.
2. Open TCP port 853 to the machine, as for port 53, or plan to run step 7 from another network.
3. Follow the log with `journalctl -u tadoru -f`.
4. If the router drops a query from inside to its own public address (a router with no NAT
   loopback), put that address in `acme_dns01_skip` of `node.toml`.
5. In `node.toml`, set these values. Name no certificate files, because `acme_names` refuses
   `tls_certificate_file`. Put both addresses of the machine in `tls_listen`, because `host` has both:

   ```toml
   tls_listen = ["192.0.2.10:853", "[2001:db8::10]:853"]
   acme_names = ["host.example.net", "*.example.net"]
   acme_challenge = "dns-01"
   acme_directory = "letsencrypt-staging"
   acme_terms_agreed = true
   ```

6. Save the file, and restart nothing. The server takes the edit as a revision and orders at once.
   Wait until the log says `an ACME certificate serves`, with `directory=letsencrypt-staging`. A
   failed order logs a warning, and `tadoru health` then says `renewal_failing`, with the problem.
   A failed order waits one hour before it tries again, and longer after each failure. A restart
   tries at once.
7. Read the certificate on port 853. It must hold both names, and its issuer must be a staging
   authority of Let's Encrypt:

   ```bash
   openssl s_client -connect host.example.net:853 -servername host.example.net </dev/null \
     | openssl x509 -noout -issuer -ext subjectAltName
   ```

8. Make sure that both records of the challenges are gone. Each of these must answer with no TXT
   record:

   ```bash
   dig @ns1.example.net _acme-challenge.host.example.net TXT +norecurse
   dig @ns1.example.net _acme-challenge.example.net TXT +norecurse
   ```

9. Make sure that `pki/acme/challenges.toml` in the state root lists no `[[challenge]]`. If one
   stays, its removal tries again every 10 minutes, so wait for it before you call the check failed.

If all of it passes, tick the second live check above and the live check of `09-acme-dns01.md`. Set
`acme_directory` back to `"letsencrypt"` for a trusted certificate.

## Features

1. `01-zone-lookup.md` - the RFC 1034 section 4.3.2 algorithm: cuts and referrals with glue
   (RFC 9471), DS at a cut, DNAME (RFC 6672), wildcards across a cut, and the additional section.
   The exact match, the CNAME, NXDOMAIN against NODATA and the wildcard landed in phase 04
   (ADR-056). The limits of a zone grow for a public domain. A cut answers a referral to a client
   that asks for no recursion, and a client that has recursion gets the answer (ADR-067).
2. `02-record-catalog.md` - MX, SRV, HINFO, RP, NAPTR, APL, CAA, TLSA (with a command that makes the
   record from a PEM certificate), SSHFP, SVCB, HTTPS, URI and DHCID, and the generic form of RFC 3597 for
   any other type. The text form of each type lives in `dns-proto` (ADR-066). DNAME and DS come with
   feature 1.
3. `03-aname.md` - ANAME, the flattening of a name at the apex and below it, with several targets per
   name. A task of its own resolves the targets, and a query reads the last result (ADR-068).
4. `04-zone-files.md` - the full master file grammar: `$ORIGIN`, `$TTL`, `$INCLUDE` with its limits,
   parentheses, comments, escapes and the generic form. These files are the source of truth of a
   primary zone (ADR-012). The checkpoint rewrites only the lines that changed, and an export and an
   import move a zone to and from other servers.
5. `05-dynamic-updates.md` - RFC 2136 through the command write path, with policies by address and
   record aging. Each change is a transaction of the zone's journal, `updates.jnl`, with a checksum.
   An incomplete tail is discarded, never half-applied. The journal is the store of the dynamic
   changes, and a change makes no generation (ADR-070). A policy by address is trust in a network.
   It takes updates over a connection, and over UDP only where a rule says so (ADR-071). TSIG arrives in phase 12, and the
   policies by key name follow it (`12-zone-replication/00-phase.md`).
6. `06-freeze-thaw.md` - `tadoru zone freeze <zone>` writes the journal into the master file and
   stops the dynamic changes. `thaw` checks the edited file, requires the SOA serial to move forward,
   and starts them again. A hand edit of a dynamic zone without a freeze is refused.
7. `07-zone-types.md` - primary and stub zones, a static stub, zones and records turned off, and the
   zone routes of the API. A conditional forwarder is a `[[forward]]`, which now takes encrypted
   destinations (ADR-072). Zone metadata lives in `zones/<zone-id>/zone.toml`, apart from the
   records.
8. `08-zone-defaults.md` - the default lifetime, the SOA of a created zone, the serial schemes
   `increment`, `unixtime` and `date`, and the query list of a zone.
9. `09-acme-dns01.md` - DNS-01 through a zone of this server: the challenge record, the wait for the
   name servers, and wildcard names, with no port 80.
10. `10-dynamic-updates-later.md` - the open tasks of feature 05 that go past the exit criterion:
    the rollback of a dynamic zone, the prune, aging, the ledger rule, the backup and restore of
    journals, and the speed of a large zone. They wait for the features of this phase.

## Key design notes

- The zone engine answers from immutable compiled zones. The config manager compiles them from the
  master file and the journal on each change (crate rule from the architecture doc). The engine
  itself never opens a file.
- Authoritative answers bypass the recursive cache entirely (ADR-004).
- DNSSEC re-signing never rewrites the unsigned source file. Signed output is a generated artifact
  in the state root (ADR-012).
