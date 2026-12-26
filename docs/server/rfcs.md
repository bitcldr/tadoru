# Supported RFCs

This page lists the RFCs (Requests for Comments) that Tadoru implements, with the state of each. Every RFC here is built
in full or in part. An RFC with a state of Partial has parts that are not built yet.

| State   | Means                              |
| ------- | ---------------------------------- |
| Done    | The server follows the whole RFC   |
| Partial | The server follows part of the RFC |

An RFC that is not listed is not built. The list changes as the server grows.

## Core DNS

The message format, the record types, and the transports of the base protocol.

| RFC                                                       | What it defines                                                                                                               | State   |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------- |
| [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) | Defines the concepts of the DNS: names, zones, and how resolvers and servers work together.                                   | Partial |
| [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) | Defines the DNS message format, the record formats, and the master file format.                                               | Partial |
| [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) | Clarifies points of RFC 1034 and RFC 1035, such as record set rules and answer ranking.                                       | Partial |
| [RFC 9499](https://datatracker.ietf.org/doc/html/rfc9499) | Defines the terms of the DNS. The server uses two of them for glue: in-domain and sibling domain.                             | Partial |
| [RFC 3596](https://datatracker.ietf.org/doc/html/rfc3596) | Adds the AAAA record, which holds an IPv6 address.                                                                            | Partial |
| [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782) | Defines the SRV record, which names the host and port of a service.                                                           | Partial |
| [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) | Says how a server handles record types it does not know, by keeping the data as it is.                                        | Partial |
| [RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343) | Says that DNS names match without regard to letter case, and that servers keep the case they receive.                         | Partial |
| [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) | Defines the arithmetic on zone serial numbers that wraps around.                                                              | Partial |
| [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) | Requires DNS over TCP, with a length prefix and connection reuse.                                                             | Done    |
| [RFC 9715](https://datatracker.ietf.org/doc/html/rfc9715) | Gives advice on UDP message sizes that avoid IP fragmentation.                                                                | Partial |
| [RFC 4697](https://datatracker.ietf.org/doc/html/rfc4697) | Describes misbehavior of other DNS servers that a resolver must expect.                                                       | Partial |
| [RFC 5358](https://datatracker.ietf.org/doc/html/rfc5358) | Says to answer recursive queries only for the clients that you serve, so that an outsider cannot use the server in an attack. | Partial |
| [RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482) | Says a server can answer a query of type ANY with one record set, so a small query cannot get a large answer.                 | Partial |

## EDNS

Extensions to the message format.

| RFC                                                       | What it defines                                                                                  | State   |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ------- |
| [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) | Defines EDNS(0), which adds options and a larger UDP size to a message.                          | Done    |
| [RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830) | Defines the padding option, which hides the length of an encrypted query.                        | Partial |
| [RFC 8467](https://datatracker.ietf.org/doc/html/rfc8467) | Gives the policies for how much padding a query or an answer carries.                            | Partial |
| [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) | Defines the client subnet option, which passes part of the client address to an upstream server. | Partial |
| [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) | Defines extended DNS errors, which give the reason behind a failure code.                        | Partial |

## Resolution and cache

How the server asks upstream servers and keeps the answers.

| RFC                                                       | What it defines                                                                                   | State   |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ------- |
| [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) | Defines how a server caches the answer that a name or a record type does not exist.               | Partial |
| [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) | Lists measures against forged answers, such as random source ports and random query identifiers.  | Partial |
| [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) | Says that a name with nothing under it makes every name below it NXDOMAIN too.                    | Partial |
| [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) | Allows a cache to serve an expired answer when the upstream servers do not answer.                | Done    |
| [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) | Says that a resolver caches a failed resolution for a short time.                                 | Partial |
| [RFC 9156](https://datatracker.ietf.org/doc/html/rfc9156) | Defines QNAME minimisation, which sends an upstream server only the part of a name that it needs. | Partial |
| [RFC 7816](https://datatracker.ietf.org/doc/html/rfc7816) | The first definition of QNAME minimisation, replaced by RFC 9156.                                 | Partial |
| [RFC 9609](https://datatracker.ietf.org/doc/html/rfc9609) | Says how a resolver starts with a priming query for the root name servers.                        | Done    |
| [RFC 8109](https://datatracker.ietf.org/doc/html/rfc8109) | The first definition of priming queries, replaced by RFC 9609.                                    | Partial |
| [RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471) | Sets rules for glue records in a referral, which the server reads and the zones send.             | Done    |
| [RFC 8806](https://datatracker.ietf.org/doc/html/rfc8806) | Says how a resolver keeps its own copy of the root zone and reads it in place of the root servers. A local root takes the copy by zone transfer, proves it with ZONEMD and DNSSEC, follows the timers of its SOA, and asks the root servers at once where the copy is not good. | Done    |

## DNSSEC

Signed answers, and how the server checks them.

| RFC                                                       | What it defines                                                                   | State   |
| --------------------------------------------------------- | --------------------------------------------------------------------------------- | ------- |
| [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033) | Introduces DNSSEC and the security services that it gives.                        | Partial |
| [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) | Defines the DNSSEC records: DNSKEY, RRSIG, NSEC and DS.                           | Partial |
| [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) | Defines how a resolver and a server use the DNSSEC records and check an answer.   | Partial |
| [RFC 3225](https://datatracker.ietf.org/doc/html/rfc3225) | Defines the DO bit, with which a client asks for DNSSEC records.                  | Done    |
| [RFC 3110](https://datatracker.ietf.org/doc/html/rfc3110) | Defines RSA with SHA-1 signatures in DNSSEC.                                      | Partial |
| [RFC 4509](https://datatracker.ietf.org/doc/html/rfc4509) | Adds SHA-256 as a digest in DS records.                                           | Partial |
| [RFC 5702](https://datatracker.ietf.org/doc/html/rfc5702) | Adds RSA signatures with SHA-2.                                                   | Partial |
| [RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605) | Adds ECDSA signatures.                                                            | Partial |
| [RFC 8080](https://datatracker.ietf.org/doc/html/rfc8080) | Adds EdDSA signatures.                                                            | Partial |
| [RFC 9905](https://datatracker.ietf.org/doc/html/rfc9905) | Deprecates SHA-1 in DNSSEC signatures.                                            | Done    |
| [RFC 9904](https://datatracker.ietf.org/doc/html/rfc9904) | Sets the process that keeps the list of DNSSEC algorithms current.                | Partial |
| [RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155) | Defines NSEC3, which proves that a name does not exist without a list of names.   | Partial |
| [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276) | Gives guidance on the parameters of NSEC3.                                        | Partial |
| [RFC 7129](https://datatracker.ietf.org/doc/html/rfc7129) | Explains how DNSSEC proves that a name or a type does not exist.                  | Done    |
| [RFC 9077](https://datatracker.ietf.org/doc/html/rfc9077) | Sets the TTL rules of NSEC and NSEC3 records and their use from the cache.        | Partial |
| [RFC 8198](https://datatracker.ietf.org/doc/html/rfc8198) | Allows a resolver to answer from cached NSEC records without a new query.         | Done    |
| [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) | Clarifies and corrects points of the DNSSEC specifications.                       | Partial |
| [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011) | Defines how a resolver keeps a trust anchor current as the zone changes its keys. | Partial |
| [RFC 9718](https://datatracker.ietf.org/doc/html/rfc9718) | Says how the trust anchors of the root zone are published.                        | Partial |
| [RFC 7646](https://datatracker.ietf.org/doc/html/rfc7646) | Defines negative trust anchors, which switch off validation for a broken zone.    | Partial |

## Encrypted transports

DNS over an encrypted connection.

| RFC                                                       | What it defines                                                                       | State   |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------- | ------- |
| [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) | Defines DNS over TLS (DoT), on port 853.                                              | Done    |
| [RFC 8310](https://datatracker.ietf.org/doc/html/rfc8310) | Gives the profiles that say how strict a client is with the identity of a DoT server. | Partial |
| [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) | Defines DNS over HTTPS (DoH), which carries a DNS message in an HTTP request.         | Done    |
| [RFC 9103](https://datatracker.ietf.org/doc/html/rfc9103) | Defines the transfer of a zone over TLS (XoT): AXFR and IXFR on port 853 with ALPN `xfr`. The server sends and takes zones over TLS, and over QUIC with the same rules. Not yet checked against another implementation of XoT or of the transfer over DoQ. | Partial |
| [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) | Defines DNS over QUIC (DoQ), which carries DNS over a QUIC connection.                | Partial |
| [RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000) | Defines QUIC, the encrypted transport that runs over UDP.                             | Partial |
| [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001) | Defines how QUIC uses TLS.                                                            | Partial |
| [RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114) | Defines HTTP/3, which is HTTP over QUIC.                                              | Partial |
| [RFC 9204](https://datatracker.ietf.org/doc/html/rfc9204) | Defines QPACK, the header compression of HTTP/3.                                      | Partial |
| [RFC 9113](https://datatracker.ietf.org/doc/html/rfc9113) | Defines HTTP/2.                                                                       | Partial |
| [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) | Defines HTTP caching.                                                                 | Partial |
| [RFC 7838](https://datatracker.ietf.org/doc/html/rfc7838) | Defines Alt-Svc, with which a server names another place to reach it.                 | Partial |
| [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301) | Defines ALPN, with which a TLS client and server choose the protocol.                 | Partial |
| [RFC 5077](https://datatracker.ietf.org/doc/html/rfc5077) | Defines TLS session resumption without state on the server.                           | Partial |
| [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325) | Gives recommendations for the safe use of TLS.                                        | Partial |
| [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) | Defines ACME, with which a server orders and renews a certificate from an authority. The server answers the `http-01` and `dns-01` challenges, and orders wildcard names through `dns-01`. | Partial |
| [RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) | Defines the Base16, Base32 and Base64 encodings.                                      | Partial |

## Local zones and special names

Names that need special handling, and zones that the server holds.

| RFC                                                       | What it defines                                                          | State   |
| --------------------------------------------------------- | ------------------------------------------------------------------------ | ------- |
| [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) | Defines how a wildcard record matches names.                             | Partial |
| [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) | Defines the DNAME record, which redirects a whole subtree of names.      | Partial |
| [RFC 1183](https://datatracker.ietf.org/doc/html/rfc1183) | Defines several record types. The server holds one of them, RP, which names the person responsible. | Partial |
| [RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123) | Defines the APL record, a list of networks.                               | Done    |
| [RFC 3403](https://datatracker.ietf.org/doc/html/rfc3403) | Defines the NAPTR record, a rule that rewrites a string into a name or a URI. | Done    |
| [RFC 8659](https://datatracker.ietf.org/doc/html/rfc8659) | Defines the CAA record, the certificate authorities that may issue for a name. | Done    |
| [RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698) | Defines the TLSA record, the certificate or key of a TLS server. The server holds and serves it, and does not check it. | Partial |
| [RFC 7218](https://datatracker.ietf.org/doc/html/rfc7218) | Gives names to the numbers of a TLSA record, such as `DANE-EE`.          | Done    |
| [RFC 4255](https://datatracker.ietf.org/doc/html/rfc4255) | Defines the SSHFP record, the fingerprint of the key of an SSH server. The server holds and serves it, and does not check it. | Partial |
| [RFC 6594](https://datatracker.ietf.org/doc/html/rfc6594) | Adds the SHA-256 fingerprint and the ECDSA key to SSHFP. The server holds both, and the choice of a fingerprint is the job of the SSH client. | Partial |
| [RFC 7479](https://datatracker.ietf.org/doc/html/rfc7479) | Adds the Ed25519 key to SSHFP.                                           | Done    |
| [RFC 8709](https://datatracker.ietf.org/doc/html/rfc8709) | Defines the Ed25519 and Ed448 keys of SSH. The server holds an SSHFP record of either key, and the key formats are the job of SSH. | Partial |
| [RFC 7553](https://datatracker.ietf.org/doc/html/rfc7553) | Defines the URI record, a URI where a service runs.                      | Done    |
| [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460) | Defines the SVCB and HTTPS records, where and how to reach a service. The server holds and serves them, with the records of a target that the same zone holds where the answer has room for them. The resolver does not add the records of a target to an answer it resolves, and no zone is signed yet, so an answer carries no signatures for those records. | Partial |
| [RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136) | Defines the update, a DNS message that adds or removes records of a zone. The server follows it for a primary zone, with a rule by address or by TSIG (transaction signature) key. It does not forward an update to a primary. | Partial |
| [RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945) | Defines TSIG, a signature of a DNS message by a key that two servers share. The server signs and checks zone transfers and NOTIFY, checks updates, signs the answer of each request that a key of it signs, and takes the nine algorithms of the RFC: `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha384` and `hmac-sha512` of [RFC 4635](https://datatracker.ietf.org/doc/html/rfc4635), `hmac-sha1` cut to 96 bits, and `hmac-sha256`, `hmac-sha384` and `hmac-sha512` cut to half their output. A server that forwards an update with its signature is not in this build, so the part of the RFC on it does not apply. [TSIG keys](tsig.md) says how. | Done    |
| [RFC 3007](https://datatracker.ietf.org/doc/html/rfc3007) | Defines the update that a key signs. The server takes such an update where a rule with `key` allows it. It does not forward an update to a primary. | Partial |
| [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936) | Defines AXFR, the transfer of a whole zone to a secondary server. The server sends its zones to the clients that a rule names, over plain TCP, DNS over TLS or DNS over QUIC. A secondary zone takes the whole zone from its primaries. | Done    |
| [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995) | Defines IXFR, the transfer of the changes of a zone since a serial. The server sends the changes since the serial of the client where it kept them since its start, and the whole zone where it did not. Over UDP it answers with its SOA record alone, or with the TC bit and no record for a while after `tadoru zone witness reset`, `accept` or `raise`, or a new TSIG key of a secondary that moved its witness back, so the client asks over TCP and gets the whole zone. A secondary zone asks its primaries for the changes since the serial of its copy, and applies them. | Done |
| [RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996) | Defines NOTIFY, which tells a secondary server that a zone changed. The server notifies the addresses of a list of each primary zone, over UDP, at each change of its serial and at each start. A secondary zone takes a NOTIFY from its primaries and from the senders of its `notify_from`, and checks the serial at once. A secondary zone also sends a NOTIFY on to the list of its own `notify`, after each copy that moves its serial. | Done |
| [RFC 8976](https://datatracker.ietf.org/doc/html/rfc8976) | Defines ZONEMD, a digest of a whole zone that its publisher puts at the apex. A secondary zone checks each copy that a transfer brings against it, as its setting `zonemd` says, and does not load a copy that fails. It also checks each saved copy at a start. The local root also checks the signatures over the record with DNSSEC. A secondary zone runs that check with the keys that its parent names, for each copy where `zonemd` is `require`, and for a signed copy where it is `verify`. Under `verify`, a copy with no signatures loads with no question to the parent. The server makes no ZONEMD of its own. | Done |
| [RFC 7314](https://datatracker.ietf.org/doc/html/rfc7314) | Defines EDNS EXPIRE, which tells a secondary how long the copy of its source can serve. A secondary zone asks for it in each check and each transfer, and sets the deadline of its copy from it, with the EXPIRE field of the SOA as the upper bound. An answer of a zone with the AA bit set gives it where the query asks: a primary gives the EXPIRE field of its SOA, and a secondary the time that its copy has left. | Partial |
| [RFC 9432](https://datatracker.ietf.org/doc/html/rfc9432) | Defines catalog zones, a zone that lists other zones for the secondaries that read it. The server makes catalog zones of its own zones for its secondaries, and reads the catalog of a primary as a secondary catalog zone, which makes a member zone for each zone that it lists. Both sides take `coo`, the move of a member to another catalog, and the reset of a member that gets a new label. Both sides are tested against BIND. TSIG for the transfer of a catalog and a signed catalog are not built yet. | Partial |
| [RFC 4701](https://datatracker.ietf.org/doc/html/rfc4701) | Defines the DHCID record, which a DHCP server keeps beside a name it set. The server holds and serves the record, and does not read inside it. | Partial |
| [RFC 4703](https://datatracker.ietf.org/doc/html/rfc4703) | Says how DHCP clients that want one name settle the conflict, with the DHCID record. The DHCP server does this work. This server takes the updates it sends, and does not decide the conflict. | Partial |
| [RFC 7505](https://datatracker.ietf.org/doc/html/rfc7505) | Defines the null MX, which says that a name takes no mail.               | Done    |
| [RFC 1912](https://datatracker.ietf.org/doc/html/rfc1912) | Gives advice on the values of a zone. The server takes the times of its SOA defaults from it. | Partial |
| [RFC 2142](https://datatracker.ietf.org/doc/html/rfc2142) | Names the mailboxes of common roles. The server takes `hostmaster`, the mailbox for DNS, as the default of `responsible`. | Partial |
| [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) | Lists the zones that a server answers itself for private address ranges. | Partial |
| [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) | Defines special-use domain names and how software treats them.           | Partial |
| [RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762) | Defines multicast DNS, which owns the `local` name.                      | Partial |
| [RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686) | Reserves the `onion` name.                                               | Partial |
| [RFC 7793](https://datatracker.ietf.org/doc/html/rfc7793) | Adds the 100.64.0.0/10 range to the locally served zones.                | Partial |
| [RFC 8375](https://datatracker.ietf.org/doc/html/rfc8375) | Reserves `home.arpa.` for the home network.                              | Partial |
| [RFC 6052](https://datatracker.ietf.org/doc/html/rfc6052) | Defines the IPv6 addresses that translate IPv4 addresses.                | Partial |
| [RFC 8215](https://datatracker.ietf.org/doc/html/rfc8215) | Reserves a local-use prefix for IPv4 and IPv6 translation.               | Partial |
| [RFC 6724](https://datatracker.ietf.org/doc/html/rfc6724) | Defines how a client picks among several addresses.                      | Partial |
| [RFC 6890](https://datatracker.ietf.org/doc/html/rfc6890) | Lists the special-purpose IP address ranges.                             | Partial |

## Drafts

These are Internet-Drafts, which are works in progress and not RFCs.

| Draft                                                                                              | What it defines                                                                                 | State   |
| -------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ------- |
| [draft-vixie-dnsext-dns0x20](https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00)  | Randomizes the letter case of a query name to make a forged answer harder. The draft expired.   | Done    |
| [draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta) | Tells a client with an extended DNS error that a negative trust anchor switched validation off. | Partial |
