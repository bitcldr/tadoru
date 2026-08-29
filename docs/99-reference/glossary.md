# Glossary

Common terms and abbreviations used across the docs. Feature files still expand
abbreviations on first use; this is the quick lookup.

| Term | Meaning |
|---|---|
| AA | Authoritative Answer flag in a DNS response header |
| ACME | Automatic Certificate Management Environment ([RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555)), the Let's Encrypt protocol |
| ABP | Adblock Plus: its filter syntax (`\|\|example.com^`) is used by many blocklists |
| ACL | Access Control List |
| AD | Authenticated Data flag: the resolver validated the answer with DNSSEC |
| ANAME | Proprietary record type: CNAME-like flattening allowed at a zone apex |
| ANY | Question-only type 255: "every type you hold for this name". A server may answer minimally instead ([RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482)) |
| AXFR | Full zone transfer ([RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936)), requested with question-only type 252 |
| CD | Checking Disabled flag: client asks the resolver not to validate |
| CNAME | Canonical Name record: an alias to another name |
| DANE | DNS-Based Authentication of Named Entities ([RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698)) |
| DDR | Discovery of Designated Resolvers ([RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462)): how a client finds the encrypted version of its resolver |
| DHCP | Dynamic Host Configuration Protocol ([RFC 2131](https://datatracker.ietf.org/doc/html/rfc2131)) |
| DNSSEC | DNS Security Extensions: cryptographic signing of DNS data |
| DoH | DNS over HTTPS ([RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484)) |
| DoQ | DNS over QUIC ([RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250)) |
| DoT | DNS over TLS ([RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858)) |
| DORA | The DHCP handshake: Discover, Offer, Request, Acknowledge |
| DS | Delegation Signer record: links a child zone's key into the parent |
| ECS | EDNS Client Subnet ([RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871)) |
| EDNS | Extension Mechanisms for DNS ([RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)) |
| FHS | Filesystem Hierarchy Standard: the Linux convention that config goes in `/etc` and state in `/var/lib` |
| FQDN | Fully Qualified Domain Name (ends at the root, for example `www.example.com.`) |
| Generation | One durable, validated set of config files activated atomically (ADR-013) |
| Journal | Append-only log of dynamic updates for a zone, checkpointed into the master file |
| IXFR | Incremental zone transfer ([RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995)), requested with question-only type 251 |
| KSK | Key Signing Key: signs the DNSKEY record set |
| MAILA | Obsolete question-only type 254, "mail agent for this domain" (RFC 1035 section 3.2.3). Never used in practice; we reject it as a record type |
| MAILB | Obsolete question-only type 253, "mailbox-related records" (RFC 1035 section 3.2.3). Same treatment as MAILA |
| NSEC/NSEC3 | Records proving a name does not exist (denial of existence) |
| NXDOMAIN | Response code: the queried name does not exist |
| NODATA | The name exists but has no records of the queried type |
| OIDC | OpenID Connect: single sign-on protocol on top of OAuth 2.0 |
| OTLP | OpenTelemetry Protocol: export format for logs, metrics, traces |
| PTR | Pointer record: reverse lookup, IP address to name |
| QCLASS | The class field of a question. A superset of CLASS, adding the query-only value ANY |
| QNAME | The name being queried |
| QPS / QPM | Queries per second / per minute |
| QTYPE | The type field of a question. A superset of record types, adding query-only values that may never appear as a stored record: IXFR 251, AXFR 252, MAILB 253, MAILA 254, ANY 255 (RFC 1035 section 3.2.3) |
| RBAC | Role-Based Access Control |
| RCODE | Response code field in the DNS header (NOERROR, NXDOMAIN, SERVFAIL, ...) |
| RR / RRset | Resource Record / the set of records sharing name, type, and class |
| RRL | Response Rate Limiting: anti-amplification technique for authoritative servers |
| RRSIG | Resource Record Signature: a DNSSEC signature over an RRset |
| SOA | Start of Authority record: zone metadata (serial, refresh, retry, expire) |
| TC | Truncated flag: answer did not fit, retry over TCP |
| TSIG | Transaction Signature: shared-secret authentication ([RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945)) |
| TOTP | Time-based One-Time Password: authenticator-app 2FA |
| TTL | Time To Live: how long a record may be cached, in seconds |
| WAL | Write-Ahead Logging: the SQLite journal mode we use, allowing one writer with concurrent readers |
| WASM | WebAssembly: portable sandboxed bytecode, our plugin format |
| XoT | Zone transfer over TLS ([RFC 9103](https://datatracker.ietf.org/doc/html/rfc9103)) |
| ZSK | Zone Signing Key: signs the zone's data records |
