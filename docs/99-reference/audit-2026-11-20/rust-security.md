# Tadoru security audit: Rust code (2026-11-20)

Scope: the wire crates (`dns-proto`, `http3-quic`, and the PROXY reader and UDP/TCP paths of `server`). The
list crates (`blocklist`, `blocklist-sources`, `outbound`). The API (`api`: auth, guard, login, socket door).
The resolver (`resolver`: upstream exchange, cacheable). The pipeline (`pipeline`: rate limits, updates). The
backup (`state`), ACME (`acme`: client, responder) and the TLS setup. This was a read-only audit. Nothing was built, run or fuzzed. It is a
sample, not a full proof: about 1M lines cannot be read whole, so the method was grep first, then a careful read
of the parts that carry the most risk.

Overall grade: **A-**. The wire parsers, the auth path and the outbound fetcher are hardened past what most
projects reach. The one material gap is at the policy level, not the parser level: answers from local zones go
to clients outside `allow_recursion` with no rate limit.

## Confirmed findings

### SEC-1 (Major): local-zone answers to outside clients have no rate limit, so the server is a UDP reflector

- `crates/pipeline/src/lib.rs:4353-4375`: `DnsService::limited` returns `None` (no limit) for any client
  outside `recursion_for(transport)`, before `charge_query` runs.
- `docs/05-recursive-resolver/07-rate-limiting.md:320`: "A client outside the access list is not counted. It
  gets REFUSED for every name this server does not hold."
- `manual/configuration.md:784-787`: "A name this server holds a zone for is answered whatever the list says."
- `manual/configuration.md` (zone defaults, around line 1946): `query_from` defaults to `["0.0.0.0/0", "::/0"]`.
- `crates/zone/src/lib.rs:3159`: QTYPE ANY returns every record at the name. RFC 8482 minimal ANY is not used,
  and ANY is not pushed to TCP.
- `edns_answer_payload` defaults to 1232 bytes (up to 4096).

Attack: the server has one zone (for example `home.arpa`, or a public zone that phase 12 serves) and port 53 is
reachable from the internet. This happens on a VPS, with a port forward, or on a secondary. An attacker sends
small UDP queries (about 40-60 bytes) with the victim's address as the source: ANY at a busy name, DNSKEY, or a
signed RRset with DO=1. Each query gets an answer of up to 1232 bytes, and of up to 4096 bytes where an
operator raised the setting. That is about 20x to 30x amplification. The cause is the design rule above:
outside clients are never counted, so nothing caps this. Also, by default, authoritative answers go to the
world. So internal names and addresses in a homelab zone leak to anyone who can reach the port.

Fix:
1. Charge every UDP answer that is not a bare REFUSED to a response-rate table (RRL: per /24 and /56, with
   slip or TC=1). Do this for clients outside `allow_recursion` too. The smallest fix applies
   `rate_udp_queries_per_minute` to such a client for each answer from a zone.
2. Answer ANY over UDP per RFC 8482: one RRset or a synthesized HINFO, or TC=1.
3. Think about a default `query_from` equal to the private ranges of `allow_recursion`. An operator who serves
   a public zone can widen it.
4. Regression test: a client outside `allow_recursion` sends 10x the bar of ANY queries over UDP for a zone
   name. The test asserts that the answers past the bar are dropped or truncated.

### SEC-2 (Minor): backup archives have no keyed integrity, and the KDF settings are weak and not recorded

- `crates/state/src/backup.rs:48-66`: the manifest has an unkeyed `blake3` per entry, and `Encryption` stores
  only `cipher` and `salt`.
- `crates/state/src/backup.rs:620-636`: only `secrets/`, `pki/`, `cluster/` (line 238) and an optional
  `auth.sqlite` are sealed. Configuration generations, zones and the other databases are plaintext.
- `crates/state/src/backup.rs:2874-2884`: `derive` uses `Argon2id` with `Params::DEFAULT` (19 MiB, t=2, p=1).

Attack 1: an attacker who can write to the place that stores backups (a NAS or a cloud bucket) edits a plaintext
entry. One example is a set of forwarders in a generation that point at the attacker's resolver. Another is a
wider `api_trust` or `allow_recursion`. A third, where `auth.sqlite` is not encrypted, is an `auth.sqlite`
with an extra admin. The attacker then recomputes the blake3 values in the manifest. A restore installs the change, and
nothing tells the operator.

Attack 2: a stolen archive can be brute-forced offline. The cost per guess is set for an online login, not for
an offline attack. The parameters are not in the manifest, so they cannot be raised later without breaking
old archives.

Fix: when a passphrase is given, derive a second key (HKDF from the Argon2 output) and MAC the canonical
manifest. The restore checks the MAC before it reads any entry. Write `m`, `t` and `p` into `Encryption`, and
raise the cost for archives (for example 64-256 MiB, t>=3). Regression test: a restore with a valid passphrase
refuses an archive in which one plaintext entry and its blake3 were changed.

### SEC-3 (Minor): a UDP PROXY claim, or a forged UDP source, is the identity for DNS UPDATE, and there is no TSIG

- `crates/server/src/udp.rs:529-561`: a datagram from a `proxy_protocol_from` source sets `client_address` from
  the header.
- `crates/pipeline/src/lib.rs:5768-5785`: `sender = ctx.client_ip()`, which is the claimed address, goes to
  `update::judge`.
- `crates/pipeline/src/update.rs:771`: the only transport checks are `is_http()` and `udp`.
- No TSIG (RFC 8945) exists anywhere in the tree. UPDATE, AXFR and NOTIFY rely on source-address ACLs alone.
- `docs/08-encrypted-transports/07-proxy-protocol.md:409-413` says a forger of the balancer address "can still
  spend the rate limit of a chosen client, or make this server resolve names". That understates the risk.

Attack: this needs an operator who lists a UDP load balancer in `proxy_protocol_from` and has an
`[[update.allow]]` rule with `udp = true`. An attacker forges one datagram from the balancer's address, with a
PROXY v2 header that names the DHCP server. That applies a DNS UPDATE with no reply needed, for example a new
A record under `*.dhcp.home.arpa`. Without a balancer, the same blind update works by forging the DHCP
server's address. That case is documented, but no cryptographic option exists to close it.

Fix: for an UPDATE (and NOTIFY) that arrives as a UDP PROXY claim, judge the peer address, or refuse it. Fix
the sentence in the proxy-protocol doc. Plan TSIG for UPDATE and AXFR.

### SEC-4 (Minor): the login limiter has no cap per account, so distributed guessing is unbounded

- `crates/api/src/auth.rs:734-743`: 10 failures per name per address (or per IPv6 /64), 30 per address and 120
  per /48, in a 60-second window.
- `crates/api/src/auth.rs:816-861`: the design rule says that no key counts one name across addresses.

Attack: one IPv4 address gets 10 guesses a minute at `admin`, which is 14,400 a day. N addresses (a botnet, or
many IPv4 proxies) get 10N a minute. The 12-character minimum and Argon2id slow this down, but nothing on the
server ever stops it or reports it. This is a deliberate choice, made so that no stranger can lock an account
out.

Fix: keep "no lockout", but add a global failure count per account. Past a threshold, it adds a delay that
grows, for example 1-5 s per try. It also logs one line, or exports one metric, for each account under
distributed attack. Long term, think about a second factor for admins on a TCP door.

### SEC-5 (Minor): the first hop of a list URL, and same-host redirects, reach any address

- `crates/blocklist-sources/src/fetch.rs:246-248`: `elsewhere` is false for hop 0 and for any hop on the same
  host and port.
- `crates/blocklist-sources/src/fetch.rs:608-628`: if `elsewhere` is false, the `public()` filter does not run.
- `crates/blocklist-sources/src/fetch.rs:638-649`: the error text names the address and the OS error, and an
  operator reads it.

Attack 1: an Operator, who is not an admin, sets a source URL of `https://127.0.0.1:<port>/` or
`https://10.x.y.z/`. The "did not accept a connection" or TLS error text then works as a port-scan oracle into
the house network.

Attack 2: the operator names a third-party host such as `lists.example.org`. The publisher controls that
name's DNS and can later point it at `10.0.0.1` (DNS rebinding over time). Every refresh then connects inside
the house, and the public rule never runs because the host is the operator's own. Cert checks mean no data
comes back, which is why this is Minor and not Major.

Fix: apply `public()` to every hop by default. Add an explicit opt-in per source (for example
`private = true`) for lists served inside the house. Make the error text coarser for a role below admin.

### SEC-6 (Suggestion): no dependency advisory gate in CI

- `.github/workflows/` (`ci.yml`, `extended-checks.yml`, `nightly-fuzz.yml`, `packaging.yml`, `release.yml`):
  none runs `cargo audit` or `cargo deny`, and the repository has no `deny.toml`.
- The network edge depends on `h3 0.0.8`, which is pre-1.0 (`Cargo.lock`). The code already wraps it with its
  own head checks (`crates/http3-quic/src/head.rs`). The other versions are current: h2 0.4.20, hyper 1.12,
  quinn-proto 0.11.19, rustls 0.23.46, ring 0.17.14, tokio 1.54.1.

Fix: add a `cargo deny check advisories` job, with a schedule as well, because advisories arrive without a
push.

## Suspicions not confirmed

- **S-1. Memory under many slow TCP readers.** `crates/server/src/tcp.rs:79, 86, 859`: 1000 connections, 100
  in flight each, and a response channel bounded at 100. If peers do not read, in theory each connection
  queues about 100 x 64 KiB (about 6.4 GiB in total). The per-address and per-prefix connection caps make this
  hard to reach. I did not find out whether a write timeout drops a peer that stalls.
- **S-2. DNSSEC downgrade paths.** Only spot checks were made: signature window (`resolver/src/signature.rs:436-438`),
  RSA bounds and SHA-1 handling (`resolver/src/crypto.rs:36-61`), and CD/bogus serving
  (`pipeline/src/lib.rs:8826, 10956`). These looked right. The DS-absence and insecure-delegation proofs were
  not read in depth, and they deserve their own review.
- **S-3. Fuzz coverage gaps.** Four parsers read untrusted input and have no target:
  - the TCP length-prefix and pipelining state machine in `crates/server/src/tcp.rs`
  - `named_client`, the X-Forwarded-For reader, in `crates/api/src/guard.rs:214`
  - `Presented::parse`, for the cookie and the bearer token, in `crates/core/src/verifier.rs`
  - `Address::beside`, which resolves the `Location` of a redirect, in `crates/blocklist-sources/src/fetch.rs`.

  All are
  small, safe Rust, so the risk is low. A `pipeline` target exists, but it starts after framing.
- **S-4. Information leak by status code.** `PUT /api/accounts/{account}/password` (`crates/api/src/routes.rs:6428-6435`)
  answers 404 before 403, so a non-admin can test whether an account ID exists. The IDs are random 64-bit
  values, so the impact is negligible.

## Strengths verified

- No `unsafe`. Every `#[allow(clippy::unwrap_used/expect_used/panic)]` that was found sits in `#[cfg(test)]` or
  `#[cfg(any(test, fuzzing))]` code. CI runs clippy with `-D warnings`, so `expect_used` acts as a deny.
- DNS name parsing (`crates/dns-proto/src/name.rs:181-319`): compression pointers must point backward (no
  loops), the jump count has a limit, and label length (63) and name length (255) are checked while parsing.
  Reads use `get()`. RDATA names are bounded to their record.
- PROXY reader (`crates/server/src/proxy.rs:130-332`): reads use `get()`. v1 is held to 107 bytes and v2 to 512.
  The transport must match the carrier. A header is read only from `proxy_protocol_from` peers.
- QPACK head reader (`crates/http3-quic/src/head.rs`): integer decoding is checked (shift cap and
  `checked_add`), strings are bounded by `get`, and padding is checked in Huffman decoding.
- Upstream UDP (`crates/resolver/src/client.rs:1819-1876, 2373`): the socket is connected, so the kernel checks
  the source. Transaction IDs come from a CSPRNG. 0x20 case randomization is on by default. A reply that does
  not match does not end the wait. Ports come from the kernel's ephemeral range or from a random pick of the
  configured pool.
- Cache poisoning (`crates/resolver/src/cacheable.rs`): only the answer section is cached, along the alias chain
  that the reply itself walks. ANY and RRSIG answers are never cached, and neither are truncated answers or
  answers with a failure rcode. The delegation store has bailiwick rules (`resolver/src/delegations.rs:536-554`).
- Auth:
  - Comparisons are constant time (`core/src/secret.rs:114`, `core/src/verifier.rs:116`).
  - Argon2id is used, and an unknown name is hashed against a verifier of the server's own, so timing does not
    tell which names exist (`api/src/routes.rs:4206-4231`). A semaphore bounds how many hashes run at once.
  - Each login makes a new session. The cookie is `HttpOnly; Secure; SameSite=Strict; Path=/api` on TCP doors.
  - Every non-GET request with a session must echo the CSRF header (`api/src/auth.rs:647-665`).
  - If a route has no row in the route table, the guard fails closed (`api/src/guard.rs:760-800`).
  - The socket trusts only the owner uid and root (`api/src/lib.rs:752-771`).
  - The client header is read only from `api_trust` peers, and only its last entry (`api/src/guard.rs:158-221`).
  - The API doors use TLS 1.3 only, with 0-RTT off.
- Configuration paths: source paths are checked lexically and for symbolic links, with bounds on length and depth
  (`config/src/blocking.rs:1784+`).
- Fetcher: HTTPS only, at most 3 redirects, and a cross-host redirect must reach a public address. It connects
  to the address that was checked, so DNS cannot answer differently between check and connect. The size limit
  is on the decoded body, fed in 1 KiB pieces. One deadline covers the whole fetch. Validators are not sent to
  a redirect target. The ACME client is HTTPS only and its answers are bounded.
- Blocklist regexes compile under `size_limit` (`blocklist/src/pattern.rs:804-808`).
- HTTP servers: bounds on header read time, buffer, stream count and header list size (`api/src/tcp.rs:316-322`,
  `server/src/https.rs:706-711`).
- Safe defaults: `allow_recursion` is private ranges only. Zone transfer and UPDATE are deny by default. Updates
  over UDP need an explicit `udp = true`. Updates over DoH are refused. Metrics listen on loopback.
