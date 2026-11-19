# Outbound Proxy

Tracked in [#569](https://github.com/bitcldr/tadoru/issues/569).

## What

This feature sends the requests that the server makes for itself through a proxy that the operator
names.

- `outbound_proxy` in `node.toml` names an HTTP proxy, such as `http://192.0.2.10:3128`, or a SOCKS5
  proxy, such as `socks5://127.0.0.1:9050`. Empty, the server connects direct, as today.
- `outbound_proxy_for` names the requests that use it: `blocklists`, `acme`, `updates` and
  `forwarders`. The first three by default, where a proxy is set. The forwarders are opt-in.
- `outbound_proxy_bypass` names the hosts and networks that go direct, such as `lan` or
  `10.0.0.0/8`.
- `outbound_proxy_user` names a user. The node secret `outbound_proxy_password` holds its password,
  through the secret routes of feature 07. So the feature adds four settings and one secret.
- A request that the proxy cannot carry fails. It never goes direct instead.
- Through a SOCKS5 proxy, the proxy resolves the names. So DNS over Tor works: the forwarders go
  through the SOCKS port of Tor, and an encrypted forwarder can be an onion service, such as the
  hidden resolver of Cloudflare.

The requests of this feature are outbound connections of the server for itself. The table "Which
requests" below lists each one, and each one that stays direct.

## Why

The Listening tab of This node waits for this feature. Its row in
`tadoru-console/docs/07-parity/00-phase.md`, "Where each function goes", is "The outbound proxy and
its bypass list, Tor, the hidden resolver". The row "A write of a secret setting: a PKCS #12 or a
proxy password (11.07, 11.08)" of `tadoru-console/docs/99-reference/server-requests.md` names the
password.

An exit criterion of phase 11 says: "The downloads of blocklists, the requests of ACME, the update
check and the encrypted forwarders go through an HTTP or SOCKS5 proxy. A name of the bypass list
goes direct. A request that the proxy cannot carry fails, and does not go direct."

Without it:

- A network that lets out only the traffic of a proxy cannot fetch a list, renew a certificate, or
  reach a forwarder.
- A person who wants the upstream not to see the address of the house cannot send the forwarded
  queries through Tor.
- The resolver of Cloudflare as an onion service is out of reach, because the server never resolves
  the name of a forwarder.

## Spec

- [RFC 1928](https://datatracker.ietf.org/doc/html/rfc1928): SOCKS version 5. The client offers its
  methods, the proxy picks one, and the client sends `CONNECT` with an address. The address can be a
  domain name (type 3), which the proxy resolves.
- [RFC 1929](https://datatracker.ietf.org/doc/html/rfc1929): the user name and password method of
  SOCKS5. Each is 1 to 255 bytes, and each goes in the clear.
- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) section 9.3.6: the `CONNECT` method of
  HTTP opens a tunnel to a host and a port. A 2xx answer opens it, and any other answer refuses it.
  Section 11.7.1 gives `Proxy-Authorization`.
  [RFC 7617](https://datatracker.ietf.org/doc/html/rfc7617) gives the Basic scheme, whose user holds
  no colon, and which goes in the clear.
- [RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686): names under `.onion` are special. A
  resolver must not look them up in the DNS, and only a Tor client reaches them.
- The SOCKS port of Tor takes `CONNECT` with a domain name, and carries TCP alone. It takes no
  `UDP ASSOCIATE`.

## Design

Crates: `core` for the pure types of a route and of a destination. A new crate `outbound` for the
connector. `config` for the settings and their checks. `blocklist-sources`, `acme` and `resolver`
call the connector. `tadoru` for the wiring, and the secret store of feature 07 for the password.

### Which requests (decision 334)

| Request                                                                 | Kind         | Route                         |
| ----------------------------------------------------------------------- | ------------ | ----------------------------- |
| The download of a list, and each hop of a redirect of it                | `blocklists` | The route of the destination of each hop |
| Each request of the ACME client: the directory, a nonce and its retry, a new order, an authorization, a challenge, the finalize, the download of the certificate, and the renewal information | `acme` | The route of the host of each URL |
| The rotation of the account key, `tadoru acme rotate-account-key`, with the server stopped | `acme` | The route of the host of each URL. The command reads `node.toml` and the secret file under the lock of the state root |
| The update check of feature 09                                          | `updates`    | The route of its destination, from its first request |
| A connection to an upstream of `forwarders`, or of the `to` of any `[[forward]]`: DoT, DoH, `tcp://`, and a plain one | `forwarders` | The route of its entry |
| The walk of the recursive mode, and the queries of a stub zone to its servers | none | Direct. Each sends many queries over UDP to the name servers |
| The DS question of a validating `[[forward]]`, which goes to the route above its suffix | none | The route of that question, the parent route. Under `recurse` it goes direct where the parent route is the walk from the root. Under a `[[forward]]` that encloses the suffix, it takes the route of that forward, a proxy included |
| NOTIFY to the secondaries of a zone                                     | none         | Direct, over UDP (`tadoru/src/notify.rs`) |
| The probes of ACME DNS-01, and their discovery of the name servers      | none         | Direct. They ask the authoritative servers over UDP, then TCP after TC |
| The DNS client of feature 03                                            | none         | Direct. A person tests a server, and a test through the proxy tests the proxy |
| The challenges of HTTP-01 and TLS-ALPN-01                               | none         | They come in, to a listener   |

The manual says, beside `outbound_proxy`, which requests stay direct. With `resolution = "recurse"`
and `forwarders` in `outbound_proxy_for`, the proxy covers the lists, ACME, the update check and the
upstreams of each `[[forward]]`. The walk and NOTIFY stay direct. The DS question above a
validating forward takes the parent route: direct where that route is the walk from the root, and
through the proxy where a `[[forward]]` that encloses the suffix goes through it.

### The pure types (decisions 334 and 336)

`tadoru-core` gains the types that `config` checks and that every caller reads, with no IO:

- `ProxyKind` is `Http` or `Socks5`. `Proxy` is a kind, an IP address and a port.
- `Destination` is where one connection goes: `Address(SocketAddr)`, or `Name { host, port }`. The
  host of a name is lowercase, with no final dot. An IPv4-mapped IPv6 address becomes its IPv4 form.
- `Target` is what a request or an entry reaches: its identity, which TLS and HTTP check, and every
  destination of it.
- `Route` is `Direct`, or `Proxy { proxy, user }`. It is a fact of the revision. It holds no
  password and no generation. The pool adds the generation of the password (below).
- `Routes` is the checked settings of the revision: the proxy, the kinds, the bypass list and the
  user. `Routes::select(kind, &target)` is the one selector. It returns one route for the whole
  target. The check of a revision and each connection call the same function on the same target.

What task 3 built, where the list above left a detail open (the module `tadoru_core::route`):

- The kind of a request is `RequestKind`: `Blocklists`, `Acme`, `Updates` or `Forwarders`.
- `Bypass` is one entry of the list. `Routes::new` takes the entries, brings each to its normal form
  again, and refuses one named twice. The limit of 64, an empty `outbound_proxy_for` with a proxy,
  and the bounds of the user stay with the reader of `node.toml` (task 14).
- Each constructor of `Target` keeps at least one destination. "Every destination matches" holds
  for an empty list, so such a target would go direct. The selector also gives the proxy, not
  `Direct`, to a target with no destination. `Target::new` refuses a name destination that is not
  the host of the identity, and a suffix entry tests the identity alone, as step 3 says.
- An IPv4-mapped address takes its IPv4 form. Every other address keeps its scope and flow label,
  so a link-local forwarder or proxy keeps its link.
- The refusal of a split says the way out of its cause: an address of this machine, which always
  stays direct, an identity that is an address, or a name.
- `select` returns `Result<Route, RouteProblem>`: a split target and a direct name under `onion`
  are refused at each connection too, so a connection never goes direct where the check refused.
- The `Debug` forms of `Route` and of `Routes` say whether a user is set, and never print the user,
  because a route travels in the key of a pool and in a refusal (task 6).

**The selector.**

1. A kind outside `outbound_proxy_for`, or an empty proxy, is `Direct`.
2. A target on loopback, `localhost` or a name under it, is `Direct`. That is the one exception that
   no list writes. A forwarder on loopback stays on this machine. A target is on loopback where each
   of its destinations is: an address of loopback, the wildcard address, which as a destination
   means this machine, or the name `localhost` or a name under it. Its identity alone does not
   count, so `tls://localhost (192.0.2.1)` takes the proxy. In step 4 a destination on loopback
   counts as one that matches, so a target with an address on loopback and one elsewhere splits.
   Through the proxy, the address on loopback would reach the machine of the proxy, not this one.
3. A target that matches the bypass list is `Direct`. A target matches where its identity matches a
   suffix entry, or where every destination of it matches an address or subnet entry.
4. A target where some destinations match and some do not, with an identity that does not match, is
   a split route. The check of the revision refuses it, so one target has one route.
5. Every other target takes the proxy.
6. A name under `onion` whose route is `Direct` is refused.

**The bypass list.** An entry is a host suffix, an IP address, or a subnet. Each is normalized as a
destination is: lowercase, no final dot, a subnet with no bit past its prefix, and an IPv4-mapped
IPv6 address in its IPv4 form. A subnet with a bit set past its prefix, such as `10.1.2.3/8`, is
refused, as `IpNet` refuses it everywhere else. Rounded down, it would send more requests direct
than the operator wrote. An IPv4-mapped range, such as `::ffff:10.0.0.0/104`, becomes `10.0.0.0/8`.
An entry named twice after that is refused. A leading dot is refused,
so one form means one thing. A suffix under `onion` is refused, because an onion service has no
direct way.

- A suffix such as `lan` matches the name `lan` and every name under it, by labels: `nas.lan`
  matches, and `plan` does not.
- An address or a subnet matches an address destination in it.
- A name destination is never resolved to test it against a subnet. The lookup is the leak that a
  proxy is there to stop.

**The target of each caller (decision 334).** The binary hands each caller the `Routes` of the
revision, not a route. The caller selects for each connection, on that connection's own target:

- A list: each hop of a fetch is a target of its own, with the host of its URL. So a redirect from a
  host of the bypass list to a host outside it takes the proxy at its hop.
- ACME: each request is a target of its own, with the host of its URL. So a certificate URL on a
  host apart from the directory takes the route of its own host.
- An encrypted forwarder with addresses: one target, its name as the identity and its addresses as
  the destinations. The connection to each address uses the route of the entry, and never selects
  again for one address. So `quic://dns.lan (192.0.2.1)` with `lan` in the bypass list is `Direct`,
  at the check and at each connection.
- An encrypted forwarder of the named form (below): one target, its name, through SOCKS5.
- A plain or `tcp://` forwarder: one target, its address.

### The connector (decisions 334 and 335)

A new crate, `outbound`, holds the connection of every request of this feature:

```rust
/// A stream to `destination`, direct or through the proxy of `route`.
pub async fn connect<Open, Opening>(
    destination: &Destination,
    route: &Route,
    credential: Option<&Credential>,
    open: Open,
    deadline: Instant,
) -> Result<Stream, Refusal>
where
    Open: FnOnce(SocketAddr) -> Opening,
    Opening: Future<Output = std::io::Result<TcpStream>>,
```

- **`connect` never resolves a name.** Through a proxy, a name destination goes to the proxy. A
  `Direct` route takes an address destination alone. A caller that goes direct keeps its own lookup
  and its own filter, such as the rule of a public address of a redirect. It calls `connect` once
  for each address that it checked, as it tries each address today.
- **The socket stays the caller's.** `open` opens the TCP socket to the proxy, or to a direct
  address. `resolver` passes its own connect, which binds the source of `outbound_addresses` and
  avoids `exclude_ports` (`resolver/src/client.rs`). It takes its permit of the socket budget before
  it opens the socket, and holds it for the life of the socket. `blocklist-sources` and `acme` pass
  a plain connect to an address.
- **The proxy itself is reached direct.** `open` goes to the address of the proxy with no route of
  its own, and the selector never runs on it. A forwarder on the same machine as the proxy, on
  another port, takes the proxy like any other target.
- **HTTP `CONNECT` by a reader of our own (decision 483, ADR-352).** The connector writes the
  request `CONNECT host:port` itself, over the socket to the proxy, and reads the head of the answer
  with `outbound::http::read`, which has no IO. Decision 335 chose the client of `hyper` first. The
  plan pass found that hyper cannot hold a strict bound on the head, and that it opens no tunnel on
  a 204 (reviews OC-P-003 and OC-P-004). A 2xx gives the stream, with every byte that the read of
  the head took past it.
- **SOCKS5 by hand.** The protocol is small. `hyper-util` 0.1.20 ships `SocksV5` and `Tunnel` behind
  its feature `client-proxy`, and ADR-346 rejects both (review A346-001). Each drops the bytes of
  the tunnel that its read takes past the reply. `Tunnel` takes only a 200, `with_auth` takes the
  password as a plain `String`, and the local lookup is blocking. The codec has no IO, in its own
  module, with property tests and a fuzz target, `proxy_reply`. The connector reads each reply of
  SOCKS5 to its exact length, which the codec gives from its first bytes. So it never reads a byte
  of the tunnel.
- **A hook of the caller (`09-update-check.md` task 11).** `connect_gated` takes the same arguments
  and a hook, `Fn(&mut dyn FnMut())`, that runs a step under a lock of the caller, or does not run
  it. The open of the socket polls inside the hook on its first poll, in which `open` makes its
  `connect` call, and its later polls run outside it. Each write to the proxy polls inside the
  hook on each of its polls. A step that the hook does not run is refused as `Problem::Stopped`,
  and the bytes of earlier polls can have gone. What the caller writes on the returned `Stream`
  is not gated. `connect` calls `connect_gated`
  with a hook that always runs the step, so `resolver`, `acme` and `blocklist-sources` behave as
  before. The update check passes the gate of its epoch.
- **`Stream`** is the stream that the caller speaks its TLS, HTTP or DNS over: one struct over the
  `TcpStream` of a direct connection or of a tunnel. Through HTTP it holds the bytes of the tunnel
  that came with the head, and gives them first. It implements the traits of IO of `tokio`.
- `outbound` depends on `tokio`, `base64` and `tadoru-core`. `blocklist-sources`,
  `acme` and `resolver` depend on it. `docs/00-project/01-architecture.md` gets its row,
  `manual/crates.md` gets its row, and its `Cargo.toml` gets a `description`.

### The codec of SOCKS5

**The request.** The client writes the method offer, the user and the password, and `CONNECT`. A
domain of a name destination is 1 to 255 bytes. A longer one, such as the host of a URL past 255
bytes, is refused before any write. The refusal says "the name is longer than SOCKS5 carries". A
user or a password past 255 bytes is refused the same way. A host name of `core` stops at 253
bytes (`PeerName::parse`), so a `Destination` never reaches the bound of 255 bytes of the codec.
Only `Address::Domain` with a host of its own reaches it, and the tests do so.

**The replies.** The codec reads three replies, and checks each field before it reads the next:

| Reply                | Its fields, and what the codec refuses                                                    |
| -------------------- | ----------------------------------------------------------------------------------------- |
| The method           | 2 bytes. A version that is not 5, or a method that the client did not offer               |
| The user and password | 2 bytes. A version that is not 1, or a status that is not 0                              |
| The reply of `CONNECT` | 4 bytes, then the address and 2 bytes of port. It refuses a version that is not 5, and a reply code or a reserved byte that is not 0. It refuses a type outside 1, 3 and 4, and a domain of length 0 |

- A reply is at most 262 bytes: 4, a length byte, 255 of a domain, and 2. Each read asks for the
  bytes that the codec names, and no more. The codec allocates nothing past that bound.
- A reply code from 1 to 8 refuses the request with its name of RFC 1928 section 6: "host
  unreachable", "connection refused", and so on. A code from 9 to 255 refuses it with its number in
  hexadecimal. Tor answers an onion service that it cannot reach with a code from `F0` to `F6`, and
  the manual lists them.
- The client reads the bound address of the reply and throws it away.

**The oracle of the tests.** For any input, the codec returns one of three things. It returns a
frame with the exact length that it took, a refusal, or "needs more bytes" with the count it needs.
The property tests hold:

- No input panics.
- Fed one byte at a time, the codec ends in the same result as fed whole.
- A frame followed by more bytes takes only the length of the frame, and leaves the rest.
- The length that it takes is the length of the frame that it read.

A test of each assertion changes the codec in a known way and finds that the assertion fails, so no
assertion can pass in silence.

What task 5 built (the module `outbound::socks`):

- `Request::new(Address, Option<Login>)` checks the domain, the user and the password before it
  gives the bytes of the offer, of the login and of `CONNECT`. The client offers one method. With a
  user, it offers the user and the password. With no user, it offers no authentication. So a proxy
  cannot skip a credential that the operator wrote.
- With a configured user, task 6 refuses a missing or unreadable password before it builds a
  `Request` or writes a byte. It never calls `Request::new` with no `Login` while a user is set
  (review OB-001).
- `read(input, Reply)` gives `Read::Incomplete { more }`, `Read::Complete { length }` or a
  `Problem`, in the shape of the reader of the PROXY header in `server`. It reads the reply of
  `CONNECT` in three steps: VER and REP, then RSV and ATYP, then the address. So a reply code that
  is not 0 refuses after 2 bytes (review OB-P-002). `LONGEST` is 262.
- X'FF' names the offer that the proxy refused: "the proxy does not accept a connection without
  authentication", or "the proxy refused user and password authentication" (review OB-P-003).
- `SocksProblem` was the error enum of the codec, for the request and the replies. Task 6a renames
  it `Problem`, the one error enum of the crate. No variant holds a byte of the user or the
  password, and the `Debug` of `Login` and of `Request` prints neither.
- The oracle tests each property on its own, and a mutant of the reader breaks each one (review
  OB-P-001).
- The rows of the RFC index (review OC-A-001), after task 6a:
  - RFC 1928 stays `partial`. The deviations below stay open: no GSSAPI, no `BIND` and no
    `UDP ASSOCIATE`, and no scope of an IPv6 address on the wire.
  - RFC 1929 is `done`. It is the client side alone, and the client side is whole: the request of
    section 2, the reply and its status, and the end of the connection where the status is not
    0, which `connect` does by its refusal. The server side is not a part of this server.
- The deviations from RFC 1928 (review OB-A-002):
  - No GSSAPI. Section 3 says that a client must support it. The client never offers X'01', and it
    refuses a proxy that chooses it.
  - `CONNECT` alone. The client sends no `BIND` and no `UDP ASSOCIATE`.
  - The wire has no place for the scope of an IPv6 address, so the codec drops it.

What task 7 built (the fuzz target `proxy_reply`):

- `socks::properties::holds` holds the properties of the oracle: no panic, the same end fed whole,
  byte by byte or in the counts that the reader asks for, no ask past the reply, and a length that
  is a reply. The unit tests of `oracle.rs`, the replay of the regressions in
  `tests/regressions.rs` and the fuzz target are its three users.
- The first byte of the input is a choice, taken modulo 4, of the reply to read (`reply_of`). The
  rest is the input, cut at 300 bytes, for the longest reply is 262.
- The property that a reader takes only its own length stays in the unit tests, for it needs the
  length that a generator wrote.
- The seeds and the regressions are written by hand.

What task 6a built (the function `outbound::connect`, plan review OC-P-001 to OC-P-006):

- `connect` has the signature above, with `tokio::time::Instant` as the deadline, the type that
  `resolver` keeps. `Credential` is `Password(Secret)` or `Unreadable`, and `None` means that no
  password is stored.
- `Stream` is one struct over the `TcpStream`, not an enum. Through SOCKS5 no read passes a reply,
  so the stream holds no byte that was read before it. It implements the IO traits of `tokio`.
- `Problem` is the one error enum of the crate: the variants of the codec, and those of the
  connector. `Refusal` gives it the proxy and the destination. It holds the `Proxy`, never the
  `Route`, so it holds no user. Its text is "dns.invalid:853 through the proxy
  socks5://127.0.0.1:9050: the proxy refused the connection: host unreachable", or
  "192.0.2.1:853, direct: ...".
- An error of the socket, from `open` or from a read or a write, keeps its kind and its code of
  the system alone. Its text and its sources can hold anything that the caller wrote, so they drop
  at once (review OC-P-001).
- The order of the checks (review OC-P-005). A deadline that has passed at the call is refused
  first. Then every check that needs no network runs before `open`: a name on a `Direct` route, a
  user with no password or an unreadable one, and the bounds of `Request::new`. So such a refusal
  opens no socket. The clock is checked again just before `open` is called, because the `open` of
  a caller can start its work at the call (review OC-001). Each step of IO checks the clock before
  it and after it, because `tokio` polls a step before its timer, and a step that is ready after
  the deadline is refused.
- Each read of a reply asks the codec for its count and reads at most that. The codec reads the
  bytes after each read, so a reply code that comes before the end of the stream is named. An end
  inside a reply says how many of its bytes came.
- `connect` spawns no task, so a dropped future closes its socket.
- In 6a, an HTTP proxy was refused before `open`. Decision 483 replaced `hyper` with a small
  reader of the head of the reply, of our own: task 6b built the reader with its fuzz target, and
  task 6c the request and the wiring, with ADR-352.

What task 6b built (the module `outbound::http`, decision 483):

- `read(input)` gives `Read::Incomplete`, `Read::Complete { length, status }` or a `Problem`, in
  the shape of `socks::read`. `LONGEST` is 8192: the bound of every head of the answer together,
  the interim ones too. A head that does not end within it is `HeadTooLarge`, even where its empty
  line is in the input past the bound.
- The reader is strict. Each line ends with CR LF. The status line is `HTTP/1.0` or `HTTP/1.1`, a
  space, a code from 100 to 599, and a reason phrase after a space where there is one. A field line
  is a name of token characters, a colon, and a value. A reason phrase and a value hold visible
  characters, spaces, tabs and the bytes from 0x80 to 0xFF, the `obs-text` of RFC 9110 section
  5.5. The obsolete folding, a space before the colon, a bare LF and a bare CR are refused.
- The reader passes over an interim answer, a 1xx other than 101, and reads the next head (RFC 9110
  section 15.2). 101 is final, and the connector refuses it. Every 2xx is a success, 204 too.
- `HeadUnreadable { at }` names the first byte after which no valid head can follow, so an answer
  that is not HTTP is refused at once, and not at the bound. The first digit of a code is 1 to 5,
  so a code outside 100 to 599 is refused at that digit (review OH-001). A rule of a whole line,
  such as the colon of a field line, refuses at the CR that ends the line (review OH-A-001). The
  fuzz target holds that a refusal at a byte is what the bytes up to it give, and that no decision
  changes with a later byte. It found three inputs where a later check came first: a bare LF after
  a broken status line, a byte after a code out of range, and a CR as the first byte, which could
  end an empty status line and so is refused at itself. Each is fixed, and each is a regression of
  the crate.
- The properties are one function, `http::oracle::holds`, under `cfg(test)` and `cfg(fuzzing)`. The
  unit tests, the replay of the regressions and the fuzz target all hold it (review OH-A-005).
- The reader reads no field. The client sends no body, and a 2xx answer to `CONNECT` has no
  content (RFC 9110 section 9.3.6).
- The deviations from RFC 9112 and RFC 9110 (review OH-A-003). Each refuses an answer that a
  lenient client takes, so each fails safe: the request fails, and nothing goes direct.
  - The obsolete folding is refused. RFC 9112 section 5.2 says that a user agent must replace it
    with a space. Only a proxy or a gateway may refuse it. This client refuses it on purpose.
  - `HTTP/1.x` with x past 1 is refused. RFC 9110 section 2.5 says that a client should take it as
    1.1.
  - A code from 600 to 999 is refused. RFC 9110 section 15 says that a client should take such a
    code as a 5xx. This client refuses it on purpose.

What task 6c built (HTTP `CONNECT` in `connect`, ADR-352):

- `http::Request::new(&Destination, Option<http::Login>)` writes the request, in the shape of
  `socks::Request`. The authority of a name is `host:port`. An address is in its IPv4 form where it
  is mapped, an IPv6 address is in brackets, and the scope of an IPv6 address is dropped, because
  the authority has no place for it.
- Basic is built from the user and `password.expose()` alone, in a `Secret` at each step: the pair
  `user:password`, then its base64 (review OC-P-006). A user with a colon or a control character
  and a password with a control character are refused before `open`.
- With a user and no password stored, the request sends an empty password, `user:`, as the table
  of "The user and the password" says. An unreadable password is refused before `open`, and never
  tried empty. With no user, the credential is never read.
- The head of the answer is read into a buffer of 8192 bytes, and each read takes at most the rest
  of it. The bytes after the head go to `Stream`, which gives them before the bytes of the socket.
- A final status other than 2xx refuses the request. The refusal uses the status code alone, and
  never includes the reason phrase or the body (review OT-001): 101 "the proxy answered 101, which
  opens no tunnel", 407 with and without a user, 403, and every other code "the proxy refused the
  tunnel with status N".
- The deadline and the cancel hold as for SOCKS5: each step under `within`, the clock before the
  call of `open`, and no task spawned.
- The row of RFC 7617 is `partial` (review OT-A-003). The client sends Basic at once with its
  first request, and reads no challenge. It sends the stored user and password as their bytes of
  UTF-8. Without `charset="UTF-8"` in a challenge, RFC 7617 leaves that encoding unset, so a proxy
  can read other bytes than the ones meant. The preparation of section 2.1, the normal form NFC of
  Unicode, is not applied.
- `Stream` gives no access to its socket: only `peer_addr`, `local_addr` and the setters of
  `TCP_NODELAY` and of the TTL. A read of the socket itself, such as `peek` or `try_read`, would
  skip the early bytes of an HTTP tunnel (review OT-A-008).

### HTTP

- The client sends `CONNECT host:port HTTP/1.1`, with `Host: host:port`, and with
  `Proxy-Authorization: Basic` where a user is set, and nothing else. `http::Request` holds the
  bytes. Its `Debug` prints the authority and whether a login is set, and the bytes leave it by
  `expose` alone.
- The connector reads the head of the answer into a buffer of 8 KiB, and never past it, with
  `http::read` after each read. A 2xx opens the tunnel, 204 too. An interim 1xx is passed over,
  and a 101 is refused.
- Any other status refuses the request. The refusal uses the status code alone. It never includes
  the reason phrase or the body, because a proxy can repeat bytes of the request there. A 407
  names "the proxy asked for a user and a password" where none was set, and "the proxy refused the
  user" where one was. A 403 names "the proxy refused a tunnel to this port".

### The proxy and its user (decisions 334, 336 and 337)

`node.toml` gains four settings. A proxy is a fact of the network of one machine.

| Setting                 | Default                               | Range                                         | What it does                                       |
| ----------------------- | ------------------------------------- | --------------------------------------------- | -------------------------------------------------- |
| `outbound_proxy`        | `""`                                  | `http://IP:port`, `socks5://IP:port`, or empty | The proxy of the requests of the server            |
| `outbound_proxy_for`    | `["blocklists", "acme", "updates"]`   | Any of `blocklists`, `acme`, `updates` and `forwarders` | Which requests use the proxy             |
| `outbound_proxy_bypass` | `[]`                                  | Up to 64 host suffixes, addresses and subnets | The hosts and networks that go direct              |
| `outbound_proxy_user`   | none                                  | See below                                     | The user of the proxy, where it asks for one       |

**`forwarders` is opt-in (decision 337).** Many HTTP proxies allow `CONNECT` to port 443 alone. Such
a proxy refuses DoT on port 853 and a plain forwarder on port 53 with 403, and then every forwarded
query gets SERVFAIL. And a forwarder on the LAN then goes to the proxy too, which Tor refuses for a
private address. So the default leaves `forwarders` out. The operator adds it, and the manual warns
beside it. `manual/troubleshooting.md` has a row for the 403 of a forwarder.

**The proxy.** A scheme, an IP address and a port, with nothing else.

- The scheme is `http` or `socks5`, in lowercase. An IPv6 address is in brackets. The port is 1 to
  65535, and has no default.
- A user part, a path, a query or a fragment in the value is refused, so a password never sits in
  the file.
- A name is refused. A name needs a lookup, and the lookup of this machine can be this server, whose
  forwarders can go through the same proxy. So a name is a loop at a cold start.

**The user and the password.** The password is the node secret `outbound_proxy_password`. This
feature adds it to the closed set of the secret routes and the command of feature 07, which write it
and never return it. Each kind of proxy has its rules:

| Rule              | HTTP, Basic                                       | SOCKS5, RFC 1929                                 |
| ----------------- | ------------------------------------------------- | ------------------------------------------------ |
| The user          | 1 to 255 bytes of UTF-8, with no colon and no control character | 1 to 255 bytes of UTF-8                      |
| The password      | 1 to 1024 bytes, as a secret of feature 07 is, with no control character | 1 to 255 bytes                         |
| No password set   | An empty password                                 | Refused: the method has no empty password        |

- The check of a revision refuses a user that its kind cannot carry. The route of a secret refuses a
  password that the running kind cannot carry, with 422 `secret-refused`, before it writes, as
  feature 07 tries a value first. A count of bytes never cuts a character of UTF-8.
- A password can still not fit its kind: a revision can change `http://` to `socks5://` with a long
  password stored. `tadoru secret set` with the server stopped tries the kind of the active
  generation, read through the state root that it locked (task 15, review PW-P-006). Then each
  request through the proxy fails. It says "the password is longer than SOCKS5 carries", or "the
  password holds a character that Basic does not carry", and the commit of the revision logs one
  warning with the kind and the reason. The health names a password that does not read. Nothing
  goes direct.
- Both kinds send the user and the password with no encryption on the network to the proxy. The
  manual says so beside the setting, for HTTP and for SOCKS5. TLS to the proxy is not planned.
- The password lives in `tadoru_core::Secret`, as every secret of feature 07 does. It is in no log
  line, problem, trace field or `Debug`. A test puts a marker in the user and in the password. It
  finds in no output, in each refusal of each kind, either the marker or the base64 of
  `user:password` that Basic sends.

**A change of the password (decision 334).** The secret store of feature 07 keeps a generation for
each name. This feature asked for it (decision 339). Each write or clear of that name moves it. The
commit of this design updates `07-web-service.md` to say so: its Design, and its tasks 7, 8 and 15.
A write of `tls_pkcs12_password` does not move the generation of `outbound_proxy_password`.

- Each new request reads the password of now, with its generation. The pools key a connection by its
  route and by that generation (below). So a new request opens a new tunnel with the new credential.
- A tunnel that is open keeps serving the requests that it carries, until it idles or the proxy
  closes it. The proxy took its credential at the open of the tunnel.
- The secret route answers a new value of `reload`, `next_request`: "a route reads this secret, and
  the next request takes it". It answers it for a write, and for a clear of a value that is set,
  where `outbound_proxy_user` is set, and `none` otherwise, because no request reads the password
  then. The manual of feature 07 lists it beside `served`, `failed` and `none`.
- A clear, for SOCKS5 with a user: the next request through the proxy fails with "the proxy needs a
  password, and none is set". It never goes direct.
- An unreadable secret, where `outbound_proxy_user` is set: each request through the proxy fails
  with "the password of the proxy is unreadable". It never goes direct, and it never tries an empty
  password. With no user, the secret is never read.
- No request tests the password on the network before the write. The route checks only that the kind
  can carry it.
- A restart reads the secret from its file.

### The pools keep each route apart (decisions 334 and 338)

`resolver` keeps its connections of DoT, DoH and `tcp://` in pools (`resolver/src/connections.rs`).
Today their key is the protocol, the address, the name of the certificate and the path. The key
gains the route:

- `Key` holds the `Route` of the connection, and, through a proxy, the generation of the password.
  It holds no password.
- A request looks up the key of its own route. So a request after a revision that turns the proxy on
  never takes a connection that went direct, and a request after a new password never takes a tunnel
  of the old one.
- A connection that a request opened before a revision, and that finishes its handshake after it,
  goes into the pool under the key of its own route. No later request looks there, and it idles out.
- A request that runs keeps the connection that it holds.
- The clients of a list and of ACME open a connection for each request today, with no pool, so they
  need no key.

**The connect limit of a proxied connection (decision 338).** Today a connection of the pool has 5
seconds for its setup (`CONNECT_LIMIT`): TCP, TLS and HTTP/2. A key that fails rests for `DOWN_FOR`.

- A connection through a proxy has a limit of its own, 30 seconds, for the connect, the handshake of
  the proxy, the tunnel and TLS. A connection to an onion service through Tor fetches a descriptor
  and meets the service through a rendezvous first, which often takes past 5 seconds.
- A direct connection keeps 5 seconds.
- The handshake runs in its pool slot. A query that started it and gives up at its own deadline
  leaves it running, and the next query takes the connection once it is open. The manual says that
  the first query after a cold start of Tor can fail, and the next ones are quick.

**As built (task 11a, decision 705).**

- **The route comes from the entry.** `Upstream::routed(entry, &routes)` calls `Routes::select` once,
  with the kind `forwarders`, on `Target::forwarder(entry)`, and every address of the entry carries
  the result. No code selects for one address, and no code builds a route from a peer or a key.
  `Upstream::of` is `routed` with no proxy, for the `[[forward]]` of `pipeline` until task 12.
  Every other constructor makes a direct address, so the walk, the stub zones and NOTIFY never
  take a proxy.
- **What `routed` makes.** Through a proxy, a plain entry is a `tcp://` upstream: protocol `Tcp`, on
  the pool of `tcp://`, with the label `tcp`. A `quic://` or `h3://` entry through a proxy and a
  split entry make no upstream, with an error line. The check of a revision refuses each first
  (task 14), so this fails closed. A name under `onion` with listed addresses, whose route is
  direct, is still asked at its addresses, as before this task, until task 14 refuses it at the
  check (review PR-A-011). The route is a part of the `Eq` of an address, so a change of route
  makes another upstream, with a latency history of its own.
- **The key.** `Key` holds the route of the address and, where the route sends a user, a `Stamp`:
  the identity of the `ProxyPassword` handle and the count of its sets. `Key::of` takes both from
  the `Way` of the query, the route of the address and the stamp, and the connect of the slot reads
  the route from the same way (review PR-A-007). Each handle takes its own
  identity from a counter of the process, and its clones share it, so two clients with handles of
  their own never share a tunnel on one `Encrypted` (review PR-P-001). A set moves the count. With
  no user the handle is never read, and a set closes no tunnel that does not use it.
  `UpstreamClient::with_password` gives a client its handle. The default holds none.
- **One deadline of setup (review PR-P-002).** `Pool::get` takes the deadline once, before it calls
  the connect of the transport, and hands it to the connect. The task of the slot runs under it, and
  a setup that ends at or after it opens no slot: the key goes down with `TimedOut`, and the
  connection drops, with its socket and its permit. A setup that fails at or after it is
  `TimedOut` too, whatever its error (review PR-X-002). This holds for a direct setup too, at 5
  seconds.
- **The warnings.** The set of keys whose refused certificate already warned holds 1,024 keys at
  most. Past that it empties, and a key warns again once, because new routes and new passwords make
  new keys for the whole run (review PR-A-010).
- **Fail closed.** `client::direct` gives a socket only for a direct route to an address. UDP, the
  TCP of one query, DoQ and HTTP/3 read their socket there, so none of them goes direct on a route
  through a proxy. Until task 11b, the top of `attempt` refuses every route through a proxy with
  `Unrouted`, before anything is taken. The text of `Unrouted` now covers both causes.

**As built (task 11b, decision 705).**

- **One way to open a stream.** DoT, DoH and `tcp://` open their stream with
  `connections::open_stream`, which calls `outbound::connect` with the route and the password of
  the way, and with `client::connect` as its `open`. So the socket to the proxy, or to a direct
  address, binds a source of `outbound_addresses` and a port that `exclude_ports` leaves, and the
  pool checks its local address against the rules, as before. The permit of the socket budget is
  taken before, and the stream holds it for its life.
- **What goes to the proxy.** The raw peer of the address: an address as an address, and a name as
  a name. TLS carries the name of the entry. This machine looks up nothing. `outbound` writes an
  IPv4-mapped address in its IPv4 form on both wires, the form that the selection reads, and the
  key keeps the raw peer (Q7 of the plan taken as B, decision 709).
- **No session crosses a way (review PR-A-001).** DoT and DoH keep two TLS connectors: the client
  of the run, with its store of sessions, for a direct connection, and a copy with resumption off
  for a connection through a proxy. A ticket goes in clear in the hello of TLS, so a tunnel that
  resumed a session of a direct connection, or of another password, would link the two. Each
  tunnel is a full handshake, as each attempt of the DNS client is (decision 516).
- **The top of `attempt`.** On a route through a proxy, DoT, DoH and the pooled TCP of a `tcp://`
  upstream go through, to an address or to a name. UDP, the TCP of one query, DoQ and HTTP/3 fail
  with `Unrouted` before anything is taken, and `client::direct` refuses them again below.
- **The errors.** A refusal of the proxy is `UpstreamError::Proxy`, label `proxy`, whose text is the
  text of the `Refusal`: the destination, the proxy and the reason. The health records it as an
  attempt that got no answer, the path of the query shows it as a step (review PR-A-002), and the
  pool rests the key for 5 seconds. The pool writes one warning for each key, "an upstream could
  not be reached through the proxy", until a connect succeeds, in a set apart from the warnings of
  a refused certificate, with the same bound (review PR-A-010). A socket to the proxy that this
  machine cannot bind, with no port left or a source gone, is `Socket`, as on a direct route, and no
  fault of the proxy (review PR-A-003). A setup past its deadline is `TimedOut` at every stage, in
  the connector and after it (review PR-P-007). A direct failure keeps the error of today: the kind
  and the code of the system as `Socket`, with the same text.
- **The binary** passes `Routes::direct()` to `Upstream::routed` for the global list. Task 15
  hands the routes of the revision there, gives each client the `ProxyPassword` of the run with
  `with_password`, and calls `set` at each write and clear of the secret (built: As built of task
  15). Task 12 moves the
  `[[forward]]` of `pipeline` to `routed`, and its `keep` must then compare the routes too.
- **The words for an operator** came with task 15 (decision 675): the label `proxy` of
  `dns_upstream_failures_total` in `manual/observability.md`, and the warning of a password that
  cannot go with the user of the proxy in `manual/troubleshooting.md`.

### A peer with a name (decision 336)

Today every upstream in `resolver` has a `SocketAddr`. An upstream of the named form has a name and
a port, and no address. So `resolver` gains `Peer`: `Socket(SocketAddr)` or `Named { name, port }`.
Each site that holds a `SocketAddr` of an upstream holds a `Peer`, with this key:

| Site                                             | What it holds for a named upstream                         |
| ------------------------------------------------ | ---------------------------------------------------------- |
| `UpstreamAddress` (`upstream.rs`)                | The `Peer`                                                 |
| `Key` of a pool (`connections.rs`)               | The `Peer`, beside the route and the generation           |
| `UpstreamError`, and `PoolError::upstream`       | The `Peer`, shown as `name:port`                           |
| `path::Step.server` (`path.rs`)                  | The `Peer`. The column `upstream` of the query log shows `name:port` |
| The label `upstream` of the metrics (`health.rs`) | `name:port`                                               |
| `EdnsMarks` (`edns_marks.rs`)                    | Keyed by `(Peer, protocol)`                                |
| `CaseMarks` (`case.rs`)                          | Keyed by `Peer`                                            |

So two named upstreams have marks, counts and labels of their own. `manual/query-log.md` and
`manual/observability.md` say that the column and the label can be `name:port`. This lands in a task
of its own, before the forwarders take a route.

**As built (task 10, decision 675).** The peer is `tadoru_core::Destination`, not a new type:
`Address(SocketAddr)` or `Name { host, port }`. Its `Display` is the socket address or `name:port`,
so every key, label and text of an upstream of today stays the same bytes.

- **Raw identity, not the route target.** `resolver` builds the peer as `Destination::Address` of
  the socket that the entry wrote, never through `Destination::of` or a `Target`, which write an
  IPv4-mapped address as IPv4. The keys of state and the output for an operator use this raw peer.
  The route of a connection comes from the whole `Target` of its entry (task 11).
- **More sites than the table.** The compiler found the keys of one resolution: the allowances of
  RFC 9520, the addresses that refused EDNS, the unwalkable ones, and the members of a race
  (`Busy`, `Attempt` and `Placed`). Each holds the peer. So do the helpers that name the peer in an
  error: the reading of a reply over a stream, the padding, the refusal of EDNS and the resend. The
  quiet of a refused certificate and the drain of a replaced stream take it through `Key`.
- **Sites that keep a socket address.** The memory of a lost large datagram, the socket calls of
  UDP and TCP, the endpoints of QUIC, the walk, the stub zones, NOTIFY and the DNS client go direct
  alone, so their own state keeps `SocketAddr`. A step of the walk holds `Destination::Address`.
- **A name fails closed.** `client::direct` is the one place that reads a socket out of a peer. At
  the top of `attempt`, a name fails with `UpstreamError::Unrouted`, with the label `unrouted`.
  Nothing is taken before: no allowance, no budget, no socket and no pool slot. The attempt counts
  in `dns_upstream_chosen_total`, with no sample and no change of rest, and the next upstream is
  asked. With no sample, a named upstream keeps no history and stays first in each order, so a
  reachable `Unrouted` costs one backoff on each query. It fails safe, and only a fault reaches
  it, so tasks 11 and 15 must keep it unreachable (decision 687).
- **The words for an operator** wait for task 15, where the first name can appear.

### What fails, and how (decision 334)

A request that the proxy cannot carry fails. It never goes direct.

- A proxy that does not accept the connection, that answers in a way that the client cannot read, or
  that refuses the tunnel, fails the request with a `Refusal`. The refusal names the proxy, the
  destination and the reason, and nothing of the credential.
- Each caller turns the refusal into its own failure of today: a list keeps its last body and names
  the failure in its status, an ACME order waits and retries, and a forwarder counts a failed
  attempt and goes to the next upstream.
- The whole of a connection through a proxy counts in the timeout of the request, under the limits
  above.
- A forwarder through a proxy still sends no EDNS Client Subnet, as today.

**Transports that a proxy cannot carry.** Both proxies carry TCP alone, as Tor does.

- A `quic://` forwarder whose route is a proxy is refused by the check of the revision, with "a
  proxy carries TCP alone, so this forwarder cannot go through it". The check runs on the global
  list and on the `to` of each `[[forward]]`. The same refusal covers `h3://` once feature 05 lands
  it (its tasks 16 and 17).
- A plain forwarder, such as `9.9.9.9`, asks over UDP and falls back to TCP today. Through a proxy,
  it asks over TCP alone, as a `tcp://` forwarder does. That needs the pool of `tcp://` of feature
  05 (its task 14), so the task of this feature that routes the forwarders waits for it. The label
  `protocol` of a plain forwarder through a proxy is `tcp`.

### The redirect of a list (decision 333)

Today the fetcher of a list resolves a host and connects to an address that it checked. A redirect
to a host that the operator did not name must lead to a public address
(`blocklist-sources/src/fetch.rs`). That rule stops a publisher from making the server reach a host
inside the network.

Through a proxy, the proxy resolves the name, and a check of a local lookup cannot hold: the local
resolver and the proxy can give two answers for one name. So each hop takes the route of its own
destination, and a hop to another host or port than the one that the operator named:

- whose route is the proxy, is refused. The status of the list names the redirect, the host and the
  port. It says that a redirect through a proxy stays on the host that the operator named.
- whose route is `Direct`, keeps the rule of today: a local lookup, and a public address.

A redirect on the same host and port is followed under its own route, as today. The operator can
name the new host as the source.

A list is HTTPS alone, as today. Neither the check of `blocking.toml` nor the fetcher reads a plain
`http://` list, and a redirect from HTTPS to HTTP stays refused.

What task 8 built (`blocklist-sources/src/fetch.rs`, plan review SP-P-001 to SP-P-006):

- `Way` is the routes of a revision and a `Password`, a handle that its clones share.
  Since task 15, `Refresher::new` takes the `Password` alone, and each pass builds its way from
  the routes of its snapshot. The routes stay fixed for one fetch. The password is read again before each new tunnel, so a write or a clear between two
  hops reaches the next one (review SP-P-002).
- Each hop is a target of its own: `Target::host` of the host and the port of its URL, and one call
  of `Routes::select`. A host that `PeerName` does not read, such as one with `_`, has no target.
  It is refused where the routes send a list through a proxy, and it goes direct where they do not,
  as before this task. A host under `onion` is refused where its route is direct, in every form and
  before any lookup, so with no proxy too (RFC 7686, review SP-P-001). It is refused where its route
  is an HTTP proxy, because `CONNECT` to it can make the proxy ask the public DNS for it (decision
  581). A SOCKS5 proxy gets it as a name.
- Another host or port is the host as the URL writes it, in any case of letters, and the port. A
  final dot or another spelling of one IPv6 address counts as another host, so through the proxy
  such a redirect is refused, which fails safe.
- A hop through the proxy goes through `outbound::connect`, with its name, and this machine looks up
  nothing for it. A hop that goes direct keeps its lookup and its public rule, and calls `connect`
  once for each address that passed, with no credential. Every step counts in the one timeout of
  the fetch.
- A refusal of the proxy is the `Refusal` of `outbound`, which names the proxy and the destination.
  The source keeps its body and its set, and its next read is the retry of an unreachable source,
  30 seconds and a tenth of jitter at most. A direct connection that fails names the kind and the
  code of the error, and no longer the words of the system for it (Q3 of the plan pass).
- Task 15 gives each pass the routes of the snapshot that the pass runs under, and gives the
  `Password` the password of now, from the secret store, at each write and clear. A sweep that a
  revision overtakes ends at its next source and starts again under the new snapshot (decision
  807). Admission is the last look at the revision before a fetch starts, after the read of the
  artifact: where another revision runs by then, the fetch does not start, and the source waits
  the delay of a retry (reviews PW-Z-002 and PW-V-002). A revision that goes in force after that
  look is not seen by the fetch, which keeps the routes of its own revision for each of its hops
  (PW-V-005).

### The requests of ACME (task 9)

What task 9 built (`acme/src/client.rs`, plan review AR-P-001 to AR-P-006):

- Every request of the ACME client goes through `Client::send`. That is the directory, a nonce and
  its retry, the account, the order and its poll, an authorization, a challenge, the finalize, the
  download of the certificate, the renewal information, and the key change of the rotation. Each
  request reads the routes and the password once, at its start. It selects with the kind `acme` on
  the host and the port of its own URL, before any socket opens. So a revision that changes the
  routes during an order reaches the next request of that order.
- `Way` holds the routes and the password as two handles that the clones share, as the `Way` of the
  update check does. `Client::new` takes it, so no caller makes a client without a route. The
  client keeps no connection, so it needs no generation of the password.
- A host that `PeerName` does not read follows the rule of task 8. It is refused where the proxy
  covers ACME, and looked up as before where no proxy does. A name under `onion` is refused where it
  would go direct or through an HTTP proxy.
- Through the proxy, the name goes to `outbound::connect`, and this machine looks up nothing for it.
  A direct name keeps its lookup and its order of addresses, with no rule on public addresses,
  because a homelab can run its own authority. A direct IP literal is not looked up.
- A refusal of the proxy is `ClientError::Proxy`, which names the proxy, the destination and the
  reason. It counts as a request that never left, so a refused tunnel to a challenge of DNS-01 keeps
  the first backoff of the order. A timeout names the proxy where the request went through one. It
  is the same whichever timer ran out. It counts as a request that the authority can have read.
- The client follows no redirect. A `Location` is read as the URL of a new account or a new order
  alone. The machine moves on after a nonce whatever its status, as it did before this task. A
  stricter rule there is a change of its own.
- A test that a URL of the authority on a host of the bypass list, or on `localhost`, goes direct
  under a directory through the proxy holds the per-URL rule of ADR-346.
- The binary passed `Way::direct()` in two places: the renewal task (`tadoru/src/renewal.rs`) and
  `tadoru acme rotate-account-key` (`tadoru/src/cli.rs`). Task 15 fills both. The rotation runs with
  the server stopped, so it builds its way from the routes of the revision that runs, which
  `running_node` reads, and from the password in `secrets/node/`, read under the claim of the state
  root that the command holds.
- The bounded sweep `a_sweep_of_hosts_takes_exact_routes` checks the route of 20 000 generated hosts
  across the classes against outcomes written by hand. `TADORU_ACME_SWEEP=<count>` runs more. The fuzz target
  `order_step` does not reach the selection of a route.

### Forwarders through a proxy

- An encrypted forwarder through the proxy connects to each destination of its entry through the
  proxy. It sends the address of each destination, and the name in TLS alone. It checks the
  certificate against its name, as today.
- **The named form (decision 336).** Through a SOCKS5 proxy alone, an encrypted entry can leave out
  its addresses: `tls://name` or `https://name/path`. The rule of today, that the operator writes
  the addresses (`08-encrypted-transports/04-encrypted-forwarders.md`, "Bootstrap"), stands for
  every other entry. Its reason is a lookup that loops to the forwarder itself at a cold start. A
  SOCKS5 proxy resolves the name, so no lookup of this machine starts. ADR-346 records the change.
- **`Forwarder::parse` keeps refusing it.** Today the reader of an entry is in
  `config/src/server.rs`, and task 3 of feature 03 moves it into `tadoru_core::Forwarder::parse`.
  The reader has no context, and the DNS client of feature 03 reads its target through it: where it
  refuses an entry for "names no address", the client reads the host as a name to look up
  (`03-dns-client.md`). So the reader stays as it is. The cross-file check of `config`, which knows
  the route of each forwarder, makes the named form: an encrypted entry that the reader refused for
  "names no address" alone, whose route by the selector is SOCKS5, becomes `Addresses::ByProxy`.
  Every other such entry keeps the refusal of today.
- `Addresses::ByProxy` in `core` holds no address. An encrypted entry has two constructors:
  `EncryptedForwarder::new` makes `Addresses::Listed`, with one to eight addresses, each once, and
  `EncryptedForwarder::by_proxy` makes `Addresses::ByProxy` (task 4). `by_proxy` takes a host name,
  never an address, because the proxy resolves the name. So `tls://192.0.2.1` with no list keeps the
  refusal of today. `by_proxy` also refuses a DoH path that holds `(`, because the reader of an entry
  takes the last `(` for the list of addresses.
- `Addresses::ByProxy` counts as one upstream in the limit of 8 (`Forwarder::addresses_in`). Its
  display is the form a file writes, `scheme://name[:port][/path]` with no list, and the port only
  where it is not the transport's own. The label `name:port` of the query log and the metrics is the
  `Display` of the peer, `tadoru_core::Destination`, in task 10. `EncryptedForwarder::sockets`
  yields no socket for it. Since task 12a, `Upstream::routed` makes one upstream with a
  `Destination::Name` from it, through a SOCKS5 proxy alone, and none on any other route. No entry
  holds the named form before task 14, so nothing fails open meanwhile.
- The check of a revision refuses a revision that takes away the SOCKS5 route of a named entry: one
  that removes the proxy, that turns `forwarders` off in `outbound_proxy_for`, or that puts the name
  in the bypass list.
- An `.onion` name needs the named form, and a SOCKS5 route. The check refuses it otherwise, with "a
  name under onion is reached through Tor alone". A SOCKS5 proxy that is not Tor fails the request
  at its reply, with the reply code of the proxy.
- **The DNS client refuses `.onion`.** A target of the DNS client under `onion` is refused, with "a
  name under onion is reached through Tor alone, and the DNS client goes direct". So it never looks
  one up on this machine (RFC 7686).

**As built (task 12a, decision 716).**

- **The named upstream.** `Upstream::routed` makes one upstream of an entry of
  `Addresses::ByProxy`, with one address. Its peer is `Destination::Name`, the name of the entry at
  its port, and TLS checks that name. It is made only where `select` gives a route through a SOCKS5
  proxy, and the transport is TLS or HTTPS. A direct route needs a lookup of this machine, and an
  HTTP proxy resolves the name itself, so for a name under `onion` it can ask the public DNS
  (decision 581). On those routes, and for QUIC or HTTP/3, it makes no upstream, with an error
  line. The check of a revision refuses each first (task 14). A direct onion name of this form
  makes none too.
- **No client subnet through a proxy.** `client::routable` refuses a request with a client subnet
  on a route through a proxy, with `Unrouted`, before anything is taken. The walk alone sends the
  option, and every address of the walk is direct, so no caller meets this today. The text of
  `Unrouted` names the option.
- **A name through SOCKS5 alone.** `client::routable` also refuses a name on a route through an
  HTTP proxy, with `Unrouted`, before anything is taken (review PF-A-007). `Upstream::routed`
  never makes one, so this guards a later constructor.
- **No lookup.** The test `a_named_upstream_looks_up_nothing_on_this_machine` runs in a user,
  network and mount namespace of its own. There `/etc/resolv.conf` names a fake DNS server on
  loopback, and `/etc/nsswitch.conf` reads `hosts: files dns`. The socket of nscd and the directory
  of systemd-resolved are hidden. So a lookup of the system reaches the fake. A control lookup
  proves that the fake sees it. A named DoT and DoH query, and a refusal of the proxy, then make no
  query to it (review PF-P-001). The inner run writes a marker, and the outer run checks it, so a
  run of no test fails (review PF-A-001). It needs `unshare`, `ip` and unprivileged user
  namespaces, so `cargo test` leaves it out. The job `lookups` of `extended-checks.yml` runs it, on
  a manual run of that workflow: `cargo test -p resolver --lib named::a_named_upstream --
  --ignored`.
- **The fakes for other crates.** The fake SOCKS5 and HTTP proxies are `resolver::testing::proxy`,
  under the feature `test-signing`. The certificate of `resolver::testing::Peer` also holds
  `dns.proxied.invalid`, so a test reaches it by a name that no resolver knows.

**As built (task 12b, decision 716).**

- **The routes of a forward.** `pipeline::Forwarding` holds `routes`, the proxy routes of the
  revision. The binary builds the ordinary list with them and puts the same value in the field
  (`build_forwarding`). `build_suffix_forwarders` builds the upstreams of each `[[forward]]` with
  `Upstream::routed` on them, so each entry of a `to` takes the route of its whole entry, as an
  entry of `forwarders` does. `Forwarding::to` holds `Routes::direct()`, and since task 15 the
  binary puts the routes of the node of the revision there.
- **What a new route drops (Q1).** A forward keeps its history only where its entries are the
  same and the upstreams built from them are the same. An upstream holds its route and its
  protocol, so a move to another proxy, or a plain entry that becomes `tcp` through a proxy, keeps
  no latency history, no rest, no chain store and no trust epoch. So a validating forward reads
  none of the answers of its old route. The ordinary list compared its upstreams already. Since
  task 15 a change of the route of a forward moves the cache generation too, because each
  destination of a forward writes its route in the identity of the answers (decision 798, Q2 B).
- **`Upstream::of` is gone.** Its last caller took the routes. A caller now names its routes,
  `Routes::direct()` where it means none.
- **The DS question.** It follows the route above the suffix, as before. Under `recurse` and
  below the root, that is the walk, direct. Under a forward that encloses it, that is the
  enclosing forward, and so the route of that forward, a proxy where it takes one. The tests show
  both.
- **A forward with no upstream.** A forward whose entries make no upstream, such as an entry of
  the named form on a direct route, answers SERVFAIL for its names, and asks neither the walk nor
  the ordinary list.

**One server file, nodes of their own.** `forwarders` and `[[forward]]` are in `server.toml`, the
same on every node. The proxy is in `node.toml`, apart on each. A named or `.onion` entry is valid
only on a node whose route of forwarders is SOCKS5. Today each node checks a revision against its
own `node.toml`, so a node without such a proxy refuses the revision at its check. The cluster phase
decides how a revision reaches nodes that differ. This file says so, and leaves it there.

### DNS over Tor, and the hidden resolver of Cloudflare (decision 336)

DNS over Tor is this feature with three settings:

```toml
# node.toml
outbound_proxy = "socks5://127.0.0.1:9050"   # the SOCKS port of a Tor client on this machine
outbound_proxy_for = ["forwarders"]

# server.toml
forwarders = ["https://dns4torpnlfs2ifuz2s2yf3fc7rdmsbhm6rw75euj35pac6ap25zgqad.onion/dns-query"]
```

- The address above is the onion service that Cloudflare publishes for its resolver. The plan pass
  did not reach it. The task that adds its profile to the catalog records the evidence of the
  operator, and runs a check of TLS through Tor first. The example of the manual lands with that
  task.
- The catalog of public forwarders of feature 05 gains a profile for it, with `needs: "socks5"`. The
  console offers it only where a SOCKS5 proxy covers the forwarders. A SOCKS5 proxy is not proof of
  Tor, so the profile says that it needs Tor.
- `manual/encrypted-dns.md` gains a part on DNS over Tor: the Tor client is the operator's, Tor
  answers slowly, and a cache and a few forwarders keep the answers quick.
- The server runs no Tor of its own. A Tor client is a program of its own, which the operator
  installs and runs.

### What an operator sees

- A list, a certificate and a forwarder that work on a network that lets out only a proxy.
- Forwarded queries that leave through Tor, with no address of the house.
- A refusal that names the proxy, the destination and the reason, in the status of each list, in the
  health of ACME, and in the upstream metrics of a forwarder.
- The new refusals in `manual/troubleshooting.md`:
  - of a setting: a proxy that is not an address, or with a user part, and an empty
    `outbound_proxy_for` with a proxy. A user that the kind cannot carry, and a bypass entry named
    twice, with a leading dot or under `onion`
  - of a forwarder: one of QUIC through a proxy, an entry with a split route, and an entry without
    addresses or an `.onion` name with no SOCKS5 route
  - of a secret: a password that the kind cannot carry
  - of a request: a refusal of the proxy with its status or code, a 407, and a 403 of a forwarder on
    a port that the proxy does not tunnel
  - of a password: one that does not fit its kind, and one missing or unreadable
  - of a list: a redirect to another host through a proxy
  - of the DNS client: a target under `onion`

### Failure and crash points

1. A proxy that is down: every request through it fails, the lists keep their bodies, ACME waits,
   and the forwarders fail over to each other and then answer SERVFAIL. Nothing goes direct.
2. A proxy that refuses one destination: that request fails with the reason.
3. A proxy that answers slowly: the timeout of each request holds. A connection of the pool through
   a proxy has 30 seconds, and keeps opening in its slot after the query that started it gives up.
4. A revision that changes the proxy: a request that runs keeps its connection. The next request
   takes the new route, and the pools keep the old connections apart.
5. A write of the password: new requests take the new credential, and open tunnels keep theirs.
6. A crash or a restart: nothing of this feature is state. The password is a node secret of feature
   07.

### The ADR this feature needs

ADR-346, after ADR-345 of feature 07. Its title: "The requests of the server can go through an HTTP
or SOCKS5 proxy, never fall back to direct, and let a SOCKS5 proxy resolve the name of a forwarder
(extends ADR-001, adds to ADR-338 and ADR-343, and supersedes part of
`08-encrypted-transports/04-encrypted-forwarders.md`)". It amends the rule of that file that the
operator writes the addresses of an encrypted forwarder. It extends ADR-001 with SOCKS5 written by
hand. It adds the refusal of `.onion` to the DNS client of ADR-338, and the name
`outbound_proxy_password` to the closed set of ADR-343. Its points:

1. A new crate `outbound` holds the connector. HTTP `CONNECT` goes through `hyper`, so ADR-001
   holds. SOCKS5 is written by hand, with its fuzz target. ADR-352 amends this point: HTTP
   `CONNECT` goes through a reader of our own, with its fuzz target too.
2. Four kinds of request can use the proxy, by the table of this file, and the forwarders are
   opt-in. The walk, the stub zones, the DS question under `recurse`, NOTIFY, the probes of DNS-01
   and the DNS client do not.
3. One selector gives one route for each whole target, for the check and for the connection. Each
   hop of a list and each URL of ACME selects for itself. Loopback is the one exception that no list
   writes.
4. A request through the proxy sends the name, and the machine looks up nothing for it. A redirect
   of a list to another host or port through a proxy is refused.
5. A request that the proxy cannot carry fails, and never goes direct. A forwarder of QUIC through a
   proxy is refused at the check.
6. The pools key a connection by its route and the generation of the password. A proxied connection
   has a connect limit of 30 seconds.
7. An encrypted forwarder can omit its addresses, and can be an onion service, through a SOCKS5
   proxy alone. The cross-file check makes that form, and the reader of an entry keeps refusing it.
   The DNS client refuses `.onion`.
8. The proxy is an address. Its password is a node secret of ADR-343, with the bounds of each kind.

### Decisions

Zeus logged these on autopilot, for the review of the maintainer.

1. 333: through a proxy, a redirect of a list to another host or port is refused.
2. 334: Q1, Q2 and Q4 to Q8 take pick A, with the conditions of the plan pass. They are one crate
   with pure types below it, a table of callers and one activation, and TCP for a proxied plain
   forwarder. They are also HTTPS lists alone, an IP for the proxy, the bounds of each kind, and an
   onion entry of one upstream.
3. 335: HTTP `CONNECT` goes through `hyper` and its upgrade. SOCKS5 stays written by hand, with its
   fuzz target. Decision 483 and ADR-352 replace the part of HTTP: a reader of our own.
4. 336 (this file): the named form `Addresses::ByProxy` of an encrypted forwarder in `core`, made by
   the cross-file check, and the peer of an upstream in `resolver`, which decision 675 made
   `tadoru_core::Destination`.
5. 337: the default of `outbound_proxy_for` is `blocklists`, `acme` and `updates`. The forwarders
   are opt-in, with a warning in the manual and a row for the 403.
6. 338: a proxied connection of the pool has a connect limit of 30 seconds, and its handshake keeps
   running in its slot after the query that started it gives up.
7. 339: the generation of each name of secret, and `reload: next_request`, go into the design of
   feature 07, in the commit of this design.

## Tasks

Each task that adds a setting gives it a rule in `Node::RULES` and a row in
`manual/configuration.md`, and writes `manual/api.md` again. It also writes fresh seeds of the fuzz
targets `setting_write` (`config`) and `settings_body` (`api`). The settings land refused until the
task that turns them on, which wires every caller at once. Each task is one commit of about 400
changed lines of code and docs, with its tests on top. The estimate of each is in brackets.

- [x] 1. Docs: this feature file, with the row of phase 11 in `docs/README.md`. [docs]
- [x] 2. Docs: ADR-346 in `docs/00-project/02-decisions.md`, the row of `outbound` in
      `docs/00-project/01-architecture.md`, and the note in `04-encrypted-forwarders.md` that
      ADR-346 amends its rule. [about 200]
- [x] 3. `core`: `ProxyKind`, `Proxy`, `Destination`, `Target`, `Route`, `Bypass`, `Routes` and
      `Routes::select`, with their normalization. No setting reads them yet. Tests:
      - `nas.lan` matches `lan`, and `plan` does not
      - a name destination is never tested against a subnet
      - loopback is `Direct`, and the address of the proxy has no exception
      - `quic://dns.lan (192.0.2.1)` with `lan` in the bypass list: `Direct`, by one call that the
        check and the connection share
      - a target where some addresses match and some do not: a split route
      - an `.onion` name with a `Direct` route: refused
      - property: the normal form of an entry is its own normal form [about 350]
- [x] 4. `core`: `Addresses::ByProxy` of an encrypted forwarder, its count in the limit of 8, and
      its display. `Forwarder::parse` still refuses an entry with no address. Tests: the count and
      the display of a named entry. [about 200]
- [x] 5. `outbound`: the crate, its `description`, its row in `manual/crates.md`, and the codec of
      SOCKS5, with no IO. Tests:
      - each reply code, codes 9 to 255 by number, each address type, a domain of length 0, a
        reserved byte that is not 0, and a version that is not 5 or 1
      - a reply cut short asks for the bytes it needs
      - a domain, a user and a password of 255 bytes each, and of 256: refused before any write
      - the properties of the oracle above, with a test that each assertion can fail [about 350]
- [x] 6a. `outbound`: `connect`, with `open` from the caller and no lookup of its own, the exact
      reads of SOCKS5, `Stream`, the deadline, the cancel, and the refusal that holds no
      credential. An HTTP proxy is refused before `open`. Tests against a fake SOCKS5 proxy:
      - a tunnel, then bytes both ways, with and without a user
      - a proxy that sends its reply and the first bytes of the target in one write: no byte is lost
      - each code of SOCKS5 before a close, and a reply cut at each length: each refusal names the
        proxy and the destination
      - no output holds the marker of the user or the password, or the base64 of `user:password`,
        and an error of `open` leaves none of its text
      - a `Direct` route with a name destination: refused, with no lookup
      - a proxy that stops answering at each step, an `open` that stays pending, and one that is
        ready after the deadline: the deadline holds
      - a user set, the password cleared, and a fake SOCKS5 proxy that accepts X'00': the request
        fails, and the proxy never sees `CONNECT` (review OB-001) [about 400]
- [x] 6b. `outbound` and docs: the reader of the head of the answer of an HTTP proxy to `CONNECT`
      (decision 483), with no IO: at most 8 KiB for every head together, and any 2xx a success,
      204 too. The fuzz target `proxy_head`, its seeds, its regressions, a run of 60 seconds, and
      its name in `ci.yml`, `nightly-fuzz.yml` and `08-fuzzing.md`. Tests: each final code, an
      interim answer passed over, a head cut at each length, the bound at 8192 and 8193 bytes,
      the bytes after a head, an answer that is not HTTP, a code outside 100 to 599 at its first
      digit, each broken line, obs-text, and the properties of the fuzz target over seeded
      inputs and over the regressions. [about 300]
- [x] 6c. `outbound` and docs: HTTP `CONNECT` in `connect`: the request with `Host`, and
      `Proxy-Authorization` where a user is set, alone, the reads of the head into a buffer of
      8 KiB with no read past it, and the bytes after the head in `Stream`. ADR-352 of the reader,
      the Design of this file without `hyper`, and RFC 7617 `partial`. Tests against a fake HTTP
      proxy: a tunnel, the reply and the first bytes in one write, a 204 after an interim answer,
      the authority of each kind of address, the tunnel past the bound of the head, Basic with and
      without a password, a 101, a 407 with and without a user, a 403, a head past 8 KiB, a cut
      head, a credential that Basic cannot carry, the markers in no output, and a proxy that stops
      answering. [about 300]
- [x] 7. `outbound` and docs: the fuzz target `proxy_reply` of the codec, its seeds, a bounded run
      of 60 seconds, and its name in `ci.yml`, `nightly-fuzz.yml`, `08-fuzzing.md`, the regressions
      of the crate and the lists of `AGENTS.md`. [about 200]
- [x] 8. `blocklist-sources`: the fetch takes the `Routes` and a credential, selects for each hop,
      and connects through `outbound`. The refusal of a hop to another host or port through a proxy,
      and the rule of today for one that goes direct. The binary passes `Routes` with no proxy until
      task 15. Tests, with each proxied target a name under `.invalid` that the fake proxy maps to
      its origin. Each direct target resolves through a lookup fixture of the test, and a test
      asserts that no proxied target calls it:
      - a list through each kind of fake proxy
      - a first host of the bypass list and a redirect that takes the proxy: refused, and its status
        names the redirect
      - a first host that takes the proxy and a redirect to a host of the bypass list: the public
        rule of today
      - a redirect on the same host and port: followed
      - a proxy that is down: the list keeps its body, and its status names the proxy [about 350]
- [x] 9. `acme` and `tadoru`: every request of the ACME client selects on the host of its own URL,
      the rotation of the account key with the server stopped included. The binary passes `Routes`
      with no proxy until task 15. Tests, with each proxied host under `.invalid`, and each direct
      host through the lookup fixture, which no proxied host calls:
      - an order through a fake proxy, and every kind of request of the table through it
      - a directory host of the bypass list, and a certificate URL on another host: the certificate
        goes through the proxy
      - a proxy that is down makes the order wait, with no direct request [about 300]
- [x] 10. `resolver`: the peer of an upstream, `tadoru_core::Destination` (decision 675), at
      each site of the table "A peer with a name", with its key. No named upstream exists yet. The
      words for an operator wait for task 15 (decision 675). Tests: two named peers have their own
      EDNS marks, case marks, pool keys, allowances, health counts and labels. A name fails closed
      before anything is taken, and an address keeps every key of today. Three commits (decision
      623):
  - [x] 10a. The steps of a path, the EDNS marks, the case marks and the labels of the health take
        the peer, with every caller and every test of `Step.server`, those of `pipeline` included.
  - [x] 10b. The 19 variants of `UpstreamError` with an address hold the peer, with the same
        text, and `UpstreamError::Unrouted` joins them. Each caller passes the address of today.
  - [x] 10c. `UpstreamAddress`, the key of a pool and the keys of one resolution hold the peer.
        `UpstreamError::Unrouted` fails a name before anything is taken.
- [x] 11. `resolver`: the route and the generation in the key of a pool. The connections of DoT, DoH
      and `tcp://` through `outbound`, with the bound socket of today and its permit. The connect
      limit of 30 seconds of a proxied connection, and a plain forwarder over TCP alone through a
      proxy. Needs the pool of `tcp://` of feature 05 (its task 14). The binary passes `Routes` with
      no proxy until task 15. A connection selects its route by the whole `Target` of its entry. It
      never recovers a route from the canonical form of a destination. It never compares a route
      with a pool key, which keeps the raw peer (decision 675). The check of
      `client::direct` at the top of `attempt` lets DoT, DoH and `tcp://` through on a proxied
      route. Tests:
      - DoT, DoH and `tcp://` through a fake SOCKS5 proxy, with the address sent and the name only
        in TLS
      - a plain forwarder through a proxy: TCP alone, no datagram leaves, and its label is `tcp`
      - an open direct connection, and a direct handshake that finishes after the change of route:
        no later request takes either
      - a new generation of the password: a new tunnel
      - a fake SOCKS5 proxy that answers after 8 seconds: the connection opens in its slot, and
        serves the next query
      - the source address of `outbound_addresses` holds for the socket to the proxy [about 400]

      Two commits (decision 623), with the plan pass PR-P-001 to PR-P-008 (decision 705):
  - [x] 11a. The route of each address of an entry (`Upstream::routed`), the route and the stamp of
        the password in the key of a pool, `ProxyPassword` and its namespace, and one deadline of
        setup: 30 seconds through a proxy, 5 direct. Every route through a proxy fails with
        `Unrouted` before anything is taken.
  - [x] 11b. DoT, DoH and `tcp://` through `outbound`, with the bound socket and its permit,
        `UpstreamError::Proxy`, the warning of a refusal, and the binary's `Routes::direct()`.
- [x] 12. `resolver` and `pipeline`: the route of each entry of the global list and of each
      `[[forward]]`, and the named upstream through SOCKS5 with its name sent. `Upstream::routed`
      makes one upstream with `Destination::Name` from an `Addresses::ByProxy` entry on a SOCKS5
      route. Until this task it made none, which fails closed (task 4). The task line first named
      `Upstream::of`, which task 11 made a direct form of `routed`. Tests, with each proxied name under `.invalid`:
      - a `[[forward]]` through the proxy under `resolution = "recurse"`, with the walk and the DS
        question above it direct
      - a named upstream through SOCKS5 is one upstream in the latency table, with the name sent
      - a forwarder through the proxy sends no EDNS Client Subnet [about 300]

      Two commits (decision 623), with the plan pass PF-P-001 to PF-P-004 (decision 716):
  - [x] 12a. `resolver`: `Upstream::routed` makes the named upstream of an entry of
        `Addresses::ByProxy` through a SOCKS5 proxy, and none on any other route. A request with a
        client subnet fails with `Unrouted` on a route through a proxy. The fake proxies go to
        `resolver::testing::proxy`, and the certificate of its peer holds `dns.proxied.invalid`.
  - [x] 12b. `pipeline`: each `[[forward]]` takes the routes of `Forwarding`, its keep compares
        the upstreams it built, and `Upstream::of` goes.
- [x] 13. `config`, `api` and the secret store of feature 07: `outbound_proxy_password` joins the
      closed set, with the check of the bounds of its kind before a write. It is the first name to
      answer `reload: next_request`. Feature 07 builds the generation of each name and the value
      `next_request` (its tasks 7 and 8), and this task builds on them. It does nothing while no
      proxy is set. `manual/accounts.md` and `manual/cli.md`. Tests:
      - a SOCKS5 password of 256 bytes, and a Basic password with a control character: 422
        `secret-refused`
      - a write of `tls_pkcs12_password` does not move the generation of `outbound_proxy_password`
      - the route answers `reload: next_request` [about 250]

      As built (after the Codex plan pass, its review PX-P-001 to PX-P-004, and decision 756). Nothing in
      `config` changed: no setting of the proxy exists before task 14.
      - The name is `NodeSecret::OutboundProxyPassword` in `core`, second in `ALL`, and the
        `SecretName` of `api`. The route, the list, the health and `tadoru secret` take it from there.
      - The check of the wire is `ProxyKind::carries_password` in `core`, apart from the check of the
        store, `NodeSecret::check`, which every write keeps. SOCKS5 refuses an empty password
        (`Socks5Empty`) and one past 255 bytes (`Socks5TooLong`). HTTP takes an empty one, the one
        it sends after a clear, and refuses a control character (`BasicControl`). The words of each
        `PasswordMisfit` are those of the `Problem` of `outbound` for the same case, so task 15 maps
        them one to one. The store answers `Refusal::Proxy(misfit)`, 422 `secret-refused`.
      - The task reads the proxy through `Readers::Proxy`, from `RunningProxy`, the kind and
        whether a user is set. The kind is checked with a user and without one. A clear is never
        refused. The reload is `next_request` with a user and `none` without one. The binary sets no
        proxy until task 15, so a write of this name answers `none` there, by the store's rule alone.
      - Planned for task 14, not built: the user rule, beside it in `core`. It is 1 to 255 bytes
        for both kinds, and no colon and no control character for HTTP. Task 14 tests an empty user,
        255 and 256 bytes, 128 characters of two bytes, and for HTTP a colon, a tab and U+0085.
- [x] 14. `config`: the four settings, their checks, and the bounds of each kind of user. The
      selector on every target of a revision. The refusal of a forwarder of QUIC through a proxy and
      of a split route. The making of the named form in the cross-file check, through a reader in
      `core` of the text of the named form (`encrypted_head` is `pub(crate)` today), and the
      refusal of an `.onion` name. The limit of 8 is counted after the named form is made. A non-empty
      `outbound_proxy` is refused until task 15, with "not yet". Tests:
      - 8 listed addresses and 1 named entry in one list: refused by the limit of 8
      - a proxy that is a name, with a user part, with a path, and with no port: refused
      - an empty `outbound_proxy_for` with a proxy, a duplicate after normal form, a leading dot,
        and a suffix under `onion`: refused
      - a user with a colon for HTTP, and of 256 bytes for SOCKS5: refused
      - a `quic://` forwarder whose route is a proxy, in `forwarders` and in a `[[forward]]`:
        refused
      - `ClientTarget::parse("tls://dns.google")` of feature 03 stays a name to look up, and a DNS
        client target under `onion` is refused [about 400]

      As built (after the Codex plan pass, its review PS-P-001 to PS-P-008, and decision 761). Two
      commits: the settings, then the routes of the forwarders.
      - **Core.** `Proxy::parse` and `ProxyProblem` beside `Bypass::parse`: a scheme in lower
        case, an IP address and a port, and no refusal holds a byte of the value.
        `ProxyKind::carries_user` and `UserMisfit` beside `carries_password`, with
        `route::user_bounds`, the 1 to 255 bytes that both kinds share. `RequestKind::WORDS`,
        `parse` and `word`. `Forwarder::parse_by_proxy` reads the named form, and
        `Forwarder::parse` and `ClientTarget::parse` are as they were.
      - **The settings** are read in `config/src/node/proxy.rs` into `Node::routes()`. The default
        holds the three kinds, which `Routes::direct()` does not. A user with no proxy is held to
        the shared bounds alone. A proxy that is not empty is refused last, with "is not served
        yet", so every check before it is reached. A gate that the tests of `config` alone open
        lets them read a proxy, and task 15 deletes both. The rule of `outbound_proxy_for` is
        `Limit::ItemChoices`, a new limit, which the schema writes as `items.enum` with
        `uniqueItems`. The test of the rules and the restarts reads the change of
        `outbound_proxy` with the gate open, and checks that the gate closed refuses it.
      - **The named form (Q4 B).** The reader of `server.toml` gives `Unrouted`, which holds each
        entry of `forwarders` and of each `to` as read, and an encrypted entry that
        `Forwarder::parse` refused for no list alone as its text. `cross_file::routed` alone makes
        a `Server` of it: it selects the route of each entry, makes the named form where the route
        is SOCKS5, refuses QUIC and HTTP/3 through a proxy, a split, and a name under `onion` with
        addresses or on a route that is not SOCKS5, and only then holds each list to one kind and
        counts the limit of 8. The route of an entry with no list is selected on its name and port,
        `Target::of_named`, before `Forwarder::parse_by_proxy` makes it, so on any route but SOCKS5
        it keeps the words of today, whatever else it holds (review PS-X-001).
      - **An older generation (review PS-A-001, decisions 773 and 776).** `routed` takes `Judged`:
        `New`, `Running` or `History`. A listed entry under `onion`, which a build before this task
        took, is refused in a new generation: a change, a change that keeps it, a rollback to it,
        `load`, the adoption of a first start and `check_file`. The running generation, which
        `snapshot_of` reads at a start, serves it as before, with a warning that names the way out.
        So does the generation that a restore makes active: `check_file_of_running` and
        `check_set_of_running` in the restore, `snapshot_in`, and the adoption that records it,
        an `Adopt` over a generation that runs. No log is open while a restore runs, so
        `check_set_of_running` gives each such entry, `KeptOnion`, and the restore prints its
        warning in its report, in the preview and in the run (review PS-Y-002). The route of a
        named entry is selected on its scheme, name and port alone, `Target::of_named`, and its
        path is checked on a SOCKS5 route alone (review PS-Y-001). A generation of the history passes it, as ADR-349
        keeps the lists of proxies of older builds. Every other check of a route runs on every
        generation, with the `node.toml` of its own set.
      - **Who passes which routes.** `command::validate`, which `submit` and `snapshot_of` at the
        start run, `load` and `check_set`, the history included, pass the routes of the
        `node.toml` of their set. `Server::validate`, the check of one file, passes
        `Routes::direct()`. So do the readers of one stored file that do not see `node.toml`:
        `check_file` and `check_file_of_history`, which `tadoru config check`, `apply` and `edit`
        and the restore of an archive run, `setting_of`, the comparison and the refusal of a
        `PATCH` of `[[forward]]` (`command/blocks.rs`), the negative anchors that run, the notify
        list and the serial scheme of a rollback (review PS-A-005). Task 15 must give each of them the routes of the node where it can
        meet a named entry, or a named entry under a SOCKS5 proxy fails there.
      - **The boundary (Q6 A).** The routes are checked for the forwarders alone. A list, a
        request of ACME and the update check select the route of each URL at its request, and
        refuse a name under `onion` there.
      - **The refusals of a route** name `server.toml` and the entry, such as `forwarders[1]` or
        `forward[0].to[0]`, and show its scheme and host alone (Q5 A).
- [x] 15. `config` and `tadoru`: the switch. The refusal of task 14 goes, and the binary hands each
      caller the `Routes` of the revision and the credential. The binary depends on `outbound`
      since task 5 of `09-update-check.md`, whose check takes a `Way` of the routes and the
      password. This task still writes the live routes and credential into it. Docs:
      `manual/configuration.md` with the warning of decision 337, `manual/troubleshooting.md` and
      `manual/blocking.md`. `manual/query-log.md` and `manual/observability.md`: the column
      `upstream`, the `server` of a step and the label `upstream` can be `name:port`. The doc
      comments of `server` (`crates/api/src/routes/query_path.rs`) and of `upstream`
      (`crates/api/src/routes.rs`) say so too, and `manual/api.md` is written again (decision 675).
      Also `manual/cli.md` for the DNS client and the rotation with the
      server stopped, and `manual/encrypted-dns.md`. Tests:
      - with a proxy and the default kinds, a list and an order go through it, and a forwarder goes
        direct
      - with `forwarders` added, a forwarder goes through it
      - a host of the bypass list goes direct
      - a password stored for HTTP, past 255 bytes, then a revision to SOCKS5: each request fails
        with its message, and none goes direct
      - a clear for SOCKS5 with a user, and an unreadable secret with a user: each request fails,
        and none goes direct
      - a revision that removes the proxy under a named entry: refused
      - `tadoru acme rotate-account-key` with the server stopped, where the active generation and
        the editable checkout name different routes: it uses the routes of the active generation
        and the stored password. With an unreadable password and a SOCKS5 user, it looks up no
        destination and opens no direct socket. A command that passes `Way::direct()` fails this
        test (review AR-P-001) [about 350]

      Decided by decision 798 (Q2 B), and built in C2 below. The question was (decision 716, review
      PF-P-004): whether a route decides an answer, for
      the identity of the cache. Since task 11, `AnswerIdentity` holds the `Debug` text of each
      upstream of the ordinary list, and that text holds its route. These are the cases today:
      - A change of the route of the ordinary list moves the cache generation for every part,
        the parts of the forwards that do not validate too, and a snapshot of the old route does
        not load.
      - A change of the route of a `[[forward]]` alone leaves the identity as it is. A validating
        forward gets a new trust epoch, so its live answers are not read (task 12b). A snapshot
        written under the old route still passes the comparison of the identity, and can load
        into the part of that forward.
      - A change of the route of a `[[forward]]` that does not validate keeps its part of the
        cache, at epoch 0, and with it the failures that it holds for `failure_ttl` (review
        PF-A-101). So after a move from a proxy that refused to one that works, the names of the
        forward can still answer SERVFAIL from the failure cache until it expires. Task 15 needs a
        test for it: a forward that does not validate goes through a proxy A that refuses, and a
        reload to a working proxy B, with the same cache generation, must answer through B.
      - `Route`'s `Debug` hides the user, so a change from one user to another changes no text.
      - Task 15 decides whether the identity holds the route. Where it does, it holds the route
        that each forwarder selected, not the whole of `Forwarding.routes`. The routes of the
        lists, of ACME and of the update check must not make the cache of answers unreadable.

      As built (after the Codex plan pass, its review PW-P-001 to PW-P-010, and decision 798: Q1 A,
      Q2 B, Q3 A, Q4 deferred to the write path). Four commits, and the refusal of a proxy stays
      until the last, so no commit sends a request where its settings do not say.
      - **C1, the readers of one file.** `cross_file::Routing` is `Node(&Routes)` or `Deferred`.
        Deferred makes the named form of an entry with no list and judges no route, and keeps every
        check that needs none: the text of the named form, QUIC and HTTP/3 with no list, and a
        listed entry under `onion` by its judgment. The readers that take a value out of a text
        that a write took or will take defer: `setting_value_of` (`tadoru config show`), the
        comparison and the refusal of a `PATCH` of `[[forward]]`, the notify list, the serial
        scheme of a rollback, and the negative anchors that run. Those that read a generation that
        a write took judge it as the history, so a listed entry under `onion` that an older build
        left keeps them, with no warning (PW-P-007). `check_file` defers too, which the online
        `config apply` and `edit` run: the server judges the routes under the lock of its write
        (PW-P-003). `check_file_of_running` and `check_file_of_history` defer to the check of
        their sets. `check_file_routed` holds the file to the routes of a `node.toml`, and the
        stopped `config apply` and `edit` pass those of the active generation, read through the
        manager as its manifest records it, or of the config root where none is active. An active
        generation with no `node.toml`, or other bytes, is refused (PW-X-102). `config check`
        takes no lock and checks the file alone, `--alone` too (PW-X-103). `routes_of_node` is an
        error for a `node.toml` that does not read, and never the direct routes (PW-P-001).
      - **C2, the identity of the answers (Q2 B).** Each destination of a `[[forward]]` writes the
        route that it selects where that is a proxy, as each upstream of the ordinary list does. A
        direct one writes the bytes of before, so the form stays 6 and a snapshot of a server with
        no proxy still loads. A change of the route of a forwarder moves the generation of every
        part, so no failure held through an old proxy is read (PF-A-101). `Route`'s `Debug` says
        whether a user is set: a user set or taken away moves the identity, and another user or
        another password does not. The resets of decision 716 stay, and a test of another user on
        one proxy keeps the generation and moves the trust epoch.
      - **C3, the handles of the run.** `tadoru/src/outbound_ways.rs` holds the password of the
        forwarders, of the lists, of ACME and of the update check, and the routes of the revision
        in force. `Reload::commit` writes the routes before the publish that wakes ACME, and warns
        where a proxy with a user meets a password that cannot go with it, and so does each
        commit of the password, against the routes of then (PW-A-103). The secret task gives
        the password to every handle at each commit of the name, with a proxy set or none. The try
        reads the kind of the revision in force at the try, and the reload answer that of the
        moment after the commit (PW-P-008). `spawn_proxied` is gone. The forwarders take the
        routes of their node and the password of the run in `build_forwarding`. The way of the
        update check is written and read by nothing yet: task 7 of `09-update-check.md` hands it
        to its task.
      - **C4, the switch.** The refusal and its gate go. A pass over a list builds its way from the
        routes of the snapshot of its revision (`Refresher::new` takes the password alone), and a
        sweep that a revision overtakes ends at its next source and starts again under the new
        snapshot (decision 807). Admission, the last look at the revision before a fetch starts,
        comes after the read of the artifact: where another revision runs by then, the fetch does
        not start (`NotTheFile::Overtaken`, PW-Z-002), and the source waits the delay of a retry
        (PW-V-002). A revision after that look is not seen by the fetch (PW-V-005). The stopped
        `tadoru blocklist refresh` builds that snapshot from
        the node of the active generation (PW-P-002), and the stopped `tadoru acme
        rotate-account-key` takes the routes of the active generation and the stored password
        (AR-P-001). Both open the state root once, as a descriptor, and read the files of the
        configuration, the password and the stores of files through it (`Held`, PW-X-101).
        SQLite opens the lock of the claim and the ledger by a path that it resolves, so after
        those opens the command checks that the path still names the held directory, and refuses
        where it does not (`Held::verify`, PW-Z-001). A swap away and back between the open and
        the check is not caught: the open task 15a closes it. The stopped `tadoru secret
        set` of `outbound_proxy_password` holds the value to the kind of the active generation,
        read through the descriptor of the state root that it locked, as the manifest records the
        file (Q3, PW-P-006, PW-X-102). The refusal
        of a named entry off a SOCKS5 route names `outbound_proxy` and `forwarders` in
        `outbound_proxy_for` (Q1), and so does the refusal of a listed entry under `onion`.
      - **Not built here.** The tests of a lookup count the lookups where a fixture holds them: the
        lists, where a host of the bypass list is the control, the update check, and the crates of
        ACME and the resolver. The stopped rotation counts the connections of the two proxies and
        reads the refusal, because the lookup fixture of `acme` is private to that crate (PW-P-005).
- [ ] 15a. `state`, `config` and `tadoru`: database opens that keep the identity of the
      descriptor of the state root, so a swap of the state root during the open cannot pass. The
      stopped `tadoru acme rotate-account-key` and `tadoru blocklist refresh` hold the root by a
      descriptor, and SQLite resolves it to a path before it opens the lock of the claim and the
      ledger; `Held::verify` checks the path after the opens alone (review PW-Z-001, decision
      811). The opens also write before that check: the sweep of interrupted staging, a
      migration, the modes of the files and the record of a first boot, so a swapped root can be
      changed before the command refuses (review PW-V-001, decision 812). The fix sets the
      identity of each database before any change, and a refusal leaves both roots as they were.
      Tests: a swap between the resolution and the open, at a hook in `state::open`, a swap away
      and back, and each root unchanged after a refusal. [about 250]
- [ ] 16. `config`: the profile of the hidden resolver in the catalog of feature 05, with
      `needs: "socks5"`, after the evidence of the operator and a check of TLS through Tor. The
      route of the catalog marks it, and `manual/encrypted-dns.md` gains its example. Tests: the
      profile reads, and its entry passes the checks of task 14 under a SOCKS5 proxy. [about 100]

Notes for Zeus:

- 16 tasks: 1 of docs, 1 of an ADR, 14 of code and tests. Of high risk: 2 (an ADR), 3 to 6 (the
  route, the bytes of a proxy, from the network), and 8 to 15 (where the requests go, what an entry
  can name, and the credential). Of medium risk: 1, 7 and 16.
- Tasks 8 to 12 change each caller with no proxy, so no commit sends a request where its settings do
  not say. Task 15 turns the settings on, with every caller at once.
- Tasks 4 and 14 need `tadoru_core::Forwarder::parse`, which feature 03 moves there (its task 3).
- Task 11 needs the pool of `tcp://` of feature 05 (its task 14). The refusal of `h3://` follows
  feature 05 tasks 16 and 17. Task 13 needs the secret store of feature 07 (its tasks 7 and 8). Task
  16 needs the catalog of feature 05. Each waits where its need has not landed.
- The update check of feature 09 calls the connector with the kind `updates`, from its first
  request.
- The console needs task 15 for the fields, task 13 for the password, and task 16 for the profile.

## Testing

- **Each kind of request takes its route**, by one selector on its whole target, and the bypass list
  sends its hosts direct.
- **Each hop and each URL selects for itself**, and a list does not follow a redirect to another
  host through the proxy.
- **A proxy that cannot carry a request fails it**, and nothing goes direct.
- **Names go to the proxy**, and the machine looks up nothing for a request through it: each proxied
  test target is a name that cannot resolve here. A direct target resolves through a lookup fixture
  of the test, which no proxied target calls.
- **The pools keep each route apart**, so no request rides a connection of another route or of an
  old password.
- **A proxied connection has time for Tor**, and a slow handshake serves the next query.
- **A forwarder of QUIC through a proxy is refused**, and a plain one asks over TCP.
- **An onion service works through a SOCKS5 proxy**, nowhere else, and never through the DNS client.
- **The bytes of a proxy cannot panic the codec**, and no byte of a tunnel is lost.
- **No output holds the credential**, in plain form or in base64.
- **Controls.** With `outbound_proxy` empty, every request connects as today.

A new fuzz target, `proxy_reply`, holds the codec of SOCKS5, because its bytes come from the
network.

## References

- `04-blocking-and-first-deploy/02-atomic-list-compilation.md` - the fetch of a list.
- `08-encrypted-transports/04-encrypted-forwarders.md` - the encrypted forwarders and their
  addresses.
- `08-encrypted-transports/06-acme.md` - the requests to the authority.
- `11-console-parity/03-dns-client.md` - the DNS client, which stays direct.
- `11-console-parity/05-resolver-and-forwarders.md` - `tcp://` and the catalog of forwarders.
- `11-console-parity/07-web-service.md` - the secrets of a node.
- ADR-001, ADR-012 and ADR-343 in `00-project/02-decisions.md`.
- `tadoru-console/docs/07-parity/00-phase.md` - the Listening tab of This node.
- [RFC 1928](https://datatracker.ietf.org/doc/html/rfc1928),
  [RFC 1929](https://datatracker.ietf.org/doc/html/rfc1929),
  [RFC 7617](https://datatracker.ietf.org/doc/html/rfc7617) and
  [RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686).
- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110).
