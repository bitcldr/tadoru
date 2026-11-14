# DNS over HTTPS

Tracked in [#66](https://github.com/bitcldr/tadoru/issues/66).

## What

The server answers DNS over HTTPS (DoH, DNS messages inside HTTP requests over TLS) on the
addresses in `https_listen`, port 443 by default. One listener speaks HTTP/1.1 and HTTP/2. The
client picks one with ALPN
([Application-Layer Protocol Negotiation](https://datatracker.ietf.org/doc/html/rfc7301)) in the
TLS handshake.

The certificate is the one that DoT (DNS over TLS, `01-dot.md`) serves. It comes from the same
two files and the same reload.

Two more listeners carry the same requests without TLS, for a reverse proxy in front of the
server. `http_listen` takes plain HTTP on a TCP address. `http_socket` takes plain HTTP on a Unix
domain socket in the runtime directory. The proxy holds the TLS session with the client and names
the client in a header. These two listeners serve a proxy and nobody else.

The URL path is `/dns-query` by default. A query arrives as a GET with a `dns` parameter or as a
POST with the message as its body. The answer carries a cache lifetime from the TTL (time to
live) of its records.

## Why

Some clients speak DoH alone. Firefox, Chrome and the Apple platforms ask for a URL, not a host
name on port 853. A network that blocks port 853 lets port 443 through, because the web needs it.
A phone on such a network reaches this server only over DoH.

Many homelabs already run a reverse proxy, such as Caddy, nginx or Traefik. It holds the
certificate for every service on one host name and one port 443. Without the plain mode, the
operator has to give this server a second public port, or a second certificate. Without the
header, every query through the proxy looks like one client, the proxy itself. Then the access
list, the rate limit and the per-client policy all see one address.

## Spec

[RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) defines DoH. The rules below bind a
server. The rules for a client belong to feature 04. Where this list says that the RFC asks for a
thing, the RFC words it as a recommendation rather than as a must.

### The request

- A server must implement both GET and POST (section 4.1).
- A POST carries the DNS message as its body. The `Content-Type` header names the media type
  (section 4.1).
- A GET carries the message in the `dns` variable of the URI (Uniform Resource Identifier)
  template. The value is base64url ([RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648)
  section 5), and padding characters must not be present (section 4.1).
- The server chooses its URI template. Clients find it by configuration. The examples of the RFC
  use the path `/dns-query` (section 4.1.1).
- The RFC asks a client to send the DNS ID 0 in every request, which helps an HTTP cache
  (section 4.1). The server answers with the ID the query carried, as on every transport.

### The response and its errors

- Any valid DNS response goes back with a 2xx status, whatever its response code. A SERVFAIL
  answer is a 200 (section 4.2.1).
- A status outside 2xx carries no DNS answer. The client treats it as any HTTP client does
  (section 4.2.1). The RFC names 415 for an unknown media type and 406 for an `Accept` the
  server cannot meet.

### HTTP itself

- DoH must use the `https` URI scheme (section 5).
- The RFC asks for HTTP/2 ([RFC 9113](https://datatracker.ietf.org/doc/html/rfc9113)) as the
  lowest version (section 5.2). HTTP/1.1 carries DoH as well, with less parallel work on one
  connection.

### Caching

- The server must give each response an explicit freshness lifetime
  ([RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) section 4.2). Without one, an HTTP
  cache can choose its own lifetime (RFC 8484 section 5.1).
- The lifetime must not be more than the smallest TTL in the answer section. The RFC asks for a
  lifetime equal to that TTL (section 5.1).
- A response can have an empty answer section and an SOA (start of authority) record in the
  authority section. Its lifetime must not be past the MINIMUM field of that SOA (section 5.1).
  [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) defines that field for denials.

### The media type

- `application/dns-message` is one DNS message in the wire format of RFC 1035 section 4.2.1. It
  has no two-octet length field, unlike DoT (section 6).
- A message is at most 65535 octets (section 6).
- The server must ignore the UDP payload size of an EDNS (Extension Mechanisms for DNS,
  [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)) option in the request (section 6).
  HTTP has no datagram limit, so the server never truncates for it.

### What the RFC leaves to feature 05

Padding of the messages belongs to feature 05, for every encrypted transport. This file sends
what the pipeline writes.

## Design

### Where the code lives

The DoH adapter is `crates/server/src/https.rs`, beside `tls.rs` of `01-dot.md`. It serves HTTP
with hyper directly, through `hyper_util::server::conn::auto`, which reads the version from ALPN
or from the first octets. The request handler turns a request into a query, calls
`DnsService::handle`, and turns the answer into a response. The pipeline reads
`Transport::Https`, which `core` already has.

Rejected: axum. ADR-001 keeps axum to the management API and out of the DNS path. The adapter has
one path and two methods, so a router gives it nothing.

The workspace adds the `http2` feature to `hyper`, and `server-auto` and `http2` to `hyper-util`.
`server` gains `hyper`, `hyper-util`, `http-body-util` and `tokio-rustls` as dependencies. No new
crate enters the workspace.

The reading of a request is a pure function in `crates/server/src/https/request.rs`. It takes the
method, the URI, the headers and the body, and it returns a query or a refusal with its status.
It does no IO, so a fuzz target reaches it (`crates/server/fuzz/`, target `doh_request`).

### Configuration

Six new entries in `node.toml`. They belong to this machine, as the entries of DoT do.

| Setting              | Default             | What it does                                                 |
| -------------------- | ------------------- | ------------------------------------------------------------ |
| `https_listen`       | `[]`                | Addresses that answer DoH. The port defaults to 443          |
| `http_listen`        | `[]`                | Addresses that answer plain HTTP from a proxy. Port 8053     |
| `http_socket`        | `false`             | Plain HTTP from a proxy on `doh.sock` in the runtime root    |
| `http_path`          | `"/dns-query"`      | The URL path of every HTTP listener                          |
| `http_trust`         | `[]`                | Proxies whose client header this server believes             |
| `http_client_header` | `"X-Forwarded-For"` | The header a proxy names the client in                       |

`https_listen` and `http_listen` take the same entries as `listen`, with the same refusals: a
name, a wildcard address and port zero. No address and port can be in two of `listen`,
`tls_listen`, `https_listen` and `http_listen`, because one TCP port serves one protocol.

A non-empty `https_listen` needs `tls_certificate_file` and `tls_private_key_file`, the same rule
as `tls_listen`. Feature 06 relaxes it for both.

`http_path` must start with `/` and hold no `?`, `#` or space. A revision with another value is
refused.

`http_trust` takes addresses and subnets, up to 64, through `check::not_a_mapped_range`, as
every list of client rules does. `http_client_header` must be a valid header name.

**Superseded in part by ADR-342:** the clause "as every list of client rules does". `http_trust`
also takes deny entries, which start with `!`, and the entry with the longest prefix decides. A list
whose allow entries hold every address of a family is refused, as `api_trust` and
`proxy_protocol_from` are. So a list such as `["0.0.0.0/0"]`, which loaded before task 7 of
11.06, stopped loading with that build (`11-console-parity/06-transport-settings.md`, "Deny
entries"). A restore still takes such a list in a generation of the history, and a rollback to it
refuses it (ADR-349). Since task 5b of 11.06 (ADR-349), every public address of a family is
refused too, such as `["2000::/4"]`.

No entry says whether a peer on `doh.sock` is trusted. The file mode of the socket decides who
can connect, so whoever connects is the proxy.

### The socket of the plain mode

A Unix domain socket needs no port and no firewall rule. The proxy and the server sit on one
machine in most homelabs. The kernel then decides who connects, through the file mode.

The socket is `doh.sock` in the runtime root (`/run/tadoru` on Linux and in Docker), beside
`api.sock`. A fixed name in a fixed place keeps a path out of the configuration. It is a
different file from `api.sock`, so a proxy that reaches DNS does not reach the management API.

The server creates the file with mode `0o660`. The group is the group of the server process. The
operator adds the proxy user to that group. A file of that name from an earlier process is
removed before the bind, where nothing answers a connect to it. Where something answers, the bind
fails as a held port fails, and the revision is refused.

A socket peer has no address. `Observed` needs one, so a request on the socket reports
`127.0.0.1:0` as the client and as `arrived_on`. The value says "this machine" and port 0 says "no
port". A request on the socket must carry the client header, so no decision ever reads that
value. Rejected: an `Option` in `Observed::client`. Every reader of the type then handles a case
that only one listener makes.

### Who asked, behind a proxy

A proxy sends every query from its own address. The real client is in the header. This server
believes the header only from a peer it trusts, which is the rule of ADR-033 for a claim.

1. A peer on `doh.sock`, or a peer in `http_trust`, is trusted.
2. From a trusted peer, the server reads the last entry of the last `http_client_header` field.
   A proxy appends the address it saw, so the last entry is the one this proxy wrote. The earlier
   entries came from the client, who can write anything.
3. A trusted peer that sends no header, or a value that is not one address, gets 400. A proxy set
   up wrong then shows at once, rather than as one client with the address of the proxy. The
   compatible form `::192.0.2.1` is not one address here, and `::` and `::1` are.
4. `http_listen` and `doh.sock` answer 403 to a peer that is not trusted. They exist for a proxy,
   and a plain listener open to anybody is plain DNS with more steps.
5. `https_listen` reads the header from a trusted peer and ignores it from everybody else. A peer
   on that listener that is not trusted is a client, and its own address is the client.

The claimed address goes into a new field of `Delegated` in `core`, beside `client_subnet`. Its
builder is `Delegated::with_client_address`, and its accessor is `client_address`. The builder of
the subnet becomes `with_client_subnet`, so the two pairs read the same. `QueryContext` carries
the address from the adapter to the pipeline in its field `client_address`. The adapter fills
it through `QueryContext::with_client_address`, which converts a mapped IPv6 address to IPv4. The
`Observed` part keeps the address of the proxy. The query also carries `Relays` of feature 07:
the sender, the name of the header where it read one, or `Relays::UnixSocket` for `doh.sock`.
`handle` checks them against the policy that admits the query. So a revision of `http_trust` or of
`http_client_header` refuses a claim that the old policy accepted. Feature 07 fills the same
fields from a PROXY protocol header.
Where feature 07 read a PROXY header first, `http_trust` is checked against the source that the
header named, because that source is the HTTP sender.

Where the claimed address is present, the pipeline reads it in place of the socket address for
four things:

- the access list, `encrypted_allow_recursion`
- the rate limits of `05-recursive-resolver/07-rate-limiting.md`
- the client of `Clients::of_identity`, after the subnet of a trusted EDNS Client Subnet, which
  comes first as today
- the `client` column of the query log

The test of `ecs_trust` reads the claimed address too, because the proxy forwards the request
of the client behind it.

The code found three more readers of the client address, and each one reads the claimed address as
well. Each asks who the client is, the question the claim answers. The `bypass` list of blocking is
one, or a bypassed laptop behind the proxy is blocked. The address that a forwarded query carries
in its own client subnet option is another. The hold after a costly failure is the third, which is
a rate limit of `07-rate-limiting.md`. `QueryContext::client_ip` answers for all of them: the claimed
address where there is one, and the sender otherwise. The connection cap reads `client`, the
sender.

The connection cap of the rate limiter reads the HTTP sender, because a connection belongs to
the proxy. The sender is the socket peer, or the source that a PROXY header of feature 07 named.
A sender in `http_trust` is exempt from that per-client cap, because it carries the connections of
many clients. The cap of the listener, 1000 connections, still applies.

Rejected: `Forwarded` of [RFC 7239](https://datatracker.ietf.org/doc/html/rfc7239). Its values
carry quoted IPv6 addresses, ports and names that hide an address. Caddy and Traefik send
`X-Forwarded-For` by default, and nginx sends it with one line of its configuration. An operator
whose proxy sends `X-Real-IP` names that header, because one address is a list of one entry.

### The transport and the access list

Every HTTP listener reports `Transport::Https`. So the query log, the metric labels and the
access list say `https`, and `encrypted_allow_recursion` decides recursion. On `http_listen` and
`doh.sock` the operator vouches for the TLS between client and proxy, because only a trusted proxy
reaches them.

Rejected: a new `Transport::Http` variant. It names the leg between proxy and server, which the
client never sees. It also needs a rule for which access list it reads, and the answer is the
encrypted one in every setup this file serves.

The guard of `01-dot.md` holds for every HTTP listener. HTTP runs over TCP, and the TCP handshake
proves that the client owns its address. So nobody forges a source through these listeners.

### Reading a request

The handler checks a request in this order, and the first failure answers:

| Check                                                         | Status |
| ------------------------------------------------------------- | ------ |
| The peer is trusted, on `http_listen` and `doh.sock`          | 403    |
| The path equals `http_path`                                   | 404    |
| The method is GET or POST                                     | 405    |
| A trusted peer names the client in one address                | 400    |
| The help page: a GET, no variable `dns`, `Accept` prefers HTML | 200    |
| `Accept` is absent or allows `application/dns-message`        | 406    |
| A POST has `Content-Type: application/dns-message`            | 415    |
| A POST body is at most 65535 octets                           | 413    |
| A GET has exactly one `dns` parameter, valid base64url        | 400    |
| The decoded query is at least 12 octets, one DNS header       | 400    |

A 405 carries `Allow: GET, POST`. An `Accept` of `*/*` or `application/*` allows the media type.
The row of the help page answers with the page and not a refusal, and `http_help_page = false`
leaves it out (`11-console-parity/07-web-service.md`, "The help page of DoH").
Other query parameters of a GET are ignored, because a client can add one to defeat a cache.

The base64url decoder is in `request.rs`, about 40 lines. It refuses padding, a character
outside the alphabet, and trailing bits that are not zero. That last rule makes each query one
string, so a cache never holds two keys for one query. Rejected: the `base64` crate. The adapter
needs decoding alone, for one alphabet, and a strict decoder is short.

The body is read under a limit of 65535 octets and a deadline of 10 seconds. A client that sends
one octet per second holds the request for 10 seconds at most, as on TCP.

### Answering

The handler calls `DnsService::handle` with the decoded octets. `max_udp_payload` is ignored on a
stream transport already, which section 6 asks for. The outcome maps to a response:

- `Response::Answered`: status 200 and the answer as the body.
- `Response::AnsweredThenClose`: status 200, then the connection closes. `handle` closes the
  `ConnectionGate` of feature 07 before it returns. HTTP/1.1 sends `Connection: close`. HTTP/2
  sends GOAWAY through the graceful shutdown of hyper, so the queries admitted before it finish.
  A stream that reaches `handle` later gets a reset, and no answer.
- `Response::Close`: the stream gets a reset and no answer, and the connection drains, as
  feature 07 describes.
- `Response::Drop`: status 400 with no body. The pipeline drops a query it cannot read, and a
  dropped stream on HTTP is a client that waits for its own timeout.

A 200 carries three headers. `Content-Type` is `application/dns-message`. `Content-Length` is the
length of the answer. `Cache-Control` is `private, max-age=N`, and the next part says how N is
found.

### The cache lifetime

`max-age` is the smallest TTL in the answer section. With an empty answer section, it is the
smaller of the TTL and the MINIMUM field of the first SOA record in the authority section. With
neither, it is 0. That covers SERVFAIL, REFUSED and a denial with no SOA.

A new function `dns_proto::freshness` reads these from the answer octets. It walks the records,
skips each name and reads only the TTL and the SOA MINIMUM field. It allocates nothing. It is a
fact about a DNS message, so it belongs in `dns-proto` and needs no HTTP. `server` gains
`dns-proto` as a dependency for it. A fuzz target `freshness` in `crates/dns-proto/fuzz/` holds it
to the rule that it never panics.

Rejected: a lifetime in `Response`. The pipeline knows the TTLs before it writes the octets. But
the change reaches every transport, and UDP and TCP read nothing from it. Rejected too: a full
`Message::parse` of every answer, which allocates a record for each one to read a number.

`private` keeps the answer out of a shared cache, such as one in the reverse proxy. An answer
here depends on who asked: a group policy blocks a name for one client and not for another
(ADR-015). A shared cache keyed by URL alone serves one client the answer of another. The client
cache of a browser is private and keeps the benefit. Rejected: `no-store`. It throws away a
lifetime that the RFC asks for, and the cache of the client is safe.

### The connection

The accept loop is the one of `tls.rs`, with the same budget and order. The client cap comes
first, then the listener cap of 1000, then the TLS handshake under a deadline of 10 seconds. The
plain listeners skip the handshake. `http_listen` checks trust right after the accept, so a peer
that is not trusted costs no request parse. That peer still gets its 403 as an HTTP answer, so the
proxy log shows the reason.

The TLS configuration is a second `rustls::ServerConfig`, built in `certificates.rs` beside the
one of DoT. It has its own `ArcSwap` and its own store of sessions (ADR-175). A certificate
change of `01-dot.md` rebuilds both configurations from the one key and publishes each. So one
reload serves both listeners, and no session from one listener resumes on the other.
The DoH configuration offers ALPN `h2` and `http/1.1`, in that order. A client that offers no
ALPN gets HTTP/1.1. A client that offers only `dot` fails the handshake. Versions, cipher suites,
resumption and early data are those of DoT.

HTTP/2 limits:

- 100 streams at once per connection, the `MAX_IN_FLIGHT` of `tcp.rs`. A client past it waits
  for a stream, which is the backpressure.
- A header list of at most 16 KiB. A GET of a query too big for it goes by POST.
- The bound of hyper on streams that a client resets stays at its default. It is the guard
  against the rapid reset attack.

HTTP/1.1 serves one request at a time per connection, as hyper does. A client that wants
parallel queries opens more connections, inside the per-client cap.

The idle timeout is 30 seconds, the value of DoT, for the same phone. The connection task counts
the requests in flight and notes the time of the last one. When its sleep ends, it reads that time
again. A request that started and ended meanwhile moved the moment of idleness, so the task
sleeps again. The timeout measures idleness and not the age of the connection. At 30 seconds with
none in flight, it calls `close` on the `ConnectionGate` of feature 07. It then calls the graceful
shutdown of the connection. A request that reaches `handle` after `close` gets a reset. The time to
read a request header is 30 seconds, the idle timeout. The plan said 10. But hyper starts the
header timer whenever it waits for a request head, the wait for the next request of a kept-alive
HTTP/1.1 connection as well, so 10 seconds closed a phone's connection at 10 seconds. The test of
the idle timeout found it. The shutdown of a connection has a fixed allowance, `SHUTDOWN_BOUND`
of `https.rs`, 10 seconds, which the next paragraph describes. It does not depend on
`tcp_write_timeout_seconds`.

Every graceful shutdown of an HTTP/2 connection has a hard bound. The graceful shutdown of hyper
1.11.0 calls that of h2, which sends a GOAWAY and a PING. h2 0.4.15 sends the final GOAWAY only
after the PING acknowledgment arrives (`src/proto/connection.rs`). A peer that never acknowledges it
keeps the connection open, with no stream left. So the connection task fixes a bound at the start of
the shutdown. The bound is `SHUTDOWN_BOUND`, 10 seconds, after the later of two instants: the start,
and the value that `ConnectionGate::close` returns. That value is the latest deadline of an admitted
query. `close` also ends admission, so no query enters after the bound is fixed.

A revision does not move the bound. The task keeps polling the hyper connection until it ends or
the bound passes. At the bound, the task drops the connection, which closes the socket and
releases the connection permit. The idle timeout, `AnsweredThenClose` and the drain of feature 07
all use this one shutdown. Rejected: the graceful shutdown alone, which trusts the peer to end it.

### Metrics and the descriptor budget

`dns_tcp_connections_open` gains the label value `https` for every HTTP listener.
`dns_https_responses_total` counts responses, with a `status` label. A count of 403 or 400 is how
an operator finds a client or a proxy set up wrong. A count of 408 is a client too slow to send its
body. The handshake failures go to
`dns_tls_handshake_failures_total` of `01-dot.md`.

Each HTTP listener costs what a TCP listener costs: 1000 connections and its own socket. The
packaging test counts an address of `https_listen` and `http_listen` among its four, and
`doh.sock` as one more. `packaging/` needs no new number while the total stays at four.

## Tasks

- [x] `dns_proto::freshness` with its unit tests: the smallest answer TTL, the SOA rule for an
      empty answer, and 0 for neither. The fuzz target `freshness` and its seeds come in the same
      commit. A message it cannot read is 0 as well. The target holds the walk to the records
      that `Message::parse` reads, wherever it reads them. Both fuzz workflows run it.
- [x] `Delegated::with_client_address` and `client_address` in `core`, and the rename of
      `claiming` to `with_client_subnet`. `QueryContext::client_address` carries the claim.
      The pipeline reads it for the access list, the rate limits, `Clients::of_identity`, the
      `ecs_trust` test and the query log. A test per reader sends one query with a claim and
      holds the reader to the claimed address. `QueryContext::client_ip` is the one reader of
      both fields, and the bypass list, the outgoing client subnet and the hold after a failure
      read it too. The first two have a test of their own. The hold does not, because it needs a
      resolution that outlasts its deadline, and it reads the same `client_ip`. `with_client_subnet` became a builder on a `Delegated` value, beside
      `with_client_address`, so one query can carry both claims.
- [x] `node.toml` reads `https_listen`, `http_listen`, `http_socket`, `http_path`, `http_trust`
      and `http_client_header`, with the refusals of the Configuration section. A test per
      refusal. `manual/configuration.md` gains all six in the same commit. `raw::Node` feeds the
      API schema, so `manual/api.md` is regenerated in that commit too. Until the listener task
      lands, the preflight of the binary refuses a non-empty `https_listen` or `http_listen` and
      `http_socket = true`, as it did for `tls_listen`. The listener task removes that refusal.
      One reader, `tcp_addresses`, now checks `tls_listen`, `https_listen` and `http_listen`, so
      the three refuse alike and name the list an address collides with.
- [x] `crates/server/src/https/request.rs`: the checks of the request table and the base64url
      decoder. A unit test per row of the table. A test holds that a padded value and one with
      trailing bits set are refused. `request::read` takes the method, the URI, the headers, the
      body and `Rules`: the path, the client header, whether the peer is trusted, and whether the
      listener serves a proxy alone. The decoded message of a GET is held to 65535 octets as a
      POST body is, with 413. An `Accept` entry with a weight of zero does not allow the media
      type (RFC 9110 section 12.4.2). The workspace names `http`, which hyper already brought into
      the lock.
- [x] The fuzz target `doh_request` in `crates/server/fuzz/`, with seeds for a GET and a POST.
      The fuzz workflow of `.github/workflows/` gains it. A third seed is a POST from a trusted
      proxy with its client header, and a fourth a POST padded one octet past 65535. Two bits of
      the first octet pad the body, because libFuzzer gives an input 4096 octets by default and
      the limit is past that. Both fuzz workflows run it. Beside the rule that it never
      panics, the target holds an accepted GET to the one encoding of its message, which found a
      decoder with its trailing-bits rule taken out in under 90 seconds.
- [x] `crates/server/src/https.rs`: the accept loop, the handshake, ALPN, the HTTP/2 limits and
      the idle timeout (needs `tls.rs` and the certificate rebuild from file 01). A test
      sends one query by GET and one by POST over HTTP/2 and over HTTP/1.1, and holds the
      answers to the TCP answers. `tls::config_offering` builds both configurations, so DoT and
      DoH differ in ALPN alone, and `tls::accept_tls` is the one handshake of both, with its
      failure count. A test holds the idle timeout over both versions, and found the header
      timer of hyper closing HTTP/1.1 at 10 seconds; the Connection section says why it is 30.
      More tests hold the refusal of a client that offers only `dot` and a refusal's status
      with `Allow`. Every shutdown is bounded at 10 seconds now, and the `ConnectionGate` of
      feature 07 joins that bound with its later tasks. The certificate of a revision reaches
      this listener with the listener-set task.
- [x] The response headers. A test holds `max-age` to the smallest TTL of a three-record answer,
      to the SOA rule for NXDOMAIN, and to 0 for SERVFAIL. Every 200 carries `private`. The one
      builder of a 200 sets the header, so no answer leaves without it, and the HTTP/2 test holds
      the lifetime of a served answer as well. `server` gains `dns-proto` as a dependency for it.
- [x] The rate-limit refusal closes the connection. A test holds HTTP/1.1 to `Connection: close`
      and HTTP/2 to a GOAWAY after the answer. Both hold that the answer is a bare REFUSED that
      arrives, and that the connection then ends with the client still holding it open. Over
      HTTP/2 the client's connection ends with `Ok`, which hyper gives after a GOAWAY and not for
      a broken socket, inside 5 seconds, well before the idle timeout of 30. Each test fails with
      its own half of the close taken out, which ties the end to the rate limit's signal.
- [x] The bound of the graceful shutdown. A raw HTTP/2 peer reads every answer but never
      acknowledges the shutdown PING. A test holds that the connection closes at the bound and
      that its permit returns, after the idle timeout and after `AnsweredThenClose`. The peer
      speaks the frames itself over an in-memory stream, because an HTTP/2 client always
      acknowledges a PING, and it acknowledges the server's SETTINGS so that only the PING goes
      unanswered. Both tests fail with the bound taken out. The bound starts at the start of the
      shutdown. The later of that and the deadline that `ConnectionGate::close` returns comes
      with feature 07, which builds the gate.
- [x] Admission after a shutdown. A raw HTTP/2 peer waits for the idle shutdown, withholds the
      PING acknowledgment, and sends a GET 9 seconds later. The GET gets a reset, and the
      connection closes at the bound. A second peer pauses a POST in its body, and a rate-limited
      query on another stream gets `AnsweredThenClose`. The POST then ends its body and gets a
      reset. The gate is a flag of the connection in `https.rs` for now, set when a shutdown
      starts and read just before `DnsService::handle`. A rate-limited answer sets it before it
      returns, so no request slips in before the connection task wakes. A request past the gate
      fails its service, and hyper resets its stream with `REFUSED_STREAM`, which RFC 9113
      section 8.7 gives a request the server did not process. An HTTP/1.1 request at the gate gets
      503 with `Connection: close` instead, because a service error there closes the connection
      with no response. That path has no test: it needs a request whose header hyper was reading
      as the idle shutdown started. The `ConnectionGate` of feature 07 takes the flag's place. Both
      tests fail with the check taken out, and with `INTERNAL_ERROR` as the reason.
- [x] `http_listen` and `http_trust`. A test holds a trusted peer with the header to the claimed
      address in the query log, a trusted peer with no header to 400, and any other peer to 403.
      `https::serve_plain_bound` serves it, HTTP/1.1 and HTTP/2 with prior knowledge, with no TLS.
      The exemption of a trusted sender from the per-client connection cap landed here too:
      `tcp::accept_loop` takes a test of which senders are exempt, and
      `rate::Permit::uncounted_connection` is the permit of one. A test holds a trusted proxy to
      two connections under a cap of one on the HTTPS listener, where an ordinary client loses
      its second. An untrusted peer of the plain listener gets a fixed `403 Forbidden` the moment
      it connects, and nothing it sends is parsed. Review found the first version letting hyper
      read its request first, which let a stranger hold a slot with a slow header.
- [x] `doh.sock` in the runtime root, with mode `0o660`, the removal of a stale file, and the
      refusal of a file that answers. A test runs a query through it with the header.
      `https::bind_socket` is synchronous, for the preflight. It binds the socket inside a fresh
      private directory of mode 0700, sets its mode, and renames it into place, the way the
      management socket is claimed. So nobody but the server's user reaches it before its mode
      is set, and nothing unlinks a live name. A stale file is replaced by that rename rather
      than removed first. The private directory is one `mkdir` made, so nothing else that stands
      at a name is touched. The probe of a live socket does not block, so a listener with a full
      queue of connections cannot hang the preflight. `serve_socket_bound` holds the cap of 1000
      connections and counts no client, because every peer is the proxy. Review found the window
      before the mode, the blocking probe and a removal of whatever stood at the private name.
- [x] The listener set of `tadoru/src/listeners.rs` binds every HTTP listener in the preflight
      and serves it after the revision publishes. The interim refusal of the three settings is
      gone. A certificate builds two configurations, one per transport, which differ in ALPN and
      keep their own ticket keys, and a change of files stores both, at a revision and at a
      read of the watch of the files. The settings of the HTTP listeners are one `ArcSwap` that each commit stores,
      so a new path or a new proxy list needs no new listener. `doh.sock` is keyed by its kind
      alone among the running listeners. A test holds the three answering after a commit and
      stopping when a revision drops them, and a second the certificate change reaching DoH.
- [x] The metrics and the packaging count. `dns_https_responses_total` counts every response by
      `status` through one function, the fixed 403 of a proxy listener included. A stream reset
      is not a response, so it is not counted, and neither is a response hyper writes itself
      for a request it cannot parse. A test runs a listener and a client on one thread inside a
      local recorder, so it holds the wiring rather than the counting function alone. The packaging test and the unit count the three
      HTTP listeners among the four, and `LimitNOFILE` stays.
- [x] `manual/encrypted-dns.md` gains DoH: the URL a browser takes, a Caddy and an nginx example
      for the plain mode, and the group a proxy user joins for `doh.sock`. It says that the plain
      listeners serve a trusted proxy alone. `manual/troubleshooting.md` gains the 400, 403 and
      406 answers and what each means.
- [x] `docs/00-project/03-rfc-index.md`: RFC 8484 moved to `partial` with the first answer. The
      plan moved it to `done` with the last task above. It stays at `partial` instead, as RFC 7858
      does in `01-dot.md`. Every rule of the Spec section binds a server, and every one of them
      landed, but the rules for a client did not. Feature 04 builds that client and moves the row
      to `done`. Feature 04 built the client, with a POST and ID 0, the status and type checks,
      the `Age` adjustment and the body limit, and the row is `done` since then. RFC 9113 and RFC
      9111 gained rows at `partial`, and this file owns them. Of RFC
      9113, Tadoru owns the HTTP/2 limits of "The connection" above, and hyper implements the
      protocol.
      Of RFC 9111, Tadoru sends an explicit freshness lifetime (section 4.2) with `private`
      (section 5.2.2.7), and holds no HTTP cache. The RFC 4648 row of phase 07 adds phase 08,
      for the strict base64url decoder of section 5 in `request.rs`. It stays at `partial`,
      because the code implements the encodings it needs, and not every part of the RFC.
- [ ] The live check: Firefox on mobile data with the DoH URL of this server opens a page. The
      query log shows `https` (needs a public host name and its certificate).
- [x] The idle timeout of a connection measures idleness, not age. `serve_http` read the moment
      of idleness only when its sleep started, and closed at that moment if nothing was in
      flight, so a client that asked every 15 seconds lost its connection 30 seconds after it
      opened. The sleep now looks at the clock again when it ends, as `api::tcp` does. The test
      `a_connection_that_is_asked_often_stays_open_and_an_idle_one_closes` asks every third of the
      idle timeout across two timeouts, over HTTP/1.1 and HTTP/2, and the connection stays open.
      Its control stops asking, and the connection closes a whole timeout after the last answer.
      Over HTTP/1.1 the header timer of hyper does that close, so only the HTTP/2 control tests
      the close of the loop in `serve_http`. The paused clock of tokio decides both. Found by the review of the TCP doors of the
      management API.

## Testing

**Unit and integration, in `cargo test`.**

- One query by GET and by POST, over HTTP/2 and HTTP/1.1, gets the answer TCP gets, with
  `transport = "https"` in the query log.
- Ten queries on one HTTP/2 connection, the first slow, get ten answers, and the slow one is last.
- Each row of the request table answers its status, and nothing reaches the pipeline.
- A GET with the ID 0 and a GET with ID 4660 for the same name both answer, each with its own ID.
- `max-age` follows the three cache rules, and `Cache-Control` is always `private`.
- A client that offers ALPN `dot` alone fails the handshake. A client with no ALPN gets HTTP/1.1.
- A trusted proxy that names a client outside `encrypted_allow_recursion` gets REFUSED for it,
  and a client inside it gets an answer through the same proxy.
- A header with two entries from a trusted proxy decides by the last entry.
- A client header from a peer outside `http_trust` on `https_listen` changes nothing.
- A connection idle for 30 seconds closes. A connection that a client asks every 10 seconds stays
  open across two timeouts.

**Fuzzing.** `doh_request` in `crates/server/fuzz/` and `freshness` in `crates/dns-proto/fuzz/`.

```bash
cargo +nightly fuzz run doh_request fuzz/seeds/doh_request -- -runs=0
```

**Live, against a running server.** curl speaks both versions. dig 9.18 and later speaks DoH.

```bash
curl --http2 -H 'accept: application/dns-message' \
  'https://dns.example.net/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE' | xxd
dig +https @dns.example.net example.com A
kdig +https=/dns-query @192.168.1.2 example.com A
```

**Behind a proxy.** Caddy with `reverse_proxy unix//run/tadoru/doh.sock` serves the URL. The
query log shows the address of the client, not the address of Caddy.

## References

- [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) - DNS Queries over HTTPS (DoH).
  Section 4.1 is the request, section 4.2.1 the errors, section 5.1 the cache, section 6 the
  media type.
- [RFC 9113](https://datatracker.ietf.org/doc/html/rfc9113) - HTTP/2.
- [RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112) - HTTP/1.1.
- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) - HTTP Semantics, the status codes.
- [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) - HTTP Caching. Section 4.2 is the
  freshness lifetime.
- [RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) - Base16, Base32 and Base64. Section 5
  is base64url.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) - Negative caching, the SOA MINIMUM.
- [RFC 7239](https://datatracker.ietf.org/doc/html/rfc7239) - the `Forwarded` header, which this
  file does not read.
- [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301) - the ALPN extension of TLS.
- `01-dot.md` - the TLS listener, the certificate and `encrypted_allow_recursion`.
- `05-recursive-resolver/07-rate-limiting.md` - the rate limits that read the claimed address.
- `04-blocking-and-first-deploy/05-client-identity.md` - the three parts of an identity.
