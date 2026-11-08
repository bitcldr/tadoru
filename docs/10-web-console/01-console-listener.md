# The Console Listener

Tracked in [#356](https://github.com/Tadoru-DNS/tadoru/issues/356).

## What

The management API gets two network listeners. Each one carries TLS (Transport Layer Security).

- `console_listen` serves the web console and the API routes on one origin. The browser loads the
  pages from `/` and calls `/api` on the same address. So the server needs no CORS
  ([cross-origin resource sharing](https://en.wikipedia.org/wiki/Cross-origin_resource_sharing)).
- `api_listen` serves the API routes alone, for a script on another host.
- Both settings are lists in `node.toml`, and both are empty by default. An empty list binds no
  port.
- Both serve the one certificate of the node, from files or from ACME (Automatic Certificate
  Management Environment, [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555)). Neither one
  shares an address with DNS over HTTPS.
- The console files are inside the binary, behind the Cargo feature `console`. They come from one
  pinned release of `tadoru-console`. The build checks the release by its SHA-256.
- Each page has a strict content security policy (CSP). The policy carries the hashes that the
  console build writes to `csp-hashes.json`.
- A request over TCP gets none of the trust of the socket. Every door checks the role of a route
  before it reads a body. Failed attempts count per address. `api_trust` names the reverse proxies
  whose client header the server believes.

This file uses the word door for one way into the API: the socket `api.sock`, an address of
`api_listen`, or an address of `console_listen`.

## Why

The console is a static export that has no server of its own (console ADR-001). Tadoru has to
serve it, or nobody can open it. Today the API answers only on its socket. The socket is a file
on one machine, so a browser on another machine cannot reach it. The workaround of
`docs/99-reference/admin-portal-gaps.md` puts a reverse proxy in a second container on the socket.
That proxy then gets the trust of the socket, which gap S1 names.

ADR-018 refuses a network listener until it carries TLS. A bearer token or a session cookie over
plain HTTP is a secret that any machine on the path can read and use again. ADR-086 gives that
listener to this phase. So this file adds the listener, and it adds TLS in the same step.

Four more gaps close with it:

- **A5.** `/api/health` is open, and it names settings, refusals and the state of blocking. On a
  socket, the caller is somebody an operator let into a group. On an address, the caller is
  whoever reached the port.
- **S2.** Failed logins count per uid and name. Behind one proxy, every user shares one count.
  Anybody who reaches the login form can lock `admin` out again and again.
- **S3.** The session cookie has no `Secure` flag. A browser can send it over plain HTTP.
- **S5.** An accept error ends the API listener, and then the process. A listener on the network
  gets more connections, and more errors, than a socket.

## Spec

No RFC (Request for Comments) defines a web console. The rules below come from the standards
that the doors speak.

### HTTP semantics ([RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110))

- `GET` and `HEAD` are the methods of a file. A `HEAD` answer carries the headers of the `GET`
  answer and no body (section 9.3.2).
- 405 must carry an `Allow` header with the methods that the target takes (section 15.5.6).
- 308 is a permanent redirect that keeps the method and the body (section 15.4.9). Its `Location`
  can be a relative reference.
- An `ETag` names one version of a file (section 8.8.3). A `GET` with `If-None-Match` that names
  the current tag answers 304 with no body (sections 13.1.2 and 15.4.5).

### Caching (RFC 9111, RFC 8246)

[RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) is HTTP caching, and
[RFC 8246](https://datatracker.ietf.org/doc/html/rfc8246) adds `immutable`.

- `no-store` keeps an answer out of every cache (RFC 9111 section 5.2.2.5). An API answer can
  hold a forgery token or the query log, so no cache keeps one.
- `no-cache` lets a cache keep an answer, but the cache must ask the server again before it uses
  it (RFC 9111 section 5.2.2.4).
- `immutable` tells a browser that the file at that URL never changes. The browser then does not
  ask again while the answer is fresh (RFC 8246 section 2).

### Cookies ([RFC 6265](https://datatracker.ietf.org/doc/html/rfc6265))

- A browser sends a cookie with `Secure` only over a secure channel (section 4.1.2.5).
- A script in the page cannot read a cookie with `HttpOnly` (section 4.1.2.6).
- `Path` limits the cookie to the paths under it (section 4.1.2.4).
- `Max-Age` sets how long the cookie lives, and `Max-Age=0` ends it at once (section 4.1.2.2).
- A browser sends the cookie back in one `Cookie` header, as `name=value` pairs that `;` divides
  (section 5.4). The server reads its own pair by hand, as bytes.
- A cookie is not isolated by port. A cookie that one port of a host sets goes to every port of
  that host (section 8.5).
- `SameSite=Strict` keeps the cookie off every request that another site starts. The draft
  successor of RFC 6265 defines it:
  [Cookies: HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis).

### Content Security Policy ([CSP Level 3](https://www.w3.org/TR/CSP3/))

- A hash source such as `'sha256-...'` in `script-src` allows one inline `<script>` element whose
  text has that digest. In `style-src`, it allows one `<style>` element. That is true also for
  an element that a script adds to the page.
- `'unsafe-inline'` allows every inline script or style. The server never sends it.
- `default-src` does not cover `base-uri`, `form-action` and `frame-ancestors`. A policy has to
  name each of them.
- `frame-ancestors 'none'` stops every other page from showing this one in a frame.

### TLS (RFC 8446, RFC 7301, RFC 9325)

[RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) is TLS 1.3,
[RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301) is ALPN, and
[RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325) gives the rules for using TLS.

- TLS 1.3 alone (ADR-100). RFC 9325 section 3.1.1 allows TLS 1.2 beside it, and section 3.4
  asks for a bound on the age of a resumed session, which the TLS 1.2 of rustls does not keep.
- ALPN (Application-Layer Protocol Negotiation) picks HTTP/2 or HTTP/1.1. A client that offers
  only other protocols fails the handshake (RFC 7301 section 3.2).

### The client address behind a proxy

No RFC defines `X-Forwarded-For`. Caddy and Traefik send it by default, and nginx sends it with one
line of its configuration. Each proxy adds the address that it saw to the end of the list. So
only the last entry is the word of the proxy, and the entries before it are the word of the
client. `Forwarded` of [RFC 7239](https://datatracker.ietf.org/doc/html/rfc7239) is not read, for
the reasons of `08-encrypted-transports/02-doh.md`.

## Design

### Who can reach what

- **`api.sock`.** The socket in the runtime directory, at mode 0660. Local users in the service
  group can connect. The server's uid and root act as `operator` on the routes of ADR-025 and the
  ADRs that extend it. It serves the API.
- **`api_listen`.** Each address of the list. Any machine that can route to the address can
  connect. The kernel vouches for nobody. It serves the API.
- **`console_listen`.** Each address of the list, with the same reach and the same trust as
  `api_listen`. It serves the console files and the API.

The socket keeps every rule of trust that it has today. ADR-025, ADR-031, ADR-032, ADR-041 and
ADR-087 say that the kernel's word does not travel to a TCP listener. So a TCP door reads no peer
credential and inserts no `Local` and no `Peer` extension. Every route that takes
`reader_or_socket` or `writer_or_socket` then falls to the credential path, and a request with no
credential gets 401. A program on the same machine that connects to `127.0.0.1` gets no more than
a program on another host.

An empty `console_listen` and an empty `api_listen` bind nothing. That is the default, so a node
that names neither has the socket alone, as today. A build without the `console` feature holds no
console file, and it refuses a revision that names a `console_listen` address.

No CORS. No answer of any door carries an `Access-Control-` header. `OPTIONS` answers 405 with
`Allow`, as a method that a route does not take. So a page of another origin cannot read an
answer. A request with a JSON body from another origin needs a preflight, and the preflight gets
405, so the browser never sends the request. A form of another site can post, but it cannot send
`application/json`, so a route that takes JSON answers 415. A form also carries no forgery token,
so a change answers 403. `SameSite=Strict` keeps the session cookie off it as well.

### The settings

Four settings in `node.toml`. All four belong to this machine, as the other listeners do.

| Setting             | Default             | What it does                                      |
| ------------------- | ------------------- | ------------------------------------------------- |
| `console_listen`    | `[]`                | Addresses for the console and the API. Port 5343  |
| `api_listen`        | `[]`                | Addresses for the API alone. Port 8453            |
| `api_trust`         | `[]`                | Proxies whose client header the two lists believe |
| `api_client_header` | `"X-Forwarded-For"` | Where a proxy of `api_trust` names the client     |

The port 5343 of `console_listen` is 53 for DNS and 43 for the 443 of HTTPS, a number that is
easy to remember. It is TLS only. It replaced 8443, the usual second port of HTTPS, which another
web service on the host can already hold (ADR-169).

`console_listen` and `api_listen` take the entries of `listen`, with its refusals: a name, a
wildcard address and port zero. A wildcard is refused here too, although TCP can serve one. An
address names one interface, so the operator says which network reaches the API. A wildcard
reaches every interface, also one that the operator forgot, such as the WAN (wide area network)
side of a router.

One TCP address and port serves one listener. An address and port of `console_listen` cannot
also be in `api_listen`, and the reverse is true too. Neither list can share an address and port
with `listen`, `tls_listen`, `https_listen`, `http_listen`, `acme_http_listen` or
`metrics_listen`. An address of `quic_listen` or `http3_listen` can have the same port, because
those are UDP.

A non-empty `console_listen` or `api_listen` needs a certificate source: the two files of
`tls_certificate_file` and `tls_private_key_file`, or `acme_names`. That is the rule of
`tls_listen` and `https_listen`. A non-empty `acme_names` needs a TLS listener, and the two lists
count as TLS listeners for that rule. `acme_challenge = "tls-alpn-01"` still needs `tls_listen` or
`https_listen`. It is also refused where an address of the two lists takes port 443. The
authority asks port 443, and a door there answers no challenge (see "TLS on the doors").

`api_trust` takes addresses and subnets, up to 16. It reads through `check::not_a_mapped_range`,
as every list of client rules does. It refuses entries that together hold every address of a
family, through `holds_every_address`, the rule of `proxy_protocol_from`. Since task 5b of
`11-console-parity/06-transport-settings.md` (ADR-349), that rule reads every public address of a
family, through `holds_every_public_address`, so `["2000::/4"]` is refused too. Such a list lets any
machine on the internet choose the address that its failed logins count under. Since task 5 of
`11-console-parity/06-transport-settings.md`, an entry can start with `!` to deny its range, the
list is a `tadoru_core::AccessList`, and that refusal reads its allow entries with no deny applied
(ADR-342).
`api_client_header` must be a valid header name, the rule of `http_client_header`.

`api_listen` was one string, and every value but the empty string was refused (ADR-018). It
becomes a list, so the two doors have one shape. The reader still takes the old form, because a
hand-written `api_listen = ""` in an active generation must not stop a start after an upgrade.
`""` reads as `[]`, and one address reads as a list of one. The schema names the list alone,
through `#[schema(value_type = ...)]` on the raw field. The default port moves from 8053 to
8453, because 8053 is the default port of `http_listen`.

The type of `api_listen` in `GET /api/node` changes from a string to a list. `info.version` moves
once for the phase, at the last task of the phase that changes a type, and not in this task. That is
the rule of the phase, and no release is cut between the two. Before `console_listen` serves a
console, the pin names a console release that reads `api_listen` in both shapes (see Tasks). So no
console that this server embeds meets a field that it cannot read.

`config::Node` keeps `console_listen: Vec<SocketAddr>`, `api_listen: Vec<SocketAddr>`,
`api_trust: Vec<dns_proto::IpNet>` and `api_client_header`. The accessors are `console_listen()`,
`api_listen()`, `api_trust()` and `api_client_header()`. The first three return slices, as
`tls_listen()` does. `api_listen()` returned `Option<SocketAddr>`, and its callers move to the
slice.

To move an address and port from one list to the other takes two revisions, as for every other
listener. In one revision, the old listener still holds the port while the preflight binds the new
one. So the revision is refused, as the test of a move from plain to TLS in `listeners.rs` holds.

### The doors in code

`api` names a door with an enum:

```rust
/// Which way a request came into the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// `api.sock`, where the kernel says who connected.
    Socket,
    /// An address of `api_listen`.
    Api,
    /// An address of `console_listen`.
    Console,
}
```

The door is a fact of the router, not of the accept loop. `api::router(Door)` builds the router of
one door, and its outermost layer inserts that `Door` into every request. So no request reaches a
handler without the door that it came through. The extractor `FromDoor` refuses a request with no
`Door` with 500, so a router that somebody builds without the layer fails closed. It never reads
as the socket. A test that builds a request by hand goes through `router(Door::Socket)` or inserts
the door itself.

A TCP accept loop inserts one fact per connection: `TcpPeer`, the address of the TCP peer. The
client address is a fact of each request. A proxy carries the requests of many users on one
connection, over HTTP/2 and over a kept HTTP/1.1 connection. So the second layer of a TCP
router reads `TcpPeer`, `api_trust` and the client header of this request, and it inserts:

```rust
/// The address that a request over TCP counts under. Made for each request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remote {
    /// The TCP peer: the client, or a proxy in front of it.
    pub peer: SocketAddr,
    /// The client. The peer, or the address that a proxy of `api_trust` named in this request.
    pub client: IpAddr,
}
```

A TCP router whose request holds no `TcpPeer` answers 500, for the same reason as `FromDoor`.

The three routers share every route:

- `router(Door::Socket)` is the router of today, with the guards and the answer headers below.
- `router(Door::Api)` adds the `Remote` layer. A path outside `/api` answers 404 with a problem
  document, as today.
- `api::console::router(state, files)` is the router of a door of `console_listen`. It sends `/api`
  and every path under it to `router(Door::Console)`, which is the router of `Door::Api` with the
  other door in its requests. Every other path goes to the console files of `files`, a
  `&'static console_files::Files`. It exists only with the feature `console`, and in the tests of
  `api`, which build a table by hand.

So a path under `/api` answers the same on `console_listen` as on `api_listen`. Two kinds of path
are under `/api`: `/api` itself, and a path that starts with `/api/`. `/apix` is a console path.
The plan had `router(Door::Console)` serve the files itself. `router` keeps one signature for the
three doors instead, and the router that holds the files wraps it. So the files sit outside every
layer of the API router: no answer header of the API reaches a console file, and no guard runs on
a console path. A console path reads no credential and no body, so it needs neither. A proxy header
changes nothing on it either, because a console path counts no failed attempt. In a build with the
feature, the accept loop of `api::tcp` builds `api::console::router(state, Files::embedded())` for
a door of `console_listen`, and `router(state, door)` for every other door. So the choice is one
`cfg` in `api`, and the binary names no console type. In a build without the feature, the binary
refuses every address of `console_listen`, so no door of it is bound.

### TLS on the doors

The two doors use one TLS configuration, which the certificate of the node fills. It is a fifth
configuration beside DoT (DNS over TLS), DoH (DNS over HTTPS), DoQ (DNS over QUIC) and DoH3:

- TLS 1.3 alone, with the `ring` provider (ADR-100). The plan took TLS 1.2 as well. Review found
  that rustls ages no TLS 1.2 session and no TLS 1.2 ticket, so a TLS 1.2 client could resume a
  session of any age. Every current browser and `curl` speak TLS 1.3. DoT keeps TLS 1.2 for older
  phones, which no console needs.
- ALPN `h2`, then `http/1.1`. A client that offers no ALPN negotiates none, and the HTTP layer of
  the door serves it HTTP/1.1. A client that offers
  only other protocols fails the handshake. A browser loads many files of the console at once, and
  one HTTP/2 connection carries them all.
- Tickets from a ticketer of its own. No ticket of a DNS listener resumes on a door, and no ticket
  of a door resumes on a DNS listener. A TLS 1.3 ticket carries its age, and a resumed connection
  derives new secrets. No cache of sessions, which TLS 1.3 with tickets does not use.
- No early data and no client certificate. The server name of the handshake (SNI) is not read,
  because one certificate serves every name.

`api::tls::server_config(CertifiedKey) -> Result<rustls::ServerConfig, rustls::Error>` builds
it, as `server::https::server_config` builds the one of DoH. `api::tls::Live` is
`Arc<ArcSwapOption<rustls::ServerConfig>>`, and each door reads it after the ClientHello arrives,
through `tokio_rustls::LazyConfigAcceptor`. So every handshake that starts after a change of
certificate meets the new one, as `01-dot.md` designs.

The binary fills the slot. `Configurations` in `tadoru/src/listeners.rs` gains `management`, and
`Lives` gains the matching slot. `Served::store` writes it after DoH and before the QUIC
endpoints, and `Served::clear` empties it in the same order. So the generation lock of
`06-acme.md` covers it, and the file reload of `01-dot.md` and the ACME task publish to it with no
new code. While ACME has not finished its first order, the slot is empty. A door then closes each
connection after its ClientHello and counts the reason `no_certificate`.

The doors answer no TLS-ALPN-01 challenge. A ClientHello that offers `acme-tls/1` fails the
handshake. The authority asks on port 443, where DoH or DoT answers it (`06-acme.md`). The
configuration refuses `tls-alpn-01` where a door takes port 443, so the authority never meets a
door there.

`api` holds the handshake itself, about 40 lines, and does not depend on `server`. `server`
depends on `pipeline`, and `api` must never depend on `pipeline` (`01-architecture.md`). The
rejected way was the handshake of `server::tls`, which knows the challenge table. That handshake
puts the query path under the API. A failed handshake carries its reason, `api::tls::Failure`, for
the count of the metrics task: `timeout`, `no_certificate`, `challenge`, `eof` or `protocol`.

### Routes, open and protected

One table in `api::guard`, `ROUTES`, holds each operation: its method, its path template, what it
needs, and the most body that it reads. The guards read it. `routes::PATHS` holds paths alone, so a
second method on a path that is already there changes nothing in it. So the test of `ROUTES`
compares it with the operations of the OpenAPI document, method and path, in both directions. The
test of `09-http-api.md` already holds the document to the router: each method that the document
names is a method that the router takes, and every other method of that path answers 405. Take a
method added to the router without a row. Either the document misses it, and that test refuses it,
or `ROUTES` misses it, and this test refuses it.

What a route needs is one of five values:

- **Open:** no credential.
- **Viewer**, **Operator** or **Admin:** a credential whose account has at least that role.
- **Own:** a credential of any role, for a change of its own credentials. The handler checks
  whose credentials they are, as today.

A row also says whether the socket's word counts for it. Those are the rows of ADR-025, ADR-031,
ADR-032, ADR-041 and ADR-087. Over TCP only the role counts. A change with a session cookie also
needs the forgery token in `x-csrf-token`, as today. The roles are the ones that each handler
checks today.

The open routes:

| Route               | Methods   | Body, at most | Over TCP                                     |
| ------------------- | --------- | ------------- | -------------------------------------------- |
| `/api/health`       | GET, HEAD | none          | Liveness with no credential, see below       |
| `/api/openapi.json` | GET, HEAD | none          | The schema document                          |
| `/api/setup`        | GET, HEAD | none          | Whether setup is still needed                |
| `/api/setup`        | POST      | 16 KiB        | The body carries the setup token             |
| `/api/session`      | POST      | 16 KiB        | The body carries the name and the password   |
| Outside `/api`      | GET, HEAD | none          | The console files, on `console_listen` alone |

The reads. Each one takes `GET` and `HEAD` and reads no body:

| Route                                               | Needs  | Socket |
| --------------------------------------------------- | ------ | ------ |
| `/api/server`, `/api/node`, `/api/revisions`        | Viewer | Yes    |
| `/api/blocking/sources`, `/api/blocking/state`      | Viewer | Yes    |
| `/api/cache`                                        | Viewer | Yes    |
| `/api/zones`, `/api/zones/{id}`                     | Viewer | Yes    |
| `/api/zones/{id}/records`, `/api/zones/{id}/export` | Viewer | Yes    |
| `/api/clients`, `/api/queries`                      | Viewer | No     |
| `/api/stats/hourly`, `/api/stats/top`               | Viewer | No     |
| `/api/info`                                         | Viewer | No     |
| `/api/session`                                      | Own    | No     |
| `/api/tokens`                                       | Own    | No     |
| `/api/accounts`, `/api/accounts/history`            | Admin  | No     |

The changes:

| Route                                | Methods       | Needs    | Socket | Body, at most |
| ------------------------------------ | ------------- | -------- | ------ | ------------- |
| `/api/server`, `/api/node`           | PATCH, PUT    | Operator | Yes    | 1 MiB         |
| `/api/revisions/{revision}/rollback` | POST          | Operator | Yes    | 16 KiB        |
| `/api/blocking/sources/{id}/refresh` | POST          | Operator | Yes    | 16 KiB        |
| `/api/blocking/sources/{id}/accept`  | POST          | Operator | Yes    | 16 KiB        |
| `/api/blocking/state`                | PUT           | Operator | Yes    | 16 KiB        |
| `/api/cache/flush`                   | POST          | Operator | Yes    | 16 KiB        |
| `/api/zones`                         | POST          | Operator | Yes    | 16 KiB        |
| `/api/zones/{id}`                    | PATCH         | Operator | Yes    | 1 MiB         |
| `/api/zones/{id}`                    | DELETE        | Operator | Yes    | 16 KiB        |
| `/api/zones/{id}/freeze`, `.../thaw` | POST          | Operator | Yes    | 16 KiB        |
| `/api/zones/{id}/records`            | POST          | Operator | No     | 8 MiB         |
| `/api/queries/redact`                | POST          | Operator | No     | 16 KiB        |
| `/api/accounts`                      | POST          | Admin    | No     | 16 KiB        |
| `/api/accounts/{account}`            | PATCH, DELETE | Admin    | No     | 16 KiB        |
| `/api/accounts/{account}/password`   | PUT           | Own      | No     | 16 KiB        |
| `/api/session`                       | DELETE        | Own      | No     | 16 KiB        |
| `/api/tokens`                        | POST          | Own      | No     | 16 KiB        |
| `/api/tokens/{token}`                | DELETE        | Own      | No     | 16 KiB        |

The freeze, the thaw and the change of records come with phase 09 (`07-zone-types.md`,
`06-freeze-thaw.md`). Their rows land with their routes. ADR-087 admits the socket for the freeze
and the thaw. The change of records waits for its own ADR, so its row says No until that ADR says
otherwise. A route that a later feature of this phase adds gets a row in the same commit, with
what it needs and its limit. `02-session-and-node.md` adds `GET /api/session` and the open answer
that says whether setup is still needed. Their rows and their limits are that file's. ADR-093
gives `GET /api/clients` the socket, with `05-blocking-and-clients.md`, and its row changes with its
handler. Two templates can match one path, such as `/api/accounts/history` and
`/api/accounts/{account}`. So a guard finds its row by the template that the router matched
(`MatchedPath`), never by the path of the request.

The body of a change of the configuration is a file of text or an object of settings. 1 MiB is
far past any real one. A change of records can hold many records, so it keeps `MAX_BODY`, 8 MiB.
A new zone is an id, a name, a name server and at most 16 addresses, and the server writes its
records from `[zones]`, so it takes 16 KiB. The plan gave it 8 MiB, and review found that three
such requests could fill the protected budget with bodies of 300 bytes' worth.

### What the doors add to the answers

Each route keeps its own body and its own answers in the OpenAPI document, and `manual/api.md`
shows them. The guards add answers that a route did not give before. Each one is a problem document
(`application/problem+json`). Each task that adds one declares it on every route that can give it,
and it regenerates `manual/api.md` in the same commit, with `TADORU_WRITE_API_REFERENCE=1`.

| Status | Problem type                              | When                                                                                   | Routes         |
| ------ | ----------------------------------------- | -------------------------------------------------------------------------------------- | -------------- |
| 400    | `proxy-header`                            | A trusted proxy named no single address                                                | Every one, TCP |
| 401    | `unauthenticated`                         | No credential, or one that proves no caller                                            | Protected, (a) |
| 403    | `forbidden`, `forgery-token`              | The role is too low, or a session change has no forgery token, before any body is read | Protected      |
| 413    | `body-too-large`                          | The body passes the limit of the route                                                 | With a body    |
| 429    | `too-many-attempts`, `too-many-in-flight` | A key of failed attempts is at its limit, or the tries in flight have no room          | Protected, (b) |
| 408    | `body-too-slow`                           | The body did not arrive within 10 s                                                    | With a body    |
| 503    | `busy`                                    | The budget of bodies stayed full for 5 s                                               | With a body    |

(a) and `/api/health`, for a credential that proves no caller. (b) and `/api/health`,
`POST /api/setup` and `POST /api/session`.

An open route reads no credential that the request carries, with one exception: `/api/health`
reads it to choose between `Liveness` and the whole report. `/api/openapi.json`, `/api/setup`,
`POST /api/session` and the console paths ignore `Authorization` and `Cookie`. A browser sends its
cookie on every request, so a dead session cookie must not stand between the user and a new login.
`/api/setup` and `POST /api/session` count their own attempts, of the login class, from what the
body carries.

401 and 403 now come before 400 and 415, because the body is never read before the check. The
OpenAPI document says that order in the description of each answer. `guard::TheGuardAnswers`
writes it: every protected operation declares the 401 and the 429, and the 403 where its row can
refuse a caller who proved who they are. That is a role above viewer, or a change, which a session
makes only with its forgery token. A read that a viewer may make declares no 403, because no
caller who proved who they are gets one there. Where a handler gives the same answer for a reason
of its own, such as a wrong current password, the document keeps that reason first and says that
it comes from the handler, after the guard let the request in. A declared `Content-Length` past
`MAX_BODY` still answers 413 before the guard, because the body limit of the router runs first and
reads only the head.

Every 405 of every door carries `Allow` with the methods that the path takes. The fallback of the
API, `wrong_method`, writes it from `ROUTES` where axum does not.

### `/api/health` on a TCP door

The open half of `/api/health` shrinks on a TCP door. That is the task of
`03-config-store-and-api/09-http-api.md` that waits for this listener:

- With no credential, a TCP door answers `Liveness`, which is `{ "live": true }`. It tells a caller
  nothing that the handshake did not, and a monitor with no account still learns that the server
  is up.
- With a credential that proves no caller, the answer is 401, and it counts as a failed attempt. A
  credential that does not read as one names no identifier, so it is 401 with no count. A session
  cookie that the server judged and that proved nobody, dead or unreadable, is cleared as well
  (`Max-Age=0`), so the console goes to its login page. A live cookie beside a wrong bearer token
  stays, because the token is what the server judged, and so does a cookie refused with 429. A
  monitor with a revoked token then fails loudly, rather than looking alive.
- With a credential of any role, a TCP door answers the whole `Health` report, as today.
- The socket answers the whole report to every caller, as today.

The open half holds no other field. A field that a feature of this phase adds to the report goes
in the whole report, behind the credential.

The OpenAPI document declares the 200 of `/api/health` as `anyOf` `Health` and `Liveness`. A whole
report also holds `live`, so `oneOf` refuses every whole report. The console reads the report with
a session. So it gets `Health` while its session lives, and 401 after the session ends.

`/api/setup` stays open on a TCP door. A first boot from the browser needs it, and the token in the
file under the state root is what proves the caller (ADR-008). Its secret is 32 random bytes, and
the failed attempts below bound each address.

### The session cookie on a TCP door

A login over a TCP door sets:

```text
tadoru_session=<id>.<secret>; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=28800
```

A logout over a TCP door clears it with the same flags and `Max-Age=0`. The socket keeps the cookie
without `Secure`, for a bridge of plain HTTP on the same machine: Safari sends no `Secure` cookie
over plain HTTP, even to `localhost`, though Chrome and Firefox do. That is a trade-off, not a fact
of every socket. A TLS proxy in front of `api.sock` serves the browser over HTTPS, and the cookie
it passes on lacks `Secure`, so a browser would send it to a plain HTTP port of the same host
name. So `manual/accounts.md` tells an operator to put a TLS proxy in front of `api_listen`, or to
make the proxy add `Secure`. Review found the first wording, which said that a browser reaches
the socket only through a plain bridge. One function, `auth::session_cookie(door, value, max_age)`,
writes every form, so no handler writes the flags itself.

The name stays `tadoru_session`, because console ADR-003 names it. The prefix `__Host-` was
rejected: it needs `Path=/`, and the cookie has no use outside `/api`.

A cookie is not isolated by port (RFC 6265 section 8.5). A session that `console_listen` started is
sent to `api_listen` on the same host name, and that is the same server. It is also sent to any
other service on that host name with a path under `/api`. So the manual tells an operator to give
the console a host name that no other web service shares.

### What an answer carries

Every answer of every door carries these headers. The socket gets them too, because a store
must not keep a forgery token whichever door it came through.

An API answer:

- `Cache-Control: no-store`.
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. A JSON answer opened as
  a page runs nothing.
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and
  `Cross-Origin-Resource-Policy: same-origin`.
- `ETag` with the revision, where a read has one, as today.

A console file:

- `Cache-Control: public, max-age=31536000, immutable` under `/assets/`, and `no-cache` for
  every other file. The files under `/assets/` carry a digest in their names, so a new
  console is a new name. The pages change with each server build, so a browser asks again.
- `Content-Security-Policy` with the policy of the console, below.
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin`.
- `X-Frame-Options: DENY`, for browsers that predate `frame-ancestors`.
- `ETag` with the digest of the file.

No door sends `Strict-Transport-Security`. That header covers the whole host name and every port of
it. A homelab host name often serves plain HTTP on another port, and the header breaks that
service in every browser that once opened the console. No door sends a `Server` header, as hyper
does by default.

### The guards of every door

Two layers run on every door before a handler reads anything. Both are `route_layer`s of axum, so
they run after a route matched and before the extractors of its handler. A path that no route
serves, and a method that a path does not take, go to the fallbacks with no guard. So `OPTIONS`
and an unknown path keep their 405 and 404.

1. **The role comes before the body.** The layer finds the row of the matched path and method.
   For a protected row, it proves the caller from the headers and checks the role of the row,
   before the handler reads the body. A request with no credential gets 401. A request whose
   credential proves no caller gets 401 or 429. A request whose role is too low gets 403. The body
   of each of them is never read. On the socket, the socket's word counts for a row that takes it,
   with the rules of ADR-025: a credential that arrives wins. The handler keeps its own check, as
   today, so no call site of `auth` changes. That check reads one indexed row a second time. Its
   attempt counts nothing where it succeeds, because a success gives its reservation back. A
   credential revoked between the two reads gets 401 from the handler, which is the right answer.
   The layer is `guard::role`, and `guard::row` finds the row, with `GET` standing for `HEAD`. A
   matched route with no row answers 500, and so does a router built without its door. Both are
   defects of this build, and failing closed keeps the route from serving with no check.
2. **The body is bounded twice.** A route that reads no body leaves the body of a request
   unread. A declared `Content-Length` past the limit of the row answers 413 at once. The layer,
   `guard::body`, reads every other body itself, one part at a time, into one buffer. Each part
   takes its bytes from a budget of bodies in flight before the layer keeps it. The open routes
   share a budget of 4 MiB. A console path reads no body, so it takes nothing from it. The protected routes share one of 28 MiB,
   after the role check. A part that cannot take its bytes within 5 seconds answers 503 `busy`.
   A body past the limit of the row answers 413. A body that is not whole 10 seconds after the
   head, the waits for room included, answers 408 and gives its bytes back. Otherwise the handler
   gets the body whole, and the bytes come back when the handler has its answer.

The plan took the declared length from the budget before the body. Review found that a head that
sends nothing then held 16 KiB for 10 seconds, so 256 empty heads refused every login. Bytes that
arrive are what the server holds, so they are what the budget counts. The plan also kept the
parts as they came. A part is a handle of 32 bytes however short, so 16,384 parts of one byte held
512 KiB for 16 KiB of budget. Review found that too, and the layer copies the parts instead.

The budget pays for the room of the buffer, not for its length, so a buffer that doubles as it
grows holds no more than it paid for, and never more than the limit of its row. So the buffers of
the bodies being read never hold more than 32 MiB together. A stranger who fills the open budget
has to send its 4 MiB. A caller who proved its role still finds the 28 MiB. A viewer cannot send
8 MiB to a write route, because the 403 comes first. This closes the task of `09-http-api.md` that
says no route reads its body before the credential, on every door.

What the budgets do not count, each with its bound:

- **A part that waits for room.** The layer reads a part before it knows the size of it, so a
  part waits outside the budget while the request waits for room, 5 seconds at most. One request
  holds one such part, and hyper bounds a part by its read buffer. The caps of a TCP door bound
  the requests: 256 connections, each with 32 streams of HTTP/2.
- **A copy in the handler.** A handler that turns its body into text holds a second copy, as long
  as the body.
- **A change that outlives its answer.** A change or a refusal that runs past its deadline
  keeps its text in the write path after the answer gives the bytes back. `WRITING_AT_ONCE`
  bounds those to 8 together, of at most 1 MiB each.
- **A read of the ledger that outlives its answer.** A read for a key that runs past the deadline
  answers `ledger-unread` and runs on, with no body text. The caps of a door and the threads of
  the blocking pool bound those reads.
- **The time of the handler.** A body holds its bytes until the handler has its answer. A login
  waits up to 5 seconds for the hashing permit, so a stranger's login holds its body for about
  15 seconds.

The semaphore of each budget serves the parts in turn, so a part waits behind the parts that
came before it, whatever their size.

A TCP door adds one more layer, outside these two: the `Remote` of each request, which the next
part describes. The failed attempts read it.

### The address of a caller and `api_trust`

A proxy sends every request from its own address. The real client is in its client header. The
door believes the header only from a peer in `api_trust`. That is the rule of ADR-033: a claim
counts only from a trusted sender.

1. A peer whose address is in `api_trust` is a proxy. The layer reads the last address of the last
   field of `api_client_header` in this request. A proxy appends the address that it saw, so that
   entry is the one that this proxy wrote. The entries before it came from the client.
2. A proxy that sends no such header, or a last entry that is not one address, gets 400 with the
   problem type `proxy-header`. A proxy that somebody set up wrong then shows at once, rather than
   as one user with the address of the proxy. One address has no port and no brackets. A mapped
   IPv6 address reads as its IPv4 address. This is the rule of `02-doh.md`.
3. A peer outside `api_trust` is the client. Its header changes nothing.
4. The address goes into `Remote::client`, for this request alone. It keys the failed attempts,
   and it is in the log line of a login. The per-peer connection cap reads `TcpPeer`, because a
   connection belongs to the proxy. A peer in `api_trust` is exempt from that cap, because it
   carries the connections of many users. The cap of the listener, 256, still bounds it. The
   connection keeps whether it was exempt. A request on an exempt connection whose peer is no
   longer in `api_trust` gets no answer: HTTP/2 resets its stream, HTTP/1.1 answers 503 with
   `Connection: close`, and the connection starts its bounded shutdown. Served as an ordinary
   client instead, that peer keeps connections that its cap never counted. This is the rule of
   DoH (`crates/server/src/https.rs`, `answer`). `api::tcp::serve` takes the test of trust as a
   closure, and a connection that was exempt calls it again for each request. The reset carries
   `REFUSED_STREAM`, so a client can send the request again on a new connection. A request that
   arrives after the shutdown of the door starts gets the same reset. The idle close refuses
   nothing itself. The requests in flight on the connection of a dropped proxy belong to its
   other users, so each keeps `REQUEST_TIMEOUT`, 35 seconds, rather than the bound of a
   shutdown.
5. `guard::remote` makes it, a route layer outside the guard of the role, and the guard, a
   login, a setup, a change of one's own password and `/api/health` count their failures under
   `Remote::client`. A handler that proves its caller again takes `guard::Client`, the client of
   its request, because the credential can end while the body arrives, and that failure counts
   under the client too. On a TCP door with no `Remote`, `guard::Client` answers 500. The socket
   has no `Remote`. The 400 `proxy-header` names neither the proxy nor the header, because it
   goes back to a client nobody knows yet, and the log line of the server names both. A test
   builds a TCP router with `testing::router`, which gives each request the peer `192.0.2.9` as
   the accept loop would.
6. The audit rows do not carry the address yet. Phase 16 owns the audit log
   (`16-authn-authz/05-audit-log.md`).

`api_trust` is a list apart from `http_trust` of DoH. The two lists grant two powers. A proxy in
`http_trust` names the DNS client of a query. A proxy in `api_trust` names the address that the
failed logins of the management API count under. An operator can put a public proxy in front of
DoH and keep the console on the LAN. ADR-089 records the choice.

The door reads one hop of proxy. A chain of two proxies, such as a CDN (content delivery network)
and then Caddy, counts every user under the address of the outer one. That is the rule of DoH as
well.

The door reads no PROXY protocol header, even from a source in `proxy_protocol_from`. That list is
about the DNS listeners. A PROXY header comes before the ClientHello, so on a door it fails the
handshake.

### Failed attempts

`auth::Attempts` counts failures today under the identifier of a token or a session, and under
`uid:<n> <name>` for a login. This file changes how it counts, on every door, and it adds keys of
the address on a TCP door.

**Two classes.** A password, a setup token and the current password of a password change are the
login class. A bearer token and a session cookie are the credential class. Each class has its own
keys. So a stranger who sends bad tokens to every route cannot use up the budget that a login
needs.

**The keys on a TCP door.** A prefix is the whole IPv4 address, or the first 64 bits of an IPv6
address. One host or one home network holds a whole IPv6 `/64`, so a key per address there gives an
attacker 2^64 fresh counts. A home connection often gets a `/56` or a `/48`, so a second key covers
the `/48`:

| Key                         | What it counts                                    | Limit a minute |
| --------------------------- | ------------------------------------------------- | -------------- |
| `name <prefix> user <name>` | Failed logins of one name from one prefix         | 10             |
| `login <prefix>`            | Every failed login from one prefix                | 30             |
| `login <v6 /48>`            | Every failed login from one IPv6 `/48`            | 120            |
| `id <token or session>`     | Failed tries of one identifier, as today          | 10             |
| `cred <prefix>`             | Every failed token or session from one prefix     | 30             |
| `cred <v6 /48>`             | Every failed token or session from one IPv6 `/48` | 120            |

The key of a name bounds the guesses at one name from one prefix to 10, where the key of the prefix
allows 30. No key counts one name across addresses. Such a key lets any stranger lock that name
out for everybody, which is gap S2 again.

Each kind of key has a first word of its own: `name`, `login`, `id` and `cred`. A caller chooses
the name or the identifier it sends, and `Presented::parse` takes spaces, colons and slashes in an
identifier. With a shared first word, a setup token named `2001:db8:1:2::/64` counted against the
logins of that prefix, and one named `uid:1000 alice` locked out the logins of alice from uid 1000.
On the socket, the key of a login is `name socket uid:<n> <name>`, a setup token counts under
`name socket setup <id>`, and a change of one's own password under `name socket account <id>`. The
socket has no key of an address. On a TCP door, the key of a login is `name <prefix> user <name>`,
so a login of the name `setup <id>` cannot lock the setup token of that identifier. Review found
that. `auth::Key::of` builds the keys of one attempt from its class, its address and its name or
identifier.

**Reserve, then settle.** Each key holds two numbers in its window: the failures that are done,
and the reservations of attempts in flight. `Attempts::allow` takes the keys of one attempt and,
under the one lock, checks every key: the two numbers together must be under its limit. Only where
every key passes does it add one reservation to each, and it returns a `Reservation`. Where one key
fails, it changes nothing and answers 429. So a hundred guesses at once cannot all pass before one
of them is counted, which is why the code counts on the way in. A token and a session take two
reservations, one on each side of their read of the store, as the end of this section says.

A `Reservation` ends in one of three ways, and each one changes the keys of that attempt alone:

- **`failed`:** a wrong credential. The reservation becomes a failure on each key.
- **`succeeded`:** the credential proved a caller. The reservation goes from each key. On the key
  of the name or the identifier, the failures that are done are cleared too, as `succeeded` does
  today. The reservations of other attempts in flight stay. On the key of an address, the failures
  stay: they age out with the window, so a caller with one good account cannot clear its count
  between guesses at other names.
- **dropped:** anything else, such as a 503 of `HASHING_WAIT`, an error of the store, a timeout or
  a client that went away. The reservation goes, and nothing counts. A server that is busy then
  locks nobody out. `Drop` does this, so a request that the runtime cancels leaks no reservation.

`failed` adds nothing to a count that the reservation already took. So ten wrong passwords, not
five, reach the limit of a name (gap S2), and a console that polls with a good session counts
nothing.

A key that appears twice in one attempt counts once. Pruning never drops a key with an attempt in
flight, so those keys are capped at half of the map, 2,048. Past the cap, an attempt with a key
that has no attempt in flight answers 429 with the type `too-many-in-flight`. Without the cap,
attempts held open filled the map. Then the one entry left to drop was a victim at its limit, and
its count started again. A full map drops a key below the limit first, then a key at the limit.
Of each, the key with the fewest failures goes first, and of those the oldest. To flush a victim,
an attacker must hold every other idle key at as many failures or more. With tries held in flight,
half of the map is idle, so a flush costs at least 2,048 failures for each failure that it clears.
A refused attempt drops nothing.

A login and a change of one's own password call `Attempts::check` before they wait for the hashing
permit, and reserve after it. So the logins that wait hold no room of the tries in flight, and a
flood of them cannot refuse a good token. A token and a session reserve the keys of their address
before their read of the store, so the tries in flight from one address count against its limits
and a flood from a few addresses is cut before it reads. They check the key of their identifier
before the read, so an identifier past its limit costs no read, and reserve it after the read, in
one step with the verdict. A read runs on a blocking thread and can wait seconds behind a write
(ADR-336), so a reservation of the identifier held over it refused a busy client with one token as
too many tries in flight, and the socket has no key of an address to bound that (decision 234). A
setup token reserves at once. A wrong one ends after a read of the store, and only the one real
token waits for the permit with its reservation.

A login checks every key of the login class before it waits for the hashing permit. So a stranger
past a limit costs no argon2id hash. The hashing permit of `10-auth-tokens.md` is the last bound:
four hashes at once, each a tenth of a second. A stranger with many `/48`s can still keep it busy.
The login of an administrator then waits up to `HASHING_WAIT`, 5 seconds, and answers 503. The
socket is the way in that such an attacker cannot reach.

On the socket, the login key stays `name socket uid:<n> <name>`, and the socket has no key of an address. The
classes, the reservation and the refund apply there too.

Behind a proxy that is not in `api_trust`, every user has the address of the proxy. One stranger
behind it then reaches the limit of the address for every user. A NAT (network address
translation) router does the same for the users behind it. `api_trust` removes that cost for a
proxy, and the manual says so beside both settings.

### The console files in the binary

The console is one release of `tadoru-console`, pinned in this repository. ADR-090 (the pinned
console) records the decision. A new console is a commit here that changes the pin.

The work splits as RustFS splits it: a script fetches and unpacks the release, and the build
embeds what the script unpacked. RustFS takes "latest" and embeds the folder with `rust-embed`.
Here the pin names one release and every file of it, and the build checks each file before it
embeds it.

`crates/console-files/console.toml` is the pin. It names the release, the digest of its zip file,
and each file that the zip holds with the digest of that file:

```toml
# The one release of tadoru-console that this server embeds. scripts/fetch-console.sh --pin
# writes this file. A new console is a commit that changes it.
version = "0.1.0"
url = "https://github.com/TadoruDNS/tadoru-console/releases/download/v0.1.0/tadoru-console-0.1.0.zip"
sha256 = "<the 64 hexadecimal digits of the zip file>"

[[file]]
path = "index.html"
sha256 = "<the 64 hexadecimal digits of the file>"

[[file]]
path = "assets/index-<hash>.js"
sha256 = "<the 64 hexadecimal digits of the file>"
```

The pin is checked as it is read. The version starts with a digit and holds up to 64 ASCII
letters, digits, `.` and `-`, with no `..`. The URL starts with `https://` and holds no `?` and no
`#`. Its host is labels of ASCII letters, digits and `-`, joined by `.`, with an optional port of
one to five digits. So it has no user information, and a host of IPv6 in brackets is refused. Its
path is exactly `/<owner>/<repo>/releases/download/v<version>/tadoru-console-<version>.zip`, the
shape of a release on GitHub. The owner and the repository are one segment each, of ASCII letters,
digits, `.`, `_` and `-`, and neither is `.` or `..`. So the lines of the pin cannot name two
releases. Each `path` follows the rules of a name below, and has a type in
the table. No path comes twice, and no two paths or two directories differ by case alone, so a file
system that ignores case, as macOS does by default, cannot merge two of them. No path is both a
file and a directory, such as `a.js` beside `a.js/b.js`. Case is compared on a folded form: lower
case, upper case, then lower case, so `ſ` meets `s` and `ς` meets `σ`. That approximates the
folding of a file system that ignores case, without Unicode normalization (NFC). It can miss a
pair that one file system merges, such as the Georgian `Ⴀ` and `ა` on HFS+, and it can refuse a
pair that a file system keeps apart, such as `ß` and `ss`. A miss lets the build fail later with a
message that names the wrong cause, because the walk of part one B compares every file with its
digest, so no file reaches the binary unchecked. `index.html`, `404.html` and `csp-hashes.json`
are there.

**The script.** `scripts/fetch-console.sh` has two modes, and it needs `curl`, `unzip` and
`sha256sum` (or `shasum -a 256` on macOS).

- With no argument, it reads the pin. It downloads the zip with
  `curl --fail --location --proto =https`, and it checks the SHA-256 of the zip against the pin.
  A digest that differs stops the script, and nothing is unpacked. It then unpacks the zip with
  `unzip -q` into a fresh directory beside the target, and it renames that directory onto
  `crates/console-files/unpacked/`. An unpack cut short therefore never leaves half a console in
  the place that the build reads. `.gitignore` gains that directory.
- With `--pin <version>`, it downloads the release of that version and the `.sha256` file that
  the console publishes beside it. It checks the zip against that file, unpacks it, and writes
  `console.toml` with the digest of each file. That is how a new console comes in: run the script,
  read the change of the pin, and commit it.

The script is the one place that reads a zip. A file that `unzip` writes is checked by the build,
whatever the zip held.

What was built adds these details:

- **The pin.** The script reads the pin with shell tools alone. It takes the lines `url = "..."`
  and `sha256 = "..."` above the first `[[file]]`, and only in the shape that it writes itself. A
  pin that lacks one, names one twice, or has a URL that is not the layout of a release stops it
  with a message, before anything is downloaded. The URL check holds the port to 1 to 65535 and
  refuses an owner or a repository of `.` or `..`.
- **The locale.** The script needs a UTF-8 locale, such as `LANG=C.UTF-8`, and stops before it
  downloads in any other. `unzip` writes each name in the characters of the locale, and the names
  of the console are UTF-8, so another locale would write other names than the pin lists. It reads
  the character set from `locale charmap`, or from `LC_ALL`, `LC_CTYPE` and `LANG` where `locale`
  is missing.
- **The download.** `-q` is the first argument of curl, so no `.curlrc` can turn a check off.
  `--proto-redir =https` holds a redirect to HTTPS as well. `--connect-timeout 30` and
  `--max-time 600` bound the time. `--max-filesize` stops a download whose length is known up
  front, at 100 MiB. A curl before 8.4.0 ignores it for an answer without a length, so curl writes
  to `head -c`, which stops at one byte past 100 MiB whatever the version of curl. A file past the
  bound stops the script. The script does not refuse an old curl. The `.sha256` file must be one
  line in the format of `sha256sum`: 64 lower case hexadecimal digits, then two spaces, or a space
  and `*`, then `tadoru-console-<version>.zip`. That is what `scripts/release.ts` of the console
  writes. A second line stops the script, a blank one too, and the download of that file stops at
  4096 bytes.
- **The unpack.** The script unsets `UNZIP`, `UNZIPOPT`, `ZIPINFO` and `ZIPINFOOPT`, because
  `unzip` takes options from them, and `-:` would let a name with `../` write outside the crate. It
  lists the zip with `unzip -Z1` first. `unzip` strips a leading `/` and a `..` segment and goes
  on, and it keeps a `\` as a byte of the name, which another system reads as a separator. So a
  name with any of the three stops the script. `unzip -n` keeps the first of two entries with one
  name, and its input is empty, so it never waits for an answer.
- **The rename.** The run works in a directory `crates/console-files/unpacked.work.<random>`,
  which holds the zip and the fresh directory. A rename cannot land on a directory that holds
  files, so the script renames the old directory into the work directory first, then the fresh
  one onto the target. Between the two renames there is no target, which a build reports as
  missing, and never half a console. `--pin` then renames the new pin onto `console.toml`.
- **A run that stops.** One rule covers every stop. Before the first rename, the script notes
  whether there is an old console and an old pin, and copies the old pin into the work directory
  as `old.toml`. From then until the line that marks the run finished, any stop puts that state
  back: an error, a rename that failed, a rename that renamed and then failed, or a signal at any
  point. The cleanup moves whatever stands at the target into the work directory and the old
  console back onto it, and copies `old.toml` over the pin. Where there was no old console or no
  old pin, it leaves no new one. It then says what it did, and only then removes the work
  directory. Where putting the state back fails, the work directory stays, and the message says
  what is where in it. The cleanup ignores a second signal. A run that finds a work directory left
  behind names it at the start.
- **The pin that `--pin` writes.** Each digest is checked to be 64 lower case hexadecimal digits
  before it is written, so a file it cannot read stops it. It refuses a link or a special file. It
  also refuses what is cheap to refuse in a shell: a name with a control character, `%`, `?`, `#`
  or `\`, a name of more than 512 bytes, an extension outside the table of types, a missing
  `index.html`, `404.html` or `csp-hashes.json`, and more than 4096 files. A message quotes the
  name with `printf %q`, so a name cannot print a line of its own. `unzip` drops a control
  character from the name that it writes, and its listing shows it as `^` and a letter, so the
  check of a control character never meets one through `unzip`. The tests use `#` in its place.
  It writes the paths sorted by byte, with a `"`
  escaped, and it writes `console.toml` last, after the rename. These checks are a first filter.
  The reader of the build is the full check: case folding, format characters, valid UTF-8, and a
  path that is both a file and a directory. A test in `check.rs` reads the committed
  `console.toml` with that reader, once it exists, so every change of the pin meets it. A file
  that is missing passes that test, and any other error of the read fails it.
- **A private repository.** While `tadoru-console` is private, a plain download of its release
  answers 404. The maintainer chose on 2026-11-02 to keep it private for now. So where `GH_TOKEN`,
  `GITHUB_TOKEN` or `gh auth token` gives a token, and the release is on `github.com`, the script
  reads the release through the GitHub API, `https://api.github.com`. It asks
  `/repos/<owner>/<repo>/releases/tags/v<version>` for the list of the files of the release, finds
  the asset of each name, and downloads it with `Accept: application/octet-stream`. The API answers
  with a redirect to another host, and curl sends the token to no other host. The owner, the
  repository and the version come from the URL of the release, after its check. The checks stay as
  they are: the `.sha256` against the zip, and the zip against the pin. The token is letters, digits
  and `_` alone, or the script stops. The script reads `GH_TOKEN`, `GITHUB_TOKEN` and
  `TADORU_CONSOLE_TEST_TOKEN` into variables of its own as it starts, and unsets the three before
  its first child process, so no child inherits a token. Its first command is `set +x`, before it
  reads a token, so `bash -x`, an exported `SHELLOPTS` with `xtrace` or a `BASH_ENV` that turns the
  trace on prints no token. It also takes `SHELLOPTS` out of the environment and unsets `BASH_ENV`
  and `ENV`, so no shell that it starts traces. The token goes to curl on its standard input, as a
  line of configuration, so it is in no argument that another user sees with `ps`, in no URL, in no
  message, in no file and in no pin. The script reads the JSON of the API with shell tools: each
  value of a key `url` that names an asset starts the object of that asset, and the key `name`
  before the next `url` names it. A release with no file of that name, or with two, stops it.
  Without a token, a 404 says that a private repository needs a token with read access. With one, a
  404 says that the token has no read access, or that the release is not there.
- **The variables of the tests.** None lets anything but HTTPS through. `TADORU_CONSOLE_RELEASES`
  sets the releases that `--pin` reads, `https://github.com/TadoruDNS/tadoru-console` by default.
  The URL it gives must still have the layout of a release. `TADORU_CONSOLE_API` names a stand-in
  for the GitHub API. Where it is set, the script reads no real token: not `GH_TOKEN`, not
  `GITHUB_TOKEN` and not `gh`. It sends the stand-in only the token of `TADORU_CONSOLE_TEST_TOKEN`,
  which it reads nowhere else. So a variable cannot send a real token to another host. Review found
  the first form, which sent a real token to the host of `TADORU_CONSOLE_API` and left it in the
  environment of curl. `TADORU_CONSOLE_CA` names a file of certificates that curl trusts in place of
  its own, with `--cacert`.
- **The tests.** They sit in `crates/console-files/src/fetch.rs`, beside the reader of the pin,
  because the module that reads it exists only in the tests. They copy the script into a temporary
  tree, so they never touch the real pin or directory. They serve a release from a local HTTPS
  server in `python3`, with a certificate that `rcgen` makes, and run the script in a UTF-8 locale,
  in its own process group, which a deadline of two minutes kills. A shim first on the `PATH` stands
  in for `unzip`, `mv` or `curl`. It shows that `unzip` never ran, makes a rename fail or stops the
  run with a signal at each step, and records the URL that `curl` was given without touching the
  network. The same server plays the GitHub API for one token, and makes a release private, so the
  tests hold the way through the API: the token reaches the API alone, never the host of the
  redirect, an argument, a message, a file or the pin, and every check of the zip still holds. A
  shim of `gh` that knows no token stands first on the `PATH`, and the tests remove `GH_TOKEN`,
  `GITHUB_TOKEN` and `TADORU_CONSOLE_TEST_TOKEN`, so no token of the machine reaches them. A
  stand-in for curl writes its environment to a file, which holds none of the three. With a stand-in
  API and a real token set, the stand-in sees no `Authorization` at all. With no stand-in, a
  stand-in for curl shows that a token from each of the three sources goes to
  `https://api.github.com` alone. A run with `bash -x`, with `SHELLOPTS=xtrace` and with a
  `BASH_ENV` that turns on the trace leaves no six bytes of the token in a row in its errors or in a
  file that it writes. The tests of `UNZIP` and of `.curlrc` first check that the tool reads them at
  all. A test is skipped, with a message, where `bash`, `curl`, `unzip`, `python3`, a UTF-8 locale,
  or both `sha256sum` and `shasum`, are missing, where it runs as root, which reads a file of mode
  000, and where that check of `unzip` or `curl` does not hold. With `TADORU_REQUIRE_FETCH_TESTS=1`,
  which CI sets, each of those skips fails the test instead.

**The build.** `build.rs` runs its checks only with the feature `embed`. Without it, it does
nothing. It fetches nothing and unpacks nothing. A build script that downloads breaks an offline
build and a sandboxed one. It reads `console.toml` beside the manifest of the crate, then the
directory that `TADORU_CONSOLE_DIR` names, or `crates/console-files/unpacked/`. A relative
`TADORU_CONSOLE_DIR` is read from `crates/console-files/`, where cargo runs the script. An empty
one counts as unset:

- **No pin.** A build with the feature and no `console.toml` fails. The message names
  `scripts/fetch-console.sh --pin VERSION`. A pin past 8 MiB fails before it is parsed. The
  script writes at most 1120 bytes for a file, a name of 512 bytes of `"` escaped to 1024
  included, so 4096 files take 4.4 MiB.
- **No directory.** A build with the feature and no directory fails. The message names
  `scripts/fetch-console.sh` and `TADORU_CONSOLE_DIR`.
- **The walk.** It follows no link at any step (ADR-030). It opens the root with `O_NOFOLLOW`, after
  it drops a `.` after the first segment and each trailing `/`, so `link/` and `link/.` fail too. A
  root with a `..` fails. A `..` makes the kernel resolve the segment before it, which `O_NOFOLLOW`
  on the last segment does not cover. So name `TADORU_CONSOLE_DIR` without a `..`. An empty root
  fails as no directory. It opens each directory and each file relative to the directory above it,
  with `O_NOFOLLOW`, through `rustix`. It looks at each entry with `statat` without following it. A
  link, or anything that is not a regular file or a directory, fails the build, and the message
  names the path. The walk keeps its own list of directories still to read, rather than calling
  itself, so a deep tree cannot overflow the stack. It opens each directory again from the root when
  it reads it, one name at a time. So besides the root it holds at most three directories open, and
  a wide tree cannot use up the descriptors. It reads at most as many names of a directory as the
  bound of 4096 entries has room for, so a huge directory fails before it is read whole. A path
  under the root past 512 bytes fails at once, which bounds the depth. A path is the bytes of its
  segments with `/` between them. So a name that is not UTF-8 reaches the rules of a name below, and
  fails there. A root path that is not UTF-8 fails at once. A build for a platform other than Unix
  checks each entry by its path and opens it by its path. A link swapped in between the two is then
  followed, and the code says so. Three limits of ADR-030 stay. The path of the root is resolved
  once, and `O_NOFOLLOW` covers only its last part, so a link above it points the walk elsewhere. A
  hard link reads its target, because it is that file under a second name. A mount under the root
  redirects the walk.
- **The bounds of the walk.** `check` takes bodies already read, so the walk first lists every
  entry and its metadata, and reads no body until the list is done. A listing past 4096 entries,
  files and directories counted together, fails the build. So does a sum of the sizes in the
  metadata past 64 MiB. One count for both kinds keeps the rule simple: a console holds a few
  hundred files, far from the bound.
- **The read.** It opens each file with `O_NONBLOCK` as well, so a pipe swapped in never makes it
  wait. It compares the metadata of the open file with the listing: the same device and inode, and
  still a regular file. It reads at most one byte more than the size that the listing gave. A file
  that was replaced, or whose size changed, fails the build.
- **The list decides.** It computes the SHA-256 of each file with `sha2`. A file that the list
  of the pin lacks fails the build, and so does a listed file that is missing or whose digest
  differs. Each message names the path. So the build embeds the files of the pinned release and
  nothing else, whatever else stands in the directory.
- **The names.** A path is UTF-8 with no control character, no format character, no `\`, no `%`,
  no `?` and no `#`. A control character is one of the Unicode category Cc: C0, DEL and C1. A format
  character is one of the category Cf, such as U+200B, U+202E and U+FEFF, which hide what a name
  says. It has no empty segment, no `.` or `..` segment, no leading `/`, and at most 512 bytes.
  Parentheses are allowed: the route groups of an older console, such as `(dashboard)`, appeared
  in the names of the chunks that it wrote. More than 4096 files, or more than 64 MiB in all, fails
  the build.
- **The type of each file.** A table maps each extension to its `Content-Type`: `html`, `js`,
  `mjs`, `css`, `json`, `txt`, `svg`, `ico`, `png`, `webp`, `woff2`, `woff` and `webmanifest`.
  Text types carry `charset=utf-8`. A file with another extension fails the build, and the message
  names the file and the table. With `nosniff`, a wrong type stops a script in the browser. So a
  new kind of file is a decision here, not a guess.
- **The hashes.** `csp-hashes.json` must be one JSON object with exactly the keys `script-src`
  and `style-src`. Each value is a list of strings. Each string must be `'sha256-`, then 43
  characters of base64, then `='`. The 43 characters are the canonical encoding of 32 bytes, so the
  last one has its two padding bits zero. Anything else fails the build. So no release of the
  console can put `'unsafe-inline'`, a host or another keyword into the policy of this server.
- **The policy.** Each build with the feature prints one `cargo:warning` line with the length of
  the policy in bytes. Past 4 KiB, the line adds that a proxy with a 4 KiB buffer for the headers
  of an answer refuses it, as nginx does with its default `proxy_buffer_size`. Past 16 KiB, the
  checks fail the build.
- **The output.** `build.rs` writes each checked body to `OUT_DIR/console/<index>`, and
  `files.rs` into `OUT_DIR`. It copies the bodies because a file of the unpacked directory can
  change between the check and the moment `rustc` reads it. The copy holds the bytes that the
  checks passed. `files.rs` holds `POLICY`, the policy as one constant, and `FILES`, a table sorted
  by path. Each row is the path, `include_bytes!` of the absolute path of the copy, the type and
  the tag. The tag is the first 16 hexadecimal digits of the SHA-256 of the file, in double quotes,
  as the value of `ETag`. Each string goes in with the debug format of Rust, which writes a valid
  string literal. `cargo:rerun-if-changed` names the pin and the directory, and
  `cargo:rerun-if-env-changed` names `TADORU_CONSOLE_DIR`. A write that fails names the file it
  writes. A refusal prints its one line and exits nonzero, with no panic.

The checks of the build are pure functions in `crates/console-files/src/check.rs`: they take the
text of the pin and a list of paths with their bytes. The walk, the read of the pin and the writer
of `files.rs` are in `crates/console-files/src/walk.rs`. `build.rs` takes both files with
`#[path]`, so the tests of the crate test the code that the build runs. `build.rs` itself only
joins them.

The library compiles `check.rs` and `walk.rs` only for its tests, so it opens no file. With the
feature `embed`, it includes `files.rs` in a private module. `files.rs` holds one `File` per row,
and `Files::embedded` reads it.
The crates of the checks and the walk, `sha2`, `toml`, `serde`, `serde_json`, `thiserror` and
`rustix`, are build-dependencies and dev-dependencies both. Part one A holds the reader of the pin,
the rules of a name and the table of types. Part one B adds the match of the files with the list,
the bounds of the directory, the reader of `csp-hashes.json` and the policy. `serde` derives the
reader of `csp-hashes.json`, so a key that comes twice is refused, and `thiserror` derives the one
error enum of the crate, `Refusal`. A refusal prints each value from the download with the debug
format of Rust, so a message is one line with its control characters escaped. A pin key that this
page does not name is refused. A digest is 64 lower case hexadecimal digits, as `sha256sum` writes
them. The folded form of case has no NFC because the standard library has none, and no crate of the
workspace brings one. The rules of a name are for a build on Linux or macOS. A build on Windows
would also need to refuse, among others, a drive prefix, the characters `:`, `"`, `<`, `>`, `|` and
`*`, a segment that ends in `.` or a space, and the reserved names of devices. The text types of the
table are the `text/` types: `html`, `js`, `mjs`, `css` and `txt`. `json` is `application/json` and
`webmanifest` is `application/manifest+json`, with no charset, as RFC 8259 defines no charset
parameter. `ico` is `image/x-icon`.

**`include_bytes!`, not `rust-embed`.** RustFS embeds its folder with the `rust-embed` crate. Here
the table that `build.rs` writes embeds the files with `include_bytes!`, for three reasons:

- The rows of the table are the files that the checks passed, and no others. `rust-embed` walks
  the folder again by its own rules, apart from the checks. A file that the checks never saw can
  then enter the binary.
- The type and the tag of each file come from the same checks. `rust-embed` brings its own guess
  of a type, through `mime_guess`, which disagrees with the closed table above.
- It needs no new dependency. `include_bytes!` is the language, and `build.rs` needs only `sha2`,
  `toml`, `serde`, `serde_json` and `thiserror`, which the workspace already holds.

The crate answers two questions:

```rust
/// One file of the console, as the build embedded it.
pub struct File {
    pub path: &'static str,
    pub body: &'static [u8],
    pub content_type: &'static str,
    pub etag: &'static str,
}

/// What a path of a request names.
pub enum Lookup<'a> {
    /// A file, as it is.
    Found(&'a File),
    /// A directory whose `index.html` exists, written without its last `/`.
    AddSlash,
    /// A path with a file extension and no file. The body is `404.html`.
    Missing(&'a File),
    /// Any other path. The body is `index.html`.
    Page(&'a File),
    /// A path that does not decode, or that holds what no name of the table can hold.
    Refused,
}

impl Files {
    /// A table sorted by path, with no path twice, that holds `index.html` and `404.html`.
    /// Any other table is `None`.
    pub const fn new(files: &'static [File], policy: &'static str) -> Option<Files>;
    /// Every file of the pinned build. Only with the feature `embed`.
    pub fn embedded() -> &'static Files;
    pub fn lookup(&self, path: &str) -> Lookup<'_>;
    /// The value of `Content-Security-Policy` for a console file.
    pub fn policy(&self) -> &'static str;
}
```

`Files` is a table that a test can also build by hand. So the rules of `lookup` have tests with no
unpacked console and no feature. `lookup` searches the table by halves, so `Files::new` refuses a
table that is out of order rather than sorting it, and one that lacks a fallback file, because
`Missing` and `Page` need both. `new` is `const`. `Files::embedded` is a `static` built by it, so
the check runs as the crate compiles. A `files.rs` that it refuses fails the build, and a call
allocates nothing. At the bounds of the build, 4096 names of 512 bytes that share a long prefix,
the check takes some seconds and passes the step count of the lint `long_running_const_eval`. So
the `static` allows that lint. 4096 names that share 64 bytes stay under it.

`api` gains the feature `console`, which turns on `dep:console-files` and `console-files/embed`.
The binary gains the feature `console`, which turns on `api/console`. The feature is off by
default, so `cargo build` and `cargo test` need no download. The image build turns it on. Without
it, the crate is not in the build at all, so the binary holds no console file. The preflight of
the binary then refuses a revision with a non-empty `console_listen`: "console_listen names
192.168.1.2:5343, and this build holds no console. Build with the console feature, or use
api_listen".

Rejected: the files in this repository. Each console release then adds megabytes of generated
JavaScript to the history. Rejected: "latest" at build time, which RustFS does. Two builds of one
commit then hold two consoles. Rejected: a zip reader in Rust, our own or the `zip` crate. The
script and `unzip` do that work outside the build, and the list of digests checks what they wrote.
ADR-090 records the choice.

### A console built from source

`scripts/pin-local-console.sh <console checkout>` serves a developer who wants to try the server
with a console that is not a release. It runs `pnpm install --frozen-lockfile`, `pnpm build` and
`pnpm release` in the checkout, through `mise exec -C <checkout>` where mise is on `PATH`. It then
gives the zip of `pnpm release` to `scripts/fetch-console.sh --local <version> <zip>`, and the
version comes from the `package.json` of the checkout. It has no pin writer of its own: the
`--local` mode of the fetch script skips the download and then runs the code of `--pin`. That is
the screen of the names in the zip, the table of types, the three required files, the bounds, the
`url_ok` shape, and the swap with its rollback. So the pin is made from the zip, and the files
that the build checks are the files of that zip.

The pin it writes is not a release, and the first line of `console.toml` says so: `# A LOCAL PIN`.
The script creates or rewrites that file. It replaces a pin with that line without a question,
so a second run needs no `--force`. It refuses to replace a pin without it, which may be the real
one, unless it gets `--force`. A test in `crates/console-files` fails when git tracks a
`console.toml` that carries the line. The `url` names the release that the version would have,
but the build is not that release, even where a release of that version exists. The build of
the console runs first, so a failed build changes nothing here. The script does not set
`TADORU_CONSOLE_DIR`, because a directory named there is checked against the pin too. The tests
of `fetch.rs` run it with a `pnpm` and a `mise` of their own.

### Serving a console file

A console path is the path of the request target, with no query. The lookup decodes each `%`
escape once, strictly: two hexadecimal digits, and a result that is UTF-8. A path that does not
decode, or that decodes to a byte that no name can hold, answers 400. Those bytes are `/` from
`%2F`, `\`, `%`, a control character, `?` and `#`. The decoded path then matches a name of the
table. A browser writes `(` and `)` as they are, and a client that escapes them as `%28` and `%29`
reaches the same file. The lookup never touches a file system, so no path can leave the table.

The same bytes are refused when the path holds them as they are, with no escape: no name holds
them, whichever way they are written. A path that does not start with `/` is refused too. So is a
path with a `.` segment or a `..` segment anywhere, written as it is or as escapes, and a path with
an empty segment other than the one after its last `/`. `//`, `/..`, `/a/.`, `/a/../b` and
`/a/%2E%2E/b` are refused. No name of the table holds one, and a
browser removes the dot segments before it sends a path. So the lookup refuses them, rather than
remove them itself and reach a file by another spelling. A format character, such as U+200B, is
not refused. No name holds one either, so such a path falls to the rows below.

A path that ends in `/` never answers 404. When `<path>index.html` is not a file, it answers
`index.html`, as `/x.js/` does.

| Request                                                  | Answer                           |
| -------------------------------------------------------- | -------------------------------- |
| `GET` or `HEAD` of `/`                                   | 200, `index.html`                |
| A path that names a file of the table                    | 200, that file                   |
| A path that ends in `/`, where `<path>index.html` is one | 200, that file                   |
| No last `/`, and `<path>/index.html` is a file           | 308 to `<path>/`, with the query |
| Any other path whose last segment holds a `.`            | 404, with the body of `404.html` |
| Any other path                                           | 200, `index.html`                |
| A path that does not decode                              | 400                              |
| A method that is not `GET` or `HEAD`                     | 405, with `Allow: GET, HEAD`     |
| `If-None-Match` that names the tag of the file           | 304, with no body                |

The console is a single-page app that Vite builds (console ADR-045). It has one page, `index.html`,
and no directory of pages, so every path of a page gets `index.html` through the fallback, and the
router of the console reads the path. The rows for `<path>/index.html` and the 308 serve a console
that writes a directory per page, as the first plan of the console did with `trailingSlash`. The
pinned release writes none, so they meet no file of it. The 308 sends a path written by hand, such
as `/settings/dns`, to the page that such an export made for it. The `Location` is a path, so it
repeats no `Host` header that a client sent. The rule for a file extension and the rule for
`index.html` are the rules of console ADR-002.

A `HEAD` answer carries the headers and the `Content-Length` of the `GET` answer, and no body. A
`Range` header is ignored, so the answer is always the whole file. The server serves each file as
it is. It rewrites no byte, it adds no prefix and it compresses nothing.

What `api::console` decides beyond the table:

- **The method comes first.** Any method but `GET` and `HEAD` answers 405 on every console path,
  one that does not decode included.
- **`If-None-Match` uses the weak comparison** (RFC 9110 section 13.1.2). It is `*`, or a list of
  tags over one or more fields, with a comma between two tags. A tag matches where its opaque tag
  is the one of the file, with `W/` or without. An opaque tag is a quoted string of the bytes of
  `etagc` (RFC 9110 section 8.8.3), so it holds no space. A member that does not parse, or that
  another tag follows with no comma, ends the list, and names nothing. It counts only on
  an answer that would be 200, so a 404 ignores it (RFC 9110 section 13.2.1). The page fallback
  carries the tag of `index.html`, so it can answer 304 too.
- **A 304** carries the `ETag`, the `Cache-Control` and the other headers of the 200 that it stands
  for. It has no body, no `Content-Type` and no `Content-Length`. RFC 9110 section 8.6 lets a 304
  leave the length out. The plan sent the length of the 200, and review found that the HTTP/1
  encoder of hyper drops it while HTTP/2 keeps it.
- **`Cache-Control`** is `immutable` only for a file of `/assets/` that the path names. Vite writes
  each file that it names by its digest there, the scripts, the styles and the fonts. The folder
  `/_next/static/` of a Next.js export was the immutable one until the first pin, and it went with
  it: no release holds it, and a file there with no digest in its name would stay a year in a
  cache. The
  404, the page fallback, the 308, the 400 and the 405 are `no-cache`, because none of them is
  a file with a digest in its name.
- **The 308** builds its `Location` from the path of the request as it was sent, so each valid
  escape stays as the client wrote it. Every other byte that is not a `pchar` of RFC 3986, nor a
  `/`, nor a `?` in the query, goes out as its escape: raw UTF-8, which `http` lets a path hold, a
  `{` of the query, or a `%` with no two hexadecimal digits after it. So the value is a URI
  reference, and it can hold no CR or LF. The
  lookup refused every path that starts with `//` or holds `\`, so the value is a path on this
  origin and never a URL of another host.
- **The 400 and the 405** have a short body of plain text. A browser reads a console path and shows
  text, and the problem documents are the API's. Each one carries the headers of a console file.
- **Every console answer** carries the headers of "What an answer carries", the 308, the 400 and
  the 405 included. Where the policy of `Files` is not a header value, the answer carries the
  policy of the API, which runs no script, rather than no policy.

### The content security policy

Every console file goes out with one policy, which the build writes as a constant:

```text
default-src 'self'; script-src 'self' <each script hash>; style-src 'self' <each style hash>;
object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

The value is one line. It has `default-src 'self'` and `frame-ancestors 'none'`, which console
ADR-017 tests against, and the two lists of `csp-hashes.json`, in the order of the file. It never
has `'unsafe-inline'`, `'unsafe-eval'` or `'unsafe-hashes'`. The reader of the hashes cannot
produce one of them.

Three directives are new to the console: `object-src 'none'`, `base-uri 'none'` and
`form-action 'self'`. `default-src` does not cover the last two. The console has no plugin and no
`<base>` element. No form of it posts to another origin. So none of the three changes what a page
does. The console's own `scripts/serve-csp.ts` must send the same value, so a test of the
console sees what the server sends. That change goes into the console release that the pin names.

The list of script hashes covers every inline script of every page, because `csp-hashes.json` is one
list for the whole export. The pinned release carries no inline script: its one page loads
`/theme.js` and its module from files, so `script-src` holds no hash, and `style-src` holds the
hashes of its inline styles. A console that puts inline scripts in its pages makes the header grow
to some kilobytes. A proxy with a small buffer for the headers of an answer refuses it. nginx keeps
one memory page by default, through `proxy_buffer_size`, which is 4 KiB on most machines. So
`build.rs` measures the policy. It prints its size in a `cargo:warning` on each build. Past 4 KiB
the warning names the buffer of the proxy, and past 16 KiB the build fails. The manual names the
nginx setting to raise. A map of hashes per page needs a change of `csp-hashes.json` in the console,
and this file asks the console for it now. Until it arrives, the server sends the one list that the
console tests.

### Where the code lives

| Part                                                  | Crate or file                 |
| ----------------------------------------------------- | ----------------------------- |
| The four settings and their refusals                  | `crates/config/src/node.rs`   |
| `Door`, `Remote`, `ROUTES` and the guards             | `crates/api/src/guard.rs`     |
| The cookie function and the two classes of attempts   | `crates/api/src/auth.rs`      |
| The TLS configuration and the handshake               | `crates/api/src/tls.rs`       |
| The accept loop, the caps, the timeouts               | `crates/api/src/tcp.rs`       |
| The metric names                                      | `crates/api/src/telemetry.rs` |
| The answer of a console path                          | `crates/api/src/console.rs`   |
| The pin, the checks, the table, the policy            | `crates/console-files/`       |
| The bind, the certificate slot, the trust             | `tadoru/src/listeners.rs`     |
| The refusal of `console_listen` with no console       | `tadoru/src/main.rs`          |
| The download, the check and the unpack of the release | `scripts/fetch-console.sh`    |

The raw form of the four settings is in `crates/config/src/raw.rs`, beside `node.rs`.

`api` gains `rustls`, `tokio-rustls`, `metrics` and `http-body-util`, which the workspace already
holds. Its `description` in `Cargo.toml` changes: the API serves a Unix socket and the TLS
listeners, and the console files where the feature is on. `console-files` gets a `description`
of its own, and a row in `manual/crates.md`. `01-architecture.md` gains the crate and two rules:
`api` holds the listeners of the management API and never depends on `server`, and
`console-files` is pure and depends on nothing in the workspace.

`api::tcp` follows the accept loop of `tcp.rs` in `server` where the two face the same problem, and
it shares no code with it. The rules that it copies are the bounded graceful shutdown of
`02-doh.md` and the rule that no accept error ends a listener (below). Each copy has its own tests.

### The limits of a request

- **Connections:** 256 for one door address, and 16 for one TCP peer. A browser opens six over
  HTTP/1.1 and one over HTTP/2. A peer in `api_trust` is exempt from the cap of 16, and the cap of
  256 still holds it. A peer is the whole IPv4 address, or the first 64 bits of an IPv6 address,
  as the failed attempts count it: one host holds a whole `/64`. A connection takes its places
  before its handshake, so a refused one costs its accept alone.
- **The handshake:** 10 seconds, the ClientHello included, as for DoT.
- **An idle connection:** 30 seconds. The console polls 15 seconds after each read, so it keeps one
  connection.
- **The head of a request:** 16 KiB, read within 30 seconds. hyper starts the timer of the head
  while it waits on a kept connection, so 10 seconds closed kept connections (`02-doh.md`).
- **HTTP/2:** 32 streams at once on one connection, and a receive window of 256 KiB for the
  connection and for each stream. h2 holds what a peer sent up to the window before the handler
  reads it, outside the budgets of bodies, so 256 connections hold 64 MiB of payload at most,
  beside the budget of framing that h2 keeps, half the window. hyper's own window is 1 MiB. h2 0.4.20 drops an empty DATA frame rather than keep it, so a peer cannot
  fill the memory with frames that cost no window. A head of HTTP/2 that never ends reaches no
  handler, so no timer of a request holds it. The idle timeout and the close of the connection
  bound it, and while another request is in flight that request bounds it: `REQUEST_TIMEOUT`,
  then the idle timeout, then the close, about 75 seconds. Its header list holds 16 KiB at most.
- **A request after the close:** a connection of a door that shuts down refuses every new request
  before the router, so a peer of HTTP/2 that withholds the acknowledgment of the shutdown cannot
  keep sending changes on new streams. An idle close refuses nothing itself, because a browser
  retries a stream that the GOAWAY of hyper refuses, and not one that a refusal resets.
- **A body:** the limit of its route, a share of a budget of bodies in flight (4 MiB for the open
  routes, 28 MiB for the protected ones), and 10 seconds from the head to arrive. 8 MiB in 10
  seconds is about 6.7 Mbit/s.
- **One request:** 35 seconds, and 20 for a change: `REQUEST_TIMEOUT` and `WRITE_TIMEOUT`. The
  35 hold the 10 of the body, the 20 of a change and 5 more, so a slow body and a stuck change
  still answer with the problem document of the change. It was 30, which review found that the
  two could use up together.
- **A graceful shutdown:** 10 seconds at most for the connections. A peer that never acknowledges
  the PING frame of HTTP/2 is dropped at that bound (`02-doh.md`). A handler of HTTP/2 runs in a
  task of its own and ends at its own timeout, `REQUEST_TIMEOUT` at most.

The accept loop of a door never ends on an accept error. Two examples are too many open files and
a connection that the client reset before the accept. That is the rule of the DNS transports,
`Failures::absorb` in `crates/server/src/lib.rs`
(`01-wire-format-and-transports/06-tcp-transport.md`). An error about one peer is a line at
`debug`. A run of other errors logs at `warn` at its start and at every 10000th failure. After its
first few failures, the run waits a moment between accepts. `api` cannot call that function, so
`api::tcp` holds a copy of the rule. The socket listener gets the same copy, which closes the open
task of `09-http-api.md` and gap S5.

### Reload, start and stop

The doors follow `07-hot-reload.md`, as every listener does.

- The preflight binds each new address of `console_listen` and `api_listen`, as a
  `std::net::TcpListener`. A held port refuses the revision, and the old doors keep serving.
- The commit serves each new address and stops each address that the revision drops. A dropped
  address closes its listening socket. Each open connection on it then gets the bounded graceful
  shutdown. So the answer to the request that dropped the address still arrives. The drain is for
  an address that a revision drops: the stop of the process cuts a draining door as it cuts every
  listener.
- `api_trust` and `api_client_header` are read from the active generation, the snapshot of
  `config::Live`, at each request. The guard of `Remote` and the test of an exempt peer that the
  binary gives a door read the list through one function, `api::guard::trusts`, from the same
  `Live`. Each takes its own snapshot, so one request at the moment of a commit can meet two
  generations, and the next request reads the new one. The plan was one `ArcSwap` that each commit
  stores, a second copy that review found could disagree with the guard for longer. A new list
  needs no new listener, and it counts from the next request. A connection that was exempt as a
  proxy and is no longer trusted closes at its next request.
- A change of certificate needs no new listener either, because each handshake reads the slot.
- A start binds the doors in the preflight of the start, and a bind failure stops the start with
  the reason, as for every listener. The start commits its first revision before the state of the
  API exists, so a door that the commit serves waits for it, and the kernel holds its first
  clients meanwhile. `Listeners::serve_doors` hands the state over once the API is built, and the
  stop takes it back with `Listeners::forget_doors`. The state holds the applier, whose hook is the
  listener set, so without that the applier and its database never closed.

The listener set keys a door by `Kind::Console` or `Kind::Api` and its address. Each door address
costs 256 connections against the descriptor budget. The packaging test, which holds `LimitNOFILE`
to the listening addresses, counts each door address at its own weight.

### Metrics and logs

The names live in `crates/api/src/telemetry.rs`, with the prefix `dns_` of every metric of the
workspace, so `tadoru/tests/manual.rs` holds them to `manual/observability.md`:

- `dns_api_connections_open`, a gauge with the label `door`: `api` or `console`. A connection
  counts from the moment it takes its place of the door, its handshake included, to its end.
  The gauge is set to a level that the process keeps for each door, rather than moved by steps:
  the recorder arrives with the first revision that names `metrics_listen`, maybe after the first
  connections, and a step down that it never saw go up read -1.
- `dns_api_tls_handshake_failures_total`, a counter with the labels `door` and `reason`:
  `timeout`, `protocol`, `eof`, `no_certificate` and `challenge`, the reasons of
  `api::tls::Failure`. `timeout`, `protocol` and `eof` are the reasons of `01-dot.md`, and
  `no_certificate` the one of `06-acme.md`. A door answers no TLS-ALPN-01 check, so a ClientHello
  that offers `acme-tls/1` counts as `challenge`.
- `dns_api_attempts_refused_total`, a counter with the labels `door` and `class`, `login` or
  `credential`, for each 429 of the failed attempts. The 429 of a flush of the cache and of too
  many changes at once count elsewhere or not at all.
- `dns_api_bodies_waiting_total`, a counter with the label `door`, for each 503 `busy`.

The socket counts in none of them. The place that refuses an attempt does not know the door, so
the problem it answers carries a mark of what to count, and the outermost layer of the router of a
door counts it with the door. The mark never reaches the wire.

A failed login logs at `info` with the door, the client address and the name. On the socket the
uid takes the place of the address. Nothing bounds the name of a login, so the line holds it
escaped and cut to 64 characters, with its length where it was cut. The first 429 of a key in its
window logs at `warn`, once for each refusal, and a flood logs no more lines until a new window
starts. A window starts when the old one passes, at a failure of a key with none, and when a
success clears the key. The line names the class, the kind of the key with its address, and the
refusal: `attempts` or `in_flight`. It leaves out the door, the name and the identifier, because
an identifier is half of a credential. It is written after the lock of the counts is dropped, so
a log that blocks stalls no attempt. A 400 `proxy-header` logs at `warn` with the peer, because it
means a proxy that somebody set up wrong. No line carries a password, a token or a cookie.

### What this file leaves out

- A Unix socket for a local proxy in front of the console, as `doh.sock` is for DoH. The proxy
  connects to `console_listen` over TLS instead.
- The PROXY protocol on a door. A proxy of HTTP names the client in its header.
- A certificate that the server makes itself where no source is named. A browser warns about a
  self-signed certificate on every visit, and an operator who accepts that once accepts it for an
  attacker too. A node with no certificate source uses the socket, or names a certificate.
  **Its reason is superseded by ADR-344:** `tls_self_signed = true` lets an operator turn on a
  certificate that
  the node makes. The node keeps it, renews it with its key, and gives its fingerprints over the
  socket (`11-console-parity/07-web-service.md`). The server still makes none where no source is
  named.
- CORS for a console on another origin (gap A3).
- The address in the audit rows, which phase 16 owns.
- Per-page policies, until the console writes a map of hashes per page.

### What this file takes from each RFC

- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110): `GET` and `HEAD` of a file, 405 with
  `Allow`, 308, `ETag` and `If-None-Match` with 304. No `Range`, and no other conditional header.
- [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111): `no-store` on every API answer, and
  `no-cache` and `max-age` on the console files. The server holds no cache.
- [RFC 8246](https://datatracker.ietf.org/doc/html/rfc8246): `immutable` on the files under
  `/assets/`.
- [RFC 3986](https://datatracker.ietf.org/doc/html/rfc3986): the bytes of a path and a query, which
  the `Location` of a 308 escapes to. The server parses no URI of its own.
- [RFC 6265](https://datatracker.ietf.org/doc/html/rfc6265): `Secure`, `HttpOnly`, `Path` and
  `Max-Age` on the session cookie, and the read of its pair in the `Cookie` header. Phase 03 wrote
  the cookie and its reader. `SameSite` comes from its draft successor.
- [CSP Level 3](https://www.w3.org/TR/CSP3/): hash sources, `default-src`, `object-src`,
  `base-uri`, `form-action` and `frame-ancestors`. No reporting.
- [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301),
  [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325) and
  [RFC 9113](https://datatracker.ietf.org/doc/html/rfc9113): the TLS settings above, and the
  HTTP/2 limits. rustls and hyper implement the protocols.

## Tasks

The first twenty tasks give exit criterion 3, `api_listen` over TLS. The next ten give exit
criteria 1 and 2, the console. The guards and the failed attempts land before the task that
exposes `api_listen`, so no build serves a TCP door without them. Each task that adds an answer or
a field regenerates `manual/api.md` in the same commit, with `TADORU_WRITE_API_REFERENCE=1`.

- [x] `console_listen` and `api_listen` in `node.toml`, with the refusals of "The settings" and a
      test for each one, the refusal of `tls-alpn-01` with a door on port 443 included.
      `api_listen` becomes a list, and the reader still takes the old string form. `acme_names`
      counts the two lists as TLS listeners. The preflight of the binary still refuses a non-empty
      `api_listen` with the message of ADR-018, until the task that exposes it. It refuses a
      non-empty `console_listen` until the task that serves that. `manual/configuration.md` gains
      the two settings, and `manual/api.md` is generated again, because `raw::Node` feeds the
      schema. Exit criteria 1, 2 and 3 need it.
- [x] `api_trust` and `api_client_header` in `node.toml`, with the refusals of "The settings" and
      a test for each one. `manual/configuration.md` gains the two settings, and `manual/api.md` is
      generated again. The first task held about 600 changed lines with the four settings, so the
      two of the proxy are a task of their own. Exit criterion 3 needs it.
- [x] `Door` as a fact of the router, the extractor that fails closed, and `ROUTES` with a row for
      every operation. A test compares `ROUTES` with the operations of the OpenAPI document in both
      directions. It fails for a second method added to a path that is already there. Every 405
      carries `Allow`, and a test holds it on every path, `OPTIONS` included. Every test that
      builds a router names `Door::Socket`. Exit criterion 3 needs it.
- [x] `Attempts` with reservations: `allow` over the keys of one attempt, under one lock, and a
      `Reservation` that ends in `failed`, `succeeded` or a drop. The keys stay those of today, so
      every caller of `allow`, `failed` and `succeeded` moves to the reservation and nothing else
      changes. A test runs good and bad tries of one token at once and holds the count of the
      identifier to the bad ones. A test holds a later key at its limit to a 429 that reserves
      nothing on the earlier keys. A test holds a dropped reservation, such as a 503 of the hashing
      permit, to no count. A test holds that ten wrong passwords, and not five, reach the limit.
      Exit criterion 3 needs it.
- [x] The two classes and the keys of an address and of the `/48`, with the prefix of 64 bits.
      The keys take an address as an argument, so the tests need no TCP door. A test sends 100
      requests with a good token from one address in a minute, and all of them answer. A test
      sends 31 bad tokens at once from one address, and at least one gets 429. A test holds that a
      stranger who locks a name from one address leaves it open from another. A test holds failures
      from 200 `/64`s of one `/48` to the limit of the `/48`. A test holds that bad tokens leave the
      login budget whole. `manual/accounts.md` says how the count works. This ticks the
      per-address task of `10-auth-tokens.md`. Exit criterion 3 needs it.
- [x] The guard of the role, as a layer that reads `ROUTES` and is not yet on any router. Unit
      tests run it through a small router of its own. They hold the 401, the 429 and the 403. They
      hold the socket's word for a row that takes it, and a credential that wins over that word.
      Exit criterion 3 needs it.
- [x] The guard of the role on every door. The routers of the API take the layer. A test sends 8 MiB
      with no credential to `PATCH /api/server` and gets 401, and with a viewer token gets 403. Both
      hold that the server read the head alone. A test on the socket holds that the uid of the
      server still writes. The OpenAPI document declares the 401 and the 429 on every protected
      route, and the 403 on each one that can refuse a caller who proved who they are, with the
      order before 400 and 415. Where a handler gives the same answer for a reason of its own, the
      document says that reason comes from the handler, after the guard. A test walks every row
      through the real router with no credential. This ticks the body task of `09-http-api.md`. The
      probe route `/door` of the tests gets an open row under `cfg(test)`, and the module comment of
      `auth` stops saying that axum reads the body first. Exit criterion 3 needs it.
- [x] The limits of a body and the two budgets of bodies in flight. A test holds a head that
      declares one byte past the limit of its row to 413, with nothing taken from a budget. A test
      holds a body with no length that runs past the limit to 413. A test fills the open budget with
      heads that send no body, and holds a protected request to its answer. A test holds a body that
      does not arrive to 408, and its bytes back in the budget. A test fills a budget and holds the
      next request to 503. The OpenAPI document declares the 408, the 413 and the 503. Exit
      criterion 3 needs it.
- [x] One deadline for a change of a zone, across its tries. `zone_changes` tries a change up to
      three times, and each try waited up to `WRITE_TIMEOUT`, so a change could outlast
      `REQUEST_TIMEOUT` and end in its bare 503. Now one instant bounds every try of a change of a
      zone, its reads of the ledger and of the files, and the checks and the write of a freeze or
      a thaw. A try that starts with no time left records nothing and answers `out-of-time`, which
      is safe to send again. A test holds a first try behind a held change until it meets `Moved`,
      holds the second try on the write path again, and holds the answer to `still-writing` at
      `WRITE_TIMEOUT` after the request began. A test holds a try with no time left to no
      revision and no row. Found by the review of the limits of a body.
- [x] Bound the work that keeps a body after its answer. A refused keyed change
      (`refuse_keyed_as`) and a change past `WRITE_TIMEOUT` keep their text in a blocking task
      after the answer gives the bytes back. The first took no place in `WRITING_AT_ONCE`, and
      waited with no bound. Now every refusal takes a place and waits until the deadline of its
      route, as a change does. A refusal is answered once the applier decided it: one with no key
      that is not decided by the deadline answers `out-of-time`, never its problem, because a
      stale `If-Match` is a conflict first. A test holds the write path, fills the places with
      keyed refusals, holds the next one to `too-many-changes`, holds the waiting ones to
      `still-writing` at the deadline, and holds the change to land after the hold goes. A test
      holds a stale refusal with no key to `out-of-time`. Found by the review of the limits of a
      body.
- [x] The answer headers of every door, and the reading of `/api/health` that chooses between
      `Liveness` and the whole report. A test per header holds its value on an API answer. With a
      dead cookie, `/api/openapi.json`, `/api/setup` and `POST /api/session` answer as before, and a
      test holds it. A login with a dead cookie gets a new session. `manual/api.md` says that
      every answer carries `Cache-Control: no-store`. The OpenAPI document declares `anyOf` for
      the health answer, and the 401 and the 429 of a TCP door on it. Exit criterion 3 needs it.
- [x] `api::tls`: the TLS configuration and the handshake, with the ALPN and the slot of an
      empty certificate. The tests use a certificate from `rcgen`. A client with `h2` gets
      HTTP/2, and a client with no ALPN gets HTTP/1.1. A client with only `dot` or only
      `acme-tls/1` fails the handshake. Exit criterion 3 needs it.
- [x] `api::tcp`: the accept loop with its caps and timeouts, `TcpPeer`, the bounded graceful
      shutdown, and the copy of the rule of accept errors for the doors and for the socket. A test
      runs a door on loopback, and a rustls client with a bearer token reads `/api/server` over
      HTTP/2 and over HTTP/1.1. A test holds the cap of a peer and the cap of a door, with small
      limits. A test holds a polled connection open across two idle timeouts and an idle one to
      its close. A test holds a shutdown to its bound, with the listening socket closed first. A
      test holds a request after the close away from the router. A test holds the rule that keeps
      an accept loop running, which both loops call for every error. The task as planned held
      about 800 changed lines with the cookie, so the cookie of a TCP door is a task of its own.
      `api::tcp::serve` takes a closure that says which peer is exempt from the cap of a peer,
      which the task of `Remote` fills from `api_trust`. `serve_with` takes the limits, so a test
      runs them small on a real clock: a paused clock moves on whenever a task waits on a socket,
      and 256 sockets of a test can pass the limit of open files. Exit criterion 3 needs it.
- [x] `auth::session_cookie` adds `Secure` on a TCP door, and replaces `auth::cleared_cookie`, so
      one function writes every form of the cookie. A test holds every route that takes the
      socket's word to 401 over TCP with no credential. A test holds the `Secure` flag of a login
      over TCP, and its absence on the socket. Exit criterion 3 needs it.
- [x] `Remote` for each request, `api_trust` and `api_client_header`, and `/api/health` on a TCP
      door. A test sends two requests of a trusted proxy, with two client addresses, and holds them
      to two keys. A test holds ten wrong passwords of one client to that client alone. A test holds
      a header from a peer outside `api_trust` to no effect, and a trusted proxy with no header to 400. An open health read gets `Liveness`. A dead cookie gets 401, and the cookie is cleared. A
      viewer token gets the whole report. The failed attempts of `/api/health`, of a login and of a
      setup take the address of `Remote`. The OpenAPI document declares the 400.
      `manual/troubleshooting.md` gains `proxy-header`. This ticks the task of `09-http-api.md` that
      shrinks `/health` and its `X-Forwarded-For` task. The task as planned held the close of an
      exempt connection as well, which is a task of its own. Exit criterion 3 needs it.
- [x] A proxy dropped from `api_trust` loses its exempt connection: `api::tcp::serve` reads the
      trust of each request, and a request on an exempt connection whose peer is no longer in
      `api_trust` gets no answer. HTTP/2 resets its stream, HTTP/1.1 answers 503 with
      `Connection: close`, and the connection starts its bounded shutdown. A test drops the proxy
      from `api_trust`, and holds its open connection to a close at its next request. Exit
      criterion 3 needs it.
- [x] The listener set holds `api_listen`, still refused by `node_refusals`. `Kind::Api`, the bind
      in the preflight, the serve after the commit, and the stop of a dropped address by an abort,
      as for every other listener. `Configurations` gains `management`, and `Served::store` and
      `Served::clear` write its slot. The trust is read from the active generation at each
      request, through `api::guard::trusts`, the reader of the guard. `Listeners::serve_doors`
      hands the state of the API to the doors, and `Listeners::forget_doors` takes it back at the
      stop. The tests drive the listener set directly. A client on loopback reads `/api/server`
      with a token through a door that was bound before the state arrived. A change of
      certificate reaches the door. Exit criterion 3 needs it.
- [x] The doors drain. `Kind::Console`, which serves the router of the API until the console files
      arrive. A dropped address of either list stops its door rather than aborting it, so the
      door closes its listening socket and gives each open connection the bounded graceful
      shutdown. A test holds a request in flight on a door that a revision drops to its answer. A
      move from `api_listen` to `console_listen` in one revision is refused, and the old door
      keeps serving. Exit criterion 3 needs it.
- [x] The metrics and the logs of the doors. The four metrics of "Metrics and logs" land in
      `crates/api/src/telemetry.rs`, with their rows in `manual/observability.md`, and the doors
      count them. A failed login logs at `info`, and the first 429 of a key in its window at
      `warn`. A test holds each metric to the event that counts it. Exit criterion 3 needs it.
- [x] `api_listen` exposed. The refusal of `api_listen` in `node_refusals` goes. The packaging
      test counts the door at 256. `manual/console.md` is a new page that starts with `api_listen`
      and a token. It joins the tables of `manual/README.md` and of `README.md`. Exit criterion 3
      needs it. As built, the test counts two door addresses, one of each list, at 256
      connections and the listening socket each. That makes 6,570 descriptors, so `LimitNOFILE`
      stays 8192.
- [x] `console-files`, part one A: the crate, its `description`, its row in `manual/crates.md`,
      `01-architecture.md`, and `check.rs` with the reader of the pin, the rules of a name and the
      table of types. Nothing depends on the crate yet. The tests refuse a name that holds `..`, a
      control character, a format character or `%`, and take a UTF-8 name and a name with
      `(dashboard)`. A property test holds that a name the rules take has no `.`, `..` or empty
      segment, no control character, and no `%`, `?` or `#`. The tests refuse a URL with a query, a
      fragment, user information, no host, a bad port or a path that is not the layout of a release,
      a version that does not start with a digit, a digest that is not 64 hexadecimal digits, an
      unknown key, an entry that is not a table, a file with no type, a path that comes twice, two
      paths or two directories that differ by case once folded, a path that is both a file and a
      directory, and more than 4096 files. No cut of a pin panics. Exit criteria 1 and 2 need it.
- [x] `console-files`, part one B: `check.rs` matches the files with the list and holds the
      bounds of the directory, 4096 files and 64 MiB. It reads `csp-hashes.json` and writes the
      policy, with its warning and its bound. The tests give the checks lists of paths and bytes.
      They refuse a file that the pin lacks, a listed file that is missing and a digest that
      differs, and a hash string with `'unsafe-inline'`. Exit criteria 1 and 2 need it.
- [x] `scripts/fetch-console.sh`, its two modes, and the lines of `.gitignore`. A run with no
      argument fetches the pinned release, checks it and unpacks it, and a second run replaces the
      directory whole. A run against a zip whose digest differs unpacks nothing and leaves the old
      directory as it was. A run of `--pin` writes a pin that the reader of part one takes. The
      tests run the script against a local HTTPS server. Exit criteria 1 and 2 need it.
- [x] `console-files`, part two: `build.rs` behind `embed`. It walks the directory, refuses a link,
      runs the checks of part one and writes `files.rs` with `include_bytes!`. The walk stops at
      4097 entries, and at 64 MiB by the sizes of the metadata, before it reads a body, because
      `check` takes bodies already read. `serde` and `serde_json` join `sha2`, `toml` and
      `thiserror` as build-dependencies. A build with the feature and no directory fails, and its
      message names the script. A build over the unpacked pinned release prints the size of the
      policy. Exit criteria 1 and 2 need it.
- [x] `console-files`, part three: `Files`, `lookup` with the decoding of escapes, and a property
      test. For any string, `lookup` never panics. It returns a file of the table, a fallback file,
      `AddSlash` or `Refused`. It never returns `AddSlash` for a path that ends in `/`. A test holds
      each row of "Serving a console file" with a table built by hand, and `%28dashboard%29` to the
      file of `(dashboard)`. Exit criteria 1 and 2 need it.
- [x] The console door: `api::console`, `router(Door::Console)` and the features `console` of
      `api` and of the binary. A test holds each row of "Serving a console file" through the
      router: the status, the body and the headers. The headers of an API answer, which
      `answer_headers` puts on every answer of the API router, stay off the console files, which
      carry their own. A test of a build without the feature holds the refusal of
      `console_listen`, with the message of "The console files in the binary". A build with the
      feature keeps the message of the first task, which says that the release does not serve the
      console yet, until the task that serves it. Exit criteria 1 and 2 need it.
- [x] `scripts/pin-local-console.sh <console checkout>`, so a developer can build the server with a
      console built from source. See "A console built from source" under "The console files in the
      binary". `manual/building.md` says how to use it.
- [x] The first pin of a compatible console, the first `console.toml`, which
      `scripts/fetch-console.sh --pin` writes (needs a release of `tadoru-console`). The console
      release reads `api_listen` as a string or as a list, and its `scripts/serve-csp.ts` sends the
      policy of this file. Its contract check takes the number that the server sends at that time.
      The pin names that release before `console_listen` serves any console. Exit criterion 1 needs
      it.
- [x] The binary serves `console_listen`, and `node_refusals` refuses it in a build without the
      feature. A test of a build with the feature reads each inline script of each embedded page.
      It holds that the hash of each one is in the policy. That test checks the file of the
      console. It is `tadoru/tests/console.rs`. A script with `src` and a data block, such as
      `type="application/json"`, need no hash, because the browser runs neither from its text.
      An inline style needs its hash in `style-src` too. The test is a smoke check of the real
      export, not an HTML parser. It can miss a script that a browser runs in unusual markup, and
      the live check below is the guard. `manual/console.md` gains the console, the certificate,
      the proxy, `api_trust`, the buffer of nginx, and the advice to give the console a host name
      that no other web service shares, because a cookie is not isolated by port.
      `manual/building.md` says how to build with the feature. Exit criteria 1 and 2 need it.
      (#324, #328)
- [ ] The image build runs `scripts/fetch-console.sh` and builds with the feature, in the
      Dockerfile, `packaging.yml` and `nightly-images.yml` (needs the first pin, because the
      script and a build with the feature stop without it). A CI job runs the script and the tests
      that need the embedded files. A test of `packaging/` holds that the Dockerfile reads
      the pin and names no digest of its own. `manual/install.md` says that the image holds the
      console. The release binary with the feature waits (needs the release workflow).
- [x] The live check, a manual test of the maintainer (needs the first pin): a build with the
      feature serves the pinned console on `console_listen` with a certificate. Each page of the
      page map loads in Firefox and in Chrome with no violation of the policy in the developer
      console. The network panel shows every call to `/api` on the origin of the page, and the
      session cookie with `Secure`. A script on another host reads `/api/server` on `api_listen`
      with a token. Exit criteria 1 and 3 need it.
      - Done on 2026-11-04. The maintainer runs the server with the feature and the pin
        `0.1.0-alpha.1` on a host of the home network, as its fallback DNS server, built again on
        each push. They checked each point of this line, in Firefox and in Chrome.
- [x] A test starts the server with empty `console_listen` and `api_listen` lists and holds that
      no port of the console or the API is bound, and a test holds that a build without the
      `console` feature carries no console file. Exit criterion 2 needs them (the control with the
      feature needs the CI job of the image-build task, 01-console-listener.md:1617).
      - Done: `tadoru/tests/doors_off.rs` (Linux only) reads the listening TCP sockets of the
        child from `/proc`. With both lists empty, only the DNS port is bound. A control with an
        `api_listen` address binds that port too. A second test searches the binary for each
        hashed asset name and the tag of each file of the pin (the first 16 hex digits of its
        digest), and a build without the feature holds none.
      - The control with the feature ran on 2026-11-04 on the development machine, with the pin
        `0.1.0-alpha.1` from `scripts/fetch-console.sh`: `cargo test -p tadoru --features console
        --test doors_off` passed both tests at 7e736656. The CI job of the image-build task makes
        it run on each push.
      - Open: the arms for a build with the feature (the control of the second test, and the
        `console_listen` address in the first) are written and were not run, because the pinned
        release cannot be fetched on this machine. They need
        `cargo test -p tadoru --features console --test doors_off` where the console is unpacked.
- [x] `console_listen` takes port 5343 by default, not 8443 (ADR-169). The tests, the
      `node.toml` template, `manual/configuration.md`, `manual/console.md` and
      `manual/troubleshooting.md` change, and `manual/api.md` is generated again.
- [x] A refusal of the adoption of the config root that comes from the build or the machine, not
      from the files, does not stick. Today the command that adopts the files is named after their
      hash, so a start of a build without the console refuses `console_listen`, the log records the
      refusal, and a later start of a build with the console finds the same name and repeats the
      refusal for ever. The maintainer found it on 2026-10-31 and asked for the fix.
- [x] A first start that stops between the write of its first revision and the switch to it
      starts again: the start lets recovery finish before it refuses a missing pointer. The
      maintainer chose on 2026-10-31 to fix it with the refusal above.
- [x] The ledger of `state` records a new attempt of a command whose id is derived as
      `<id>#<revision>`. `record_attempt` looks up the newest attempt and records the new one in one
      transaction, and `Again` says when a refusal is judged again (ADR-200).
- [x] The config manager judges a refused command again through the ledger, under the lock of the
      applier: a save, a dry run and a repeat all read the newest attempt. A recorded success still
      replays.
- [x] The reconcile at a start judges a refused edit of the config root once again, until the edit
      was refused five times, a refusal of a pass of the watcher counted too, and every pass of the
      watcher keeps the refusal. The maintainer chose both on 2026-10-31.
- [x] An API write with no key, and so `tadoru config apply` while the server runs, is judged again
      when it is sent again after a refusal. The maintainer chose it on 2026-10-31.
- [x] `tadoru config rollback` sends a key of its own while the server runs, made once for each
      run, so a retry after a lost answer joins the first rollback and makes no second one.

One task of this file lands last in the phase, after feature 07, so `00-phase.md` lists it as the
final task of the phase: the second pin. It names the console release that takes the
`info.version` of the phase. That release uses the routes of features 02 to 07 (needs a release of
`tadoru-console`). It lands in the same commit as the move of `info.version`, or right after it.
Exit criterion 7 needs the pinned console to use the final routes.

`docs/00-project/03-rfc-index.md` changes in the tasks whose code each row describes. RFC 9110,
RFC 6265, RFC 8246, CSP Level 3 and draft-ietf-httpbis-rfc6265bis gain rows at `partial`. RFC
7301, RFC 9111, RFC 9113 and RFC 9325 add phase 10. This file owns them, through "What this file
takes from each RFC". `docs/99-reference/glossary.md` gains CSP, CORS and door with the first task
that uses each.

## Testing

**Unit and integration, in `cargo test`.**

- Every row of `ROUTES` answers 401 on a TCP door with no credential, except the open rows. The
  same walk with a token of each role holds the role column, with 403 below it. `ROUTES` and the
  operations of the OpenAPI document match in both directions. So a second method on a path that
  is already there fails the test until it has a row.
- A caller on the socket with the server's uid acts as `operator`. The same request over TCP from
  loopback gets 401.
- A login over TCP sets the cookie with `Secure`, `HttpOnly`, `SameSite=Strict` and `Path=/api`.
  A login on the socket sets it without `Secure`.
- No answer of any door carries a header that starts with `Access-Control-`. `OPTIONS` answers 405
  with `Allow`, on a protected path as well.
- An open `/api/health` over TCP answers `{ "live": true }` alone. A viewer token gets the whole
  report. A bad token gets 401 and counts a failure, and a dead cookie gets 401 and is cleared.
- A head that declares more than the limit of its row answers 413 and takes nothing from a
  budget. A body of 8 MiB with no credential or with a viewer token to `PATCH /api/server` answers
  401 or 403 before the body is read. Heads with no body fill the open budget alone. A full budget
  answers 503, and a body that does not arrive answers 408.
- Good and bad tries of one identifier at once count the bad ones alone. A 503 of the hashing
  permit counts nothing. A dead cookie does not stop `POST /api/session`.
- Ten wrong passwords for one name from one address reach the limit, and the eleventh answers 429
  without a hash. The same name from another address still logs in. A hundred good requests from
  one address all answer. Two IPv6 addresses of one `/64` share a count, and 200 `/64`s of one `/48`
  reach the limit of the `/48`.
- A trusted proxy that names a client: the count is the client's, for each request of a connection.
  A proxy with no header: 400. A peer outside `api_trust` that sends a header: its own address.
- A handshake that offers only `dot`, or only `acme-tls/1`, fails. A client with no ALPN gets
  HTTP/1.1, and a client that offers `h2` gets HTTP/2.
- An empty `console_listen` and an empty `api_listen` bind nothing: the listener set holds no
  door. A revision that adds an address binds it, and one that drops it stops it.
- Each row of the table of "Serving a console file", and an escaped path.
- The checks of the build refuse a file that the pin lacks, a listed file that is missing, a
  digest that differs, a link, and each bad name. They take a UTF-8 name and a name with
  `(dashboard)`.
- Every inline script of every embedded page has its hash in the policy, and the policy holds no
  `'unsafe-` keyword (with the feature).

**Watch it fail.** The test of the socket's word over TCP fails with the extensions inserted on the
TCP door. The test of ten wrong passwords fails with the second count put back. The test of a
hundred good requests fails with the refund taken out. The test of two clients of one proxy fails
with the header ignored. The test of a viewer's 8 MiB fails with the role
checked in the handler alone. The test of good and bad tries at once fails with `succeeded` that
clears the whole key, as today.

**Live.** The manual test of the tasks, and these calls:

```bash
curl --cacert ca.pem -H "Authorization: Bearer $TOKEN" https://dns.example.net:8453/api/server
curl --cacert ca.pem -sI https://dns.example.net:5343/ | grep -i content-security-policy
curl --cacert ca.pem -s https://dns.example.net:5343/api/health
```

## References

- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) - HTTP Semantics. Section 9.3.2 is
  `HEAD`, 8.8.3 `ETag`, 13.1.2 `If-None-Match`, 15.4.5 304, 15.4.9 308 and 15.5.6 405.
- [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) - HTTP Caching. Sections 5.2.2.4 and
  5.2.2.5.
- [RFC 8246](https://datatracker.ietf.org/doc/html/rfc8246) - HTTP Immutable Responses.
- [RFC 6265](https://datatracker.ietf.org/doc/html/rfc6265) - HTTP State Management Mechanism,
  the cookies. Section 4.1.2 is the attributes, and section 8.5 the ports.
- [Cookies: HTTP State Management Mechanism](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)
  - the draft successor of RFC 6265, for `SameSite`.
- [Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) - the policy and hash sources.
- [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) - TLS 1.3.
- [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301) - ALPN.
- [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325) - the rules for using TLS.
- [RFC 7239](https://datatracker.ietf.org/doc/html/rfc7239) - `Forwarded`, which this file does
  not read.
- RustFS, `build-rustfs.sh` (`download_console_assets`) and `rustfs/src/admin/console.rs` - the
  split of a script that fetches and a build that embeds, which this file follows with a pin.
- ADR-008, ADR-018, ADR-020, ADR-025, ADR-033, ADR-059, ADR-086 and ADR-087 in
  `00-project/02-decisions.md`, and the three drafts of this feature.
- Console ADR-001, ADR-002, ADR-003, ADR-004 and ADR-017 in the decision log of `tadoru-console`,
  and its `scripts/release.ts`.
- `03-config-store-and-api/09-http-api.md` and `10-auth-tokens.md` - the API and its credentials.
- `08-encrypted-transports/01-dot.md`, `02-doh.md` and `06-acme.md` - the certificate, its slots,
  the handshake and the rules that these doors copy.
- `docs/99-reference/admin-portal-gaps.md` - gaps A1, A2, A3, A5, S1, S2, S3 and S5.
