# ACME Certificates

Tracked in [#70](https://github.com/bitcldr/tadoru/issues/70).

## What

The server gets its own TLS (Transport Layer Security,
[RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)) certificate from a certificate
authority, and renews it before it expires. The protocol is ACME, the Automatic Certificate
Management Environment of [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555).
[Let's Encrypt](https://letsencrypt.org/) speaks it. The certificate then serves the TLS listeners
of `01-dot.md`, through the same configuration rebuild that serves a certificate from files.

The authority asks the server to prove that it controls each name. This file builds two of the
proofs. HTTP-01 (RFC 8555 section 8.3) answers one HTTP request on port 80. TLS-ALPN-01
([RFC 8737](https://datatracker.ietf.org/doc/html/rfc8737)) answers one TLS handshake on port 443.
DNS-01 (RFC 8555 section 8.4) puts a TXT record into a zone. The server can publish that record
itself once it serves zones. So DNS-01 arrives in phase 09
(`09-authoritative-zones/09-acme-dns01.md`).

This file also says where the two keys live and at what time the server renews. It says how the
server stays inside the rate limits of Let's Encrypt.

## Why

A phone that uses this server as its private DNS checks the certificate against the public trust
store of the phone. A self-signed certificate fails that check. So the phase exit criterion needs a
certificate from a public authority.

`01-dot.md` reads a certificate that certbot or another tool keeps current. That works, but it is a
second program with its own timer, its own hook and its own failures. The vision of the project
(`00-project/00-vision.md`) puts ACME inside the server. Then one process owns the certificate, the
health report shows the renewal, and a fresh install needs no other tool.

Without renewal a certificate from Let's Encrypt stops working after 90 days. Every client then
refuses the handshake, and the server is silent for all of them at once.

## Spec

This section holds the rules that bind a client. Where it says that the RFC asks for a thing, the
RFC words it as a recommendation rather than as a must.

### Transport and requests (RFC 8555 section 6)

- Every request goes over HTTPS ([HTTP over TLS](https://en.wikipedia.org/wiki/HTTPS))
  (section 6.1). A client must send a `User-Agent` header field
  (section 6.1).
- Every POST body is a JWS (JSON Web Signature,
  [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515)) in the flattened JSON
  ([JavaScript Object Notation](https://datatracker.ietf.org/doc/html/rfc8259)) serialization
  (section 6.2). Its content type must be
  `application/jose+json`.
- The protected header holds `alg`, `nonce` and `url` (section 6.2). It holds `jwk` for a request
  that creates the account, and `kid`, the account URL, for every other request (section 6.2).
- The `alg` must not be `none` or a MAC algorithm. A server must support `ES256` (section 6.2).
- A read of an object is a POST with an empty payload, "POST-as-GET" (section 6.3). The directory
  and a fresh nonce are the two plain GET or HEAD requests.
- Each request carries a nonce that the server issued. Every answer carries a fresh one in the
  `Replay-Nonce` header field (section 6.5). The `newNonce` resource gives one on request
  (section 7.2).
- A nonce that the server refuses comes back as the error `badNonce`. That answer carries a new
  nonce, and the RFC asks the client to send the request again with it (section 6.5).
- An error is a problem document of type `application/problem+json` (section 6.7). Its `type`
  names the error, for example `urn:ietf:params:acme:error:rateLimited`.

### Objects and the order flow (RFC 8555 section 7)

- The directory is one JSON object at a known URL. It names `newNonce`, `newAccount`, `newOrder`,
  `revokeCert` and `keyChange`, and an optional `meta` object (section 7.1.1).
- `meta` can name `termsOfService` and can set `externalAccountRequired` (section 7.1.1).
- A new account sends `termsOfServiceAgreed` and an optional `contact` list (section 7.3). The
  answer's `Location` header field is the account URL, which later requests send as `kid`.
- `onlyReturnExisting` asks for the account of a key without making one (section 7.3.1).
- A new order names its identifiers. Each is `{"type": "dns", "value": <name>}` (section 7.4).
- The order lists its identifiers and the authorizations that the authority wants, which are not
  one per identifier (section 7.1.3). The machine needs the identifiers, and holds them to the
  names of the plan in any case. It reads every authorization, also of an order that is ready at
  once. Two can be for one name, and the finalize waits until each name has one. Each authorization
  offers challenges, and one valid challenge makes it valid (section 7.5).
- The client starts a challenge with a POST of the empty object `{}` to the challenge URL
  (section 7.5.1). It then reads the authorization until its status settles.
- When every authorization is valid, the order is `ready`. The client then posts a CSR
  (Certificate Signing Request, [RFC 2986](https://datatracker.ietf.org/doc/html/rfc2986)) to the
  `finalize` URL (section 7.4).
- The CSR must name the exact set of identifiers of the order (section 7.4).
- The order moves through `processing` to `valid`, and then names the `certificate` URL. A
  POST-as-GET there returns the chain as `application/pem-certificate-chain` (section 7.4.2).
- A status moves one way: `pending`, `ready`, `processing`, `valid`, or `invalid` at any step
  (section 7.1.6).
- A server can send `Retry-After` while an object is still in work. The client then waits that
  long before it reads the object again (sections 7.4 and 8.2).
- A changed terms of service comes back as the error `userActionRequired`, with a link to the new
  terms (section 7.3.3).
- `keyChange` replaces the account key. The inner JWS is signed by the new key, and the outer JWS
  by the old one (section 7.3.5).

### The key authorization and HTTP-01 (RFC 8555 section 8)

- The key authorization is the challenge `token`, a period, and the base64url JWK (JSON Web Key,
  [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517)) thumbprint of the account key
  (section 8.1). The thumbprint is the SHA-256 one of
  [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638).
- The client serves the key authorization at `/.well-known/acme-challenge/<token>` (section 8.3).
  The body must be the ASCII text of the key authorization.
- The authority sends that GET request to TCP port 80 (section 8.3). The RFC asks it to follow
  redirects.
- A token holds base64url characters alone (section 8.3). So a request path with any other
  character is not a challenge.

### TLS-ALPN-01 (RFC 8737)

- The authority opens TLS to port 443 of the name (section 3). It offers one ALPN
  (Application-Layer Protocol Negotiation,
  [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301)) protocol, `acme-tls/1`. It sends the
  name in SNI (Server Name Indication,
  [RFC 6066](https://datatracker.ietf.org/doc/html/rfc6066) section 3).
- The client answers with a self-signed certificate (section 3). The certificate must hold one
  `dNSName`, the name that the authority checks, and nothing else in its subjectAltName extension.
- That certificate must also hold the `acmeIdentifier` extension, marked critical (section 3). Its
  OID ([object identifier](https://en.wikipedia.org/wiki/Object_identifier)) is
  1.3.6.1.5.5.7.1.31. Its value is an OCTET STRING of the SHA-256 digest of the key
  authorization.
- The authority negotiates TLS 1.2 or a later version (section 4). After the handshake, neither
  side sends data, and the authority closes the connection (section 4).

### Renewal information (RFC 9773)

[RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) defines ACME Renewal Information (ARI).
A directory that supports it names a `renewalInfo` resource.

- The client names a certificate by its certificate ID. That is the base64url key identifier of
  its Authority Key Identifier extension, a period, and the base64url serial number.
- A plain GET of `renewalInfo/<certificate ID>` returns `suggestedWindow`, a `start` and an `end`
  time. The answer's `Retry-After` gives the time to ask again.
- The client picks a random moment inside the window, and renews then.
- A new order that replaces a certificate names it in the `replaces` field.

### Let's Encrypt

These are rules of one authority rather than of the RFC. They change, so the manual links to the
[rate limit page](https://letsencrypt.org/docs/rate-limits/) rather than copy the numbers. At the
time of writing:

| Limit                                              | Value              |
| -------------------------------------------------- | ------------------ |
| New certificates for the exact same set of names   | 5 per 7 days       |
| New certificates per registered domain             | 50 per 7 days      |
| New orders per account                             | 300 per 3 hours    |
| Failed authorizations per name per account         | 5 per hour         |
| New accounts per IP address                        | 10 per 3 hours     |

- Let's Encrypt exempts a renewal that ARI suggested from these limits.
- A certificate holds at most 100 names. A wildcard name needs DNS-01.
- Let's Encrypt checks from several networks at once. So port 80 or port 443 must answer from
  the whole Internet, not only from one network.
- The production directory is `https://acme-v02.api.letsencrypt.org/directory`. The staging
  directory is `https://acme-staging-v02.api.letsencrypt.org/directory`. Staging has higher limits,
  and no public trust store holds its root.

## Design

### Where the code lives

A new crate, `crates/acme/`. It holds the ACME client and nothing else. It speaks HTTPS to the
authority, answers the challenges, and writes `pki/acme/`. Nothing on the query path depends on it.
Its `Cargo.toml` description says this in those words.

The crate depends on `config`, for the checked node configuration, and on `tadoru-core`, for the
clock gate. It uses `hyper`, `tokio-rustls`, `rustls-native-certs`, `ring`, `serde_json` and
`arc-swap`, which the workspace already holds. It does not depend on `server`, and `server` does not
depend on it. The binary wires the two together.

Inside the crate, the protocol part has no IO, in the shape of ADR-044:

- `jws.rs` builds the flattened JWS and the JWK thumbprint, with base64url of its own.
- `der.rs` writes the CSR and the TLS-ALPN-01 certificate in DER (Distinguished Encoding Rules,
  [X.690](https://en.wikipedia.org/wiki/X.690)). It also reads the four fields that the
  client needs from an issued certificate: the serial number, `notBefore`, `notAfter` and the
  Authority Key Identifier.
- `order.rs` is the order machine. It takes one answer from the authority and returns the next
  request, or a result. It never touches a socket or a clock.

The IO part drives it:

- `client.rs` sends a request over HTTPS and keeps the nonce.
- `responder.rs` holds the table of the HTTP-01 tokens, which the plain HTTP listener of `server`
  reads.
- `store.rs` reads and writes `pki/acme/`.
- `task.rs` is the renewal task, which the binary spawns.

ADR-001 says protocol logic is hand-rolled, and ACME is protocol logic. So the crate uses no ACME
library. It also uses no `rcgen` at run time, because a CSR and a challenge certificate are small
DER structures. `rcgen` stays a development dependency, where it makes test certificates. The
cryptography is `ring`: key generation, ECDSA P-256 signing and SHA-256.

Rejected: `instant-acme` or a similar crate. It does the whole job, which is the part ADR-001 keeps
for this project. Rejected: `rcgen` as a run-time dependency. It brings its own DER writer and its
own crypto choices for two structures of a few hundred octets each.

### Configuration

ACME entries go in `node.toml`, beside the TLS entries of `01-dot.md`. A certificate names a host,
and the account and the keys belong to this machine (`pki/acme/` is node scope).

| Setting               | Default        | What it does                                                    |
| --------------------- | -------------- | --------------------------------------------------------------- |
| `acme_names`          | `[]`           | The names on the certificate. Empty turns ACME off               |
| `acme_directory`      | `letsencrypt`  | `letsencrypt`, `letsencrypt-staging`, or an `https://` URL      |
| `acme_terms_agreed`   | `false`        | The operator read the terms of the authority and agrees to them |
| `acme_contact`        | `[]`           | Optional `mailto:` addresses for the account                     |
| `acme_challenge`      | `http-01`      | `http-01`, `tls-alpn-01` or `dns-01`                             |
| `acme_http_listen`    | `[]`           | Addresses that answer HTTP-01. The port defaults to 80           |

The refusals:

- A name in `acme_names` that is not a valid host name of two labels or more, an IP address, or a
  duplicate. A wildcard is refused unless `acme_challenge = "dns-01"`
  (`09-authoritative-zones/09-acme-dns01.md`). The preflight checks that each name of `dns-01`
  has a place for its record.
  More than 100 names is refused too. The check stores each name in lower case, without a final
  dot, and compares duplicates in that form.
- A non-empty `acme_names` together with `tls_certificate_file` or `tls_private_key_file`. One
  certificate serves every name, so it comes from files or from ACME, never both.
- A non-empty `acme_names` with `acme_terms_agreed = false`. The RFC sends
  `termsOfServiceAgreed`, and only a person can agree.
- A non-empty `acme_names` with no TLS listener. A certificate that nothing serves is an order that
  spends a limit for nothing.
- `acme_challenge = "http-01"` with an empty `acme_http_listen`.
- `acme_challenge = "tls-alpn-01"` with both `tls_listen` and `https_listen` empty. The authority
  connects over TCP. `quic_listen` and `http3_listen` use UDP, so they cannot answer it.
- An address of `acme_http_listen` that is a name, a wildcard, port zero, or an address and port
  that another listener uses. These are the rules of `tls_listen`.
- An `acme_directory` URL that is not `https://`. RFC 8555 section 6.1 allows HTTPS alone.

The checked type makes the choice one value, so no code holds both sources at once:

```rust
pub enum CertificateSource {
    Files { certificate: PathBuf, key: PathBuf },
    Acme(Acme),
}
```

`Acme` holds the names, the directory URL, the contact list and the challenge. The challenge is an
enum, `Http01 { listen: Vec<SocketAddr> }`, `TlsAlpn01` or `Dns01`, so an HTTP-01 challenge with no
address cannot exist. `Dns01` needs no listener, because the record goes into a zone of this server
(`09-authoritative-zones/09-acme-dns01.md`). The preflight refuses it until the server writes that
record.

The code differs from the sketch above in two ways. `Node` keeps the files and `Acme` as two
fields, and `Node::certificate_source` returns a `CertificateSource` that borrows one of them, so
the check that refuses both is the one place that knows the rule. `Node` also keeps every ACME entry,
checked, in `AcmeSettings`, while `acme_names` is empty. `tadoru config get` and the API print a
setting from the checked `Node`, and an entry dropped while ACME is off printed the default rather
than the value of the file. A name prints in the form the server uses: lower case, with no final
dot. `config/src/certificate.rs` holds these types.

Until the task of the empty slot lands, `node_refusals` in the binary refuses a revision with a
non-empty `acme_names`. A TLS listener with no certificate to serve fails every handshake. The
manual says so beside the six entries. `01-dot.md` refuses `tls_listen` without the files. `02-doh.md` has the same rule for
`https_listen`. Both rules now read: refused without a `CertificateSource`.

Rejected: `letsencrypt-staging` as the default. A phone refuses a staging certificate. So that
default fails the exit criterion with a valid configuration. The manual tells the operator to
try staging first. Rejected: one entry per challenge with a list. One challenge per node is what a
homelab needs, and an order that offers two adds a second way to fail.

### The keys and the files

Two keys, both ECDSA ([Elliptic Curve Digital Signature
Algorithm](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)) on the P-256
curve. JWS calls this pair `ES256`.

- The account key signs every request to the authority. It is made once per directory, at the first
  order, and it stays.
- The certificate key belongs to one certificate. Each order makes a new one.

P-256 is the one curve that every authority must support for accounts. Android 9 accepts it in a
server certificate. `ring` cannot make RSA keys, so RSA is not an option without a new dependency.

Rejected: one key for both jobs. A leaked certificate key then lets somebody act as the account,
and the account key is what revokes. Rejected: keep the certificate key across renewals, as
certbot does with `--reuse-key`. A new key costs one call to `ring`, and it ends the life of a key
that leaked unnoticed.

The account key is not rotated on a timer. Nothing exposes it except this file tree. A rotation
through `keyChange` (RFC 8555 section 7.3.5) is a command for the operator:
`tadoru acme rotate-account-key`, in `crates/acme/src/rotate.rs`. It needs the server stopped,
because the renewal task is the one writer of `pki/acme/`, and it takes the lock of the state
root. It rotates the account of the `acme_directory` that the running configuration names.

The new key goes to `accounts/<directory-id>/key.next.pem` before the authority is asked. On a
success answer it becomes `key.pem`. On a refusal of the authority it is deleted. A failure on the
way or a 5xx answer leaves it, because the authority may hold either key then. The next run sees
it first and asks with `onlyReturnExisting` and the new key. Where the authority finds the
account, the new key becomes `key.pem` and the run ends. Otherwise the new key is deleted, and
the rotation starts again. The renewal task never reads `key.next.pem`, so the manual says to run
the command again before the server starts.

Rejected: a rotation through the API of a running server. The task holds the account key in an
order that runs, and a change under it fails that order in the middle. Rejected: the new key in
memory alone. An authority that takes it while the process dies leaves an account that no key on
the disk can sign for.

The layout under the state root, all of it owned by the ACME task:

```
pki/acme/
  accounts/<directory-id>/key.pem            the account key, PKCS #8 PEM
  accounts/<directory-id>/account.toml       the directory URL, the account URL, the time it was made
  accounts/<directory-id>/key.next.pem       the new key of a rotation that did not finish
  certificates/<serial>-<digest>/chain.pem   the chain the authority returned, leaf first
  certificates/<serial>-<digest>/key.pem     the certificate key, PKCS #8 PEM
  certificates/<serial>-<digest>/order.toml  the names, the directory, the order URL, the ARI state
  current                                    the name of the certificate directory that serves
```

The code names a certificate directory `<serial>-<digest>`: the serial number, then 16 octets of
the SHA-256 of the whole chain, all in hexadecimal. A serial number is unique per issuer alone, so
two chains never share a directory, and a new chain never writes over the files of the one that
serves. Every directory of the tree is checked to be no symbolic link before a read or a write.

`<directory-id>` is the host name of the directory URL and the first 8 hex digits of the SHA-256 of
the whole URL. Staging and production then keep separate accounts, and a change of directory never
reuses a key with the wrong authority.

Every directory is mode 0700 and every file 0600, as the storage layout says for a secret. A file
goes in with `config::atomic::write_bytes`: temporary file, flush, rename, then flush the directory.
A new certificate writes its whole directory first. Then one write of `current` makes it the one
that serves, in the shape of `generations/current`. The task keeps the directory that served last,
and deletes older ones.

The storage layout marks `pki/acme/` secret and carries it in a backup, encrypted
(`03-config-store-and-api/14-backup-restore.md`). This file keeps that. A restore then serves the
certificate it carried and keeps the account. Without the archive copy, a restore orders a new
certificate for the same names. Five restores in a week then reach the limit for one set of names.
One consequence is new: `tadoru backup` refuses to run without a passphrase once `pki/acme/`
exists, because `crates/state/src/backup.rs` refuses keys in the clear. The manual says so.

### The certificate reaches the listeners

`01-dot.md` publishes each TLS configuration through an `ArcSwap` of `rustls::ServerConfig`, and
the accept loop reads it after the ClientHello. This file changes two things.

1. Every slot becomes optional. The DoT and DoH slots become `ArcSwapOption<rustls::ServerConfig>`,
   and the call to `Endpoint::set_server_config` of `03-doq.md` takes an `Option`. Before the
   first order completes, every slot holds nothing. The DoT and DoH accept loops then close the
   connection after the ClientHello, without a handshake, and count it in
   `dns_tls_handshake_failures_total` with the reason `no_certificate`. The rebuild calls
   `Endpoint::set_server_config(None)`, so the DoQ and DoH3 endpoints refuse new connections. The
   quinn 0.11 source answers the first packet of such a connection with a stateless reset, and the
   endpoint keeps running.
2. Beside the slot, `server` holds a table of challenge configurations, keyed by server name. The
   key is the lower case form of an entry of `acme_names`, without a final dot. rustls gives the
   SNI name in lower case, so the two forms match. The TLS-ALPN-01 section says how the accept
   loop reads it.

The listener starts with an empty slot. It has to, because TLS-ALPN-01 needs the listener up before
the first certificate exists.

A revision with the same ACME names and directory keeps what serves, so a revision that changes
something else never empties the slots. A revision with other names or another directory empties
every slot, because the certificate that serves names other names.

The slots and the code that writes them live in `tadoru/src/listeners.rs`, beside the listeners
that read them, rather than in `certificates.rs`. `certificates.rs` keeps the reading and the
judging of a certificate. `Served::store` and `Served::clear` write the four transports in the
order above. The health entry of `01-dot.md` then reads `waiting for ACME`.

A revision that changes the `CertificateSource` publishes what the new source holds, to all four
slots. One function writes them in turn: the DoT and DoH stores, then `set_server_config` on each
QUIC endpoint. No call in it waits on another task, and the revision applies only after it
returns. A handshake that starts after that return gets the new source on every transport. A
handshake that read its slot before the write keeps the old one, as it does on one `ArcSwap`.

A change from files to ACME publishes the `current` certificate of `pki/acme/` where one exists
for the same names. Otherwise it publishes nothing, and every slot waits for the first order.
After the publish returns, no new handshake gets the old file certificate.

Rejected: a barrier that stops new handshakes on all four transports during the change. The
direct calls give the same result after the return. A barrier adds a lock on the accept path of
every transport, for a gap of a few stores.

Every writer of the four slots goes through one lock in `tadoru/src/listeners.rs`. The writers are
the revision, the file reload of `01-dot.md` and the ACME task. The lock guards the slots and a
source generation, a `u64`. A revision that changes the `CertificateSource` or its entries takes
the lock, adds one to the generation, and publishes the new source. The entries are the two file
paths, or the ACME names and the directory.

At the start of an order, the ACME task reads the generation. When the order is issued, the task
takes the lock and compares the generation with its copy. If they differ, the result is stale.
The task then writes no certificate and no `current` to `pki/acme/`, publishes nothing, and ends.
The account key and the account record stay, because the account exists at the authority. If
they match, the write of the certificate, the write of `current` and the publish run under the
same lock. So an order that started under ACME cannot
overwrite a file certificate that a later revision published.

The file reload of `01-dot.md` follows the same rule. Before it reads the two files, it reads the
generation and the source. After it builds the configurations, it takes the lock. If the
generation differs, or the source is no longer `Files`, the result is stale. The reload then
publishes nothing and ends. So a reload that read the files before a change to ACME cannot
overwrite the ACME certificate. It also cannot fill a slot that waits for the first order.

The accept loops do not take the lock. They read their slots as before, so the lock adds nothing
to a handshake.

The plan put this publisher in `certificates.rs`, with a `tokio::sync::Mutex`. The code keeps the
generation in `Slots`, under the `std::sync::Mutex` that already guards the four slots in
`tadoru/src/listeners.rs`. No writer awaits while it holds the lock. The write of `current` is a
short synchronous write, and the store is a few pointer stores. One lock for the slots and the
generation is what makes the check and the store one step.
A revision adds one to the generation where `SourceKey`, the two file paths or the ACME names and
directory, differs from the one before. The ACME task calls `Listeners::source_generation` when an
order starts, and `Listeners::publish_issued` with that generation and the write to the store when
it is issued.

Rejected: a cancel of the order at the revision alone. The order can already be past the cancel
point, inside its write of `current`. Only a check under the lock that the publish holds closes
that gap.

The ACME task loads the issued chain and key from their bytes, before it takes the lock. The load
checks the key and builds each configuration with new ticket keys or an empty store of sessions,
as the rebuild of `01-dot.md` does. Under the lock, the task writes the certificate and `current`, and
then publishes each configuration. The next handshake gets the new certificate, and a session that is open
keeps what it has. Only one writer runs, because the revision picks one `CertificateSource`.

Rejected: a self-signed placeholder until the first order completes. A client refuses it anyway,
and an empty slot says the true state in the health report. Rejected: a swap of the
`CertifiedKey` alone. rustls resumes a session without a call to the certificate resolver, so a
resumed client keeps the old identity.

### HTTP-01

The plain HTTP listener of `server` serves the addresses of `acme_http_listen`, with a lookup over
the table of `responder.rs` that the binary hands it (`11-console-parity/07-web-service.md`, "One
port for plain DoH and HTTP-01"). Before 11.07 task 5, `responder.rs` served them on a listener of
its own. It answers one path. A GET of `/.well-known/acme-challenge/<token>` with a pending token returns 200, the key
authorization as the body, and `Content-Type: application/octet-stream`. On an address of
`acme_http_listen` alone, every other request gets 404, and nothing else is served. On an address
that `http_listen` names too, a request outside the path gets 403 from a sender outside
`http_trust`, and a proxy of `http_trust` gets DoH there as well.

The token table is `acme::Http01Tokens`, an `ArcSwap` of a map from token to key authorization. The
order task writes a token before it posts the challenge. It takes every token of an order away
when the order ends, also on an error, at the timeout, and when the task stops. A token does not
come out when its own authorization settles, because a key authorization holds no secret: the
authority already knows the token and the thumbprint. An order lasts 10 minutes at most. A path whose token holds a character outside the base64url alphabet gets
404 without a lookup.

The listener is bound for the life of the revision, through the preflight of
`tadoru/src/listeners.rs`, as every other listener is. A port that another program holds is then a
refused revision, at once, rather than a failed renewal two months later.

Bounds: 64 connections at once, 10 seconds for the head of the request, then 10 more for its
body, and no keep-alive. A body of at most 1 KiB is read and thrown away. The authority sends one
small request per check. Since 11.07 task 5, a longer body gets 413, a body that stalls gets 408,
HTTP/1.0 gets 505, and a head past 16 KiB gets 431.

Port 80 is privileged. ADR-035 holds here as for port 53: the platform grants
`CAP_NET_BIND_SERVICE`. Behind a router, the operator forwards port 80 to the address and port of
`acme_http_listen`, which can then be an unprivileged port.

Rejected: bind port 80 only while an order runs. Nothing proves the port then, and the failure
arrives at renewal time with nobody watching.

### TLS-ALPN-01

The authority connects to port 443. Feature 02 serves DoH there, on `https_listen`. A server with
DoT alone has nothing on port 443. So this challenge rides every TLS listener of the server. Where
no listener has port 443, the operator forwards port 443 of the router to one of them. An example
is the DoT listener on 853.

With `acme_challenge = "tls-alpn-01"`, the accept loop of each TLS listener decides per
ClientHello, before the handshake starts:

- The client offers exactly one protocol, `acme-tls/1`, and the challenge table holds a
  configuration for its SNI name. The handshake uses that challenge configuration.
- The client offers `acme-tls/1` in any other way, or the table holds nothing for the name. The
  accept loop closes the connection. rustls gives no SNI name for a ClientHello that sends none
  or that names an IP address, and it refuses a malformed name. Each of these finds nothing in
  the table.
- Every other client gets the configuration of the slot, as before.

A challenge configuration offers the ALPN `acme-tls/1` alone. It issues no tickets
(`NeverProducesTickets`) and stores no sessions (`NoServerSessionStorage`). So no client resumes
a challenge identity after the order takes its entry out of the table. The ALPN lists of the
normal configurations do not change.

`tls.rs`, and `https.rs` of feature 02, read the negotiated protocol after the handshake. For
`acme-tls/1` each sends close-notify and closes, and never reads a DNS message. RFC 8737
section 4 has the authority close first, and this close only stops a peer that does not.

A refused offer counts in `dns_tls_handshake_failures_total` with the reason `protocol`, because
the client offered something this server does not answer.

`server::tls::challenge_config` takes the certificate and the key as DER and loads the key with no
check against the certificate. `CertifiedKey::from_der` makes that check through webpki, and webpki
refuses the critical `acmeIdentifier` extension, so the check fails for every challenge certificate.
The two come from `acme::der`, which makes them as a pair. A test client that reads the challenge
certificate skips both webpki checks for the same reason, as an authority does.

The challenge certificate has a fresh P-256 key, one `dNSName`, and the critical `acmeIdentifier`
extension. `der.rs` writes it, and it lives in memory alone. Its validity is one week from the time
it is made, because the authority does not read it.

Rejected: one configuration with a resolver that returns the challenge certificate. That
configuration issues tickets, so a challenge handshake earns a ticket, and the resumed session
skips the resolver. `server` now knows one rule of RFC 8737, the exact `acme-tls/1` offer. That
is the cost of a challenge identity that cannot be resumed.

Rejected: the ACME task binds port 443 for the order. While feature 02 runs, it holds
that port. Two owners of one port collide.

### The order

`order.rs` is a state machine with one step function:

```rust
pub enum Step {
    Send(Request),
    Wait { until: Duration, then: Request },
    Respond { challenge: Challenge, then: Request },
    Publish { challenges: Vec<Challenge>, then: Request },
    Issued(Issued),
    Failed(Problem),
}
```

`Respond` came with the code. The responder must hold the key authorization before the authority
checks it, so the machine names the challenge to serve and the request that starts the check. The
task puts the challenge in the table of `responder.rs` or of TLS-ALPN-01, then sends the request.
The machine also refuses a token that is not base64url, and an authorization for a name that the
order did not ask for.

`Publish` came with DNS-01 (`09-authoritative-zones/09-acme-dns01.md`). For DNS-01 the machine
reads every authorization of the order before it answers any. It keeps the challenge of each
pending one and skips one that is valid already. It then names every challenge at once with the
request that asks for the check of the first. After that answer it asks for each other check in
turn, and after the last it polls the authorizations from the first that was pending. A pending
authorization after the publish is polled, not answered again. An authorization with `wildcard`
set is matched to the `*.` name of the plan, and the challenge keeps that name. The CSR names the
wildcard as it is. An identifier that holds a `*` is refused, because the wildcard comes from the
field alone (RFC 8555 section 7.1.4).

The answer to each check is read. One that calls the challenge invalid ends the order with its
error, the first check as the last. The first poll after the checks waits for the longest
`Retry-After` of their answers, at most a minute.

The states follow the flow of RFC 8555 section 7: directory, nonce, account, order, authorizations,
challenges, finalize, poll, download. The machine reads JSON with `serde_json` into raw types, and
checks each status against the moves of section 7.1.6. A move the RFC does not allow is a
`Problem`, and the order ends.

The account step first sends `onlyReturnExisting`. So a key whose `account.toml` was lost finds its
account again rather than spending a registration. When `meta.externalAccountRequired` is true, the
order ends with a problem that names the authority, because external account binding is not built.

Each request takes the nonce from the last answer. On `badNonce` it sends again with the nonce of
the error, at most three times. A JWS is signed by `ring` with `ECDSA_P256_SHA256_FIXED_SIGNING`,
which writes the 64-octet signature that ES256 needs. The CSR uses the ASN.1 form of the same key.

Time limits, all of them in the task rather than the machine:

- One request: 30 seconds.
- A poll waits for the `Retry-After` of the answer. Without one, it waits 2, 4, 8 and then 16
  seconds. A `Retry-After` past 60 seconds counts as 60 inside one order.
- One whole order: 10 minutes. Past that, the order fails and the next attempt starts over.

The authority's TLS is checked against the trust store of the machine that the binary reads with
`config::trust_store`, as `blocklist-sources` does (`04-encrypted-forwarders.md`, "The trust store"). Unlike the blocklist fetch, the client does not refuse a private address,
because a homelab can run its own authority, such as step-ca.

The chain is the default one the authority returns. Alternate chains in `Link` header fields are
ignored. A leaf that does not match the certificate key, or whose names differ from the order, is a
failed order and is never stored. The machine checks only that the download is a PEM chain. The
check of the leaf against the key and the names is part of the `store.rs` task, which reads the
chain before it writes it.

### When the server renews

The task wakes every 12 hours, at a revision, and at a time it planned. At each wake it decides one
of three things: nothing, an order, or a renewal information request.

An order starts at once in three cases. No certificate serves, `acme_names` or the directory
changed, or the certificate expired. The task does not ask for renewal information about an
expired certificate (RFC 9773 section 4.3).
The old certificate keeps serving until the new configuration is in the slot.

Otherwise one of two rules sets the renewal time:

1. With a window from ARI, the window decides. The task picks a random moment inside
   `suggestedWindow`. It asks again after `Retry-After`, clamped to between 1 hour and 24 hours.
   In a window that started, the moment falls in the part still ahead. A window that ended renews
   now. That is how an authority asks for an early renewal before a revocation. A window that
   ends at or before its start is a failed request (RFC 9773 section 4.2).
   A moment later than five sixths of the lifetime renews at five sixths, so a late window never
   lets the certificate expire. The task asks only before that time, so it never asks about a
   certificate that expired (RFC 9773 section 4.3).
2. Without ARI, or when no ARI request has succeeded, the time is two thirds of the way from
   `notBefore` to `notAfter`. For a 90-day certificate that is 30 days before it expires, which is
   what certbot does. A shorter certificate gets the same share. So no number here depends on the lifetime that
   the authority chose.

With ARI, an order that renews names the old certificate in `replaces`. The task sends it only
when the authority gave a window for the certificate. A renewal at two thirds of the lifetime,
after requests that failed, leaves it out. Then the task never names a certificate to an authority
whose support for ARI it has not seen. Rejected: a floor under one hour for `Retry-After`, as RFC
9773 section 4.3.2 allows down to a minute. An hour of delay before an early renewal costs a homelab
nothing, and the floor bounds the requests of a misbehaving authority.

What the code adds to these rules:

- The task picks the moment inside a window once. It keeps the moment while the authority answers
  with the same window, so each ask does not pick again.
- An answer without `Retry-After`, or a failed request, asks again after 6 hours. A failed
  request keeps the window of the last answer, so it does not lose an early renewal. Without
  one, it falls back to two thirds of the lifetime.
- A directory that names no `renewalInfo` is asked again after 24 hours, and the certificate
  renews at two thirds of its lifetime.
- A certificate the task never asked about asks first, even past two thirds of its lifetime, up
  to its expiry. So
  a renewal after a long stop still gets the window and names what it replaces.
- A leaf without an Authority Key Identifier has no certificate ID. It renews at two thirds of its
  lifetime, and the task never asks for it.
- The state lives in `order.toml` of the certificate: the window, the moment, and the time to ask
  again. So a restart asks nothing until that time. Where the store cannot write it, the task keeps
  it in memory, so the next turn does not ask again at once.
- A `current` that does not read serves nothing, so the task orders. The order is the repair.

The decision is `task::next`, a function of the time, the plan, the certificate and the end of the
wait after a failure. It reads no clock and no socket, so each rule is a unit test. `Task::turn`
reads the facts, acts on the decision, and returns the time to wake again.

A random delay of up to one hour goes in front of each order that a timer starts. Let's Encrypt
asks clients not to arrive together at the top of an hour.

After a failed order, the task waits 1 hour, then doubles the wait after each failure, up to 24
hours. A `rateLimited` problem waits for its `Retry-After` where that is longer, up to 7 days. So
a `Retry-After` of zero never orders again at once. With 30 days of margin and one attempt a day
at worst, the failed-authorization limit of 5 per hour is never reached.

The count of failures lives in memory, and a new plan clears it, because new names or a new
directory can fix the failure. A revision that leaves the plan alone keeps the wait. A restart
clears it. Rejected: a file for the wait, so a restart keeps it. A restart is an act of the
operator, and the rate limits of the authority bound a server that restarts in a loop.

A certificate that is due for renewal, or expired, as soon as it serves does not order again for
a sixth of its lifetime, at most 24 hours, and a warning names the clock. That happens when the
wall clock runs ahead of the authority. The clock gate cannot see it, because the gate refuses
only a clock that is behind its floor. Without the rule, each new certificate would order the
next one at once.

A restart reads `current` and serves it. The commit of each revision does this, where every slot
waits for ACME and `current` holds a certificate for the names and the directory of the revision.
So a revision back to the same entries serves at once as well. The task orders nothing while the
certificate is inside its renewal time. That is what keeps the server under the limit of 5 certificates per set of names.

The task reads the clock gate of ADR-053. While the gate says the wall clock is not trusted, the
task waits. A clock that runs years ahead otherwise reads every certificate as expired, and orders
in a loop.

Rejected: renew at a fixed 30 days before expiry. It is wrong for a 6-day certificate and for any
lifetime that Let's Encrypt moves to later. Rejected: ignore ARI. It is optional, but it is the one
way an authority tells a client to renew early, and it lifts the rate limits.

### Health and metrics

The health entry of `01-dot.md` gains two states for an ACME certificate: `waiting_for_acme`
before the first one, and `renewal_failing` with the last failure. A refusal of the authority
names the step, the type and the detail of its problem. Any other failure, such as an authority
that does not answer, names that. `expires_soon` reads at one sixth of the lifetime rather than at 14 days. That is half the
renewal margin, which is the reason `01-dot.md` gives for its own number.

As built, `tadoru_core::CertificateReport` carries its origin, files or ACME, and the `notBefore`
and the `notAfter` of the leaf. Its validity is `None` while the slots wait, and `expires_at` is
then absent from the health answer. The entry of an ACME source names `pki/acme/current`. An
order that serves clears the problem under the lock of the slots. New ACME entries clear it as
well, and so does a new plan of the task, such as another challenge, because the problem belonged
to the old ones. A failure carries the source generation of its order, and a failure of an old
generation records nothing, and neither does a failure of a plan that changed while its order
ran. The gauge of the next attempt reads 0 while the task plans nothing.

Rejected: `waiting_for_acme` for a first order that failed. Both say that no certificate serves,
and `expires_at` is absent in both. `renewal_failing` names the problem, which is what the
operator can act on.

Two metrics, beside `dns_tls_certificate_expiry_seconds`:

- `dns_acme_orders_total`, a counter with a `result` label: `issued`, `failed` and `rate_limited`.
- `dns_acme_next_attempt_seconds`, a gauge, the Unix time of the next planned order or renewal
  information request.

A warning in the log names each failed order: the authority, the step, the problem type, and the
detail text of the problem.

### A cluster

Each node orders its own certificate, because `pki/acme/` is node scope. Two nodes behind one name
both receive HTTP-01 and TLS-ALPN-01 requests, and a token on one node fails on the other. So a
cluster that shares one name waits for DNS-01 in phase 09, or gives each node a name of its own. The
manual says this.

### What phase 09 adds

DNS-01 is a third variant of the challenge enum. A challenge is a token and a key authorization
whatever the proof. The order machine changes in one place: for DNS-01 it adds the records of every
authorization before it posts any challenge, because a name and its wildcard share one record name
(`09-authoritative-zones/09-acme-dns01.md`). The responder of phase 09 writes a
TXT record at `_acme-challenge.<name>` through the command write path of ADR-005, and removes it
after. It brings wildcard names and the client name of `01-dot.md`.

### What is built against each RFC

The RFC index marks these `partial` or `done`, and this section is what each mark means.

- RFC 8555, `partial`. Built: the directory, the nonce, the account with `onlyReturnExisting`, the
  order, the authorizations, HTTP-01, finalize with the poll, the download of the default chain, and
  `keyChange` through `tadoru acme rotate-account-key`. Built in phase 09: DNS-01 (section 8.4)
  and wildcard names (sections 7.1.3 and 7.1.4), with the record, the wait for the name servers and
  the removal of `09-authoritative-zones/09-acme-dns01.md`. Not built: external account
  binding (an order to an authority that requires it fails with a problem that says so),
  `revokeCert`, the deactivation of an account or of an authorization, alternate chains in `Link`
  fields, and pre-authorization through `newAuthz`. One deviation: a `Retry-After` of more
  than 60 seconds inside one order counts as 60, so a slow authority cannot hold an order past its
  10 minutes. A `Retry-After` date reads in the IMF-fixdate form and in the two obsolete forms of
  RFC 9110 section 5.6.7. The seconds are ASCII digits alone, so `+120` is ignored too. The reader
  is `tadoru_core::retry`, which the update check shares (`11-console-parity/09-update-check.md`).
- RFC 8737, `done` for the client: the challenge certificate with the critical `acmeIdentifier`
  extension, served with `acme-tls/1` alone on the TLS listeners of TCP.
- RFC 9773, `partial`. Built: the certificate ID, the `renewalInfo` request, a moment in the
  suggested window, and `replaces`. The client's own limits, which section 4.3 allows: the time to
  ask again is clamped to between 1 hour and 24 hours, and a window is followed no later than five
  sixths of the lifetime. Not built: `explanationURL` is not shown to the operator, and a failed
  request asks again after a fixed 6 hours rather than after a wait that doubles.
- RFC 7515, `partial`: the flattened JSON serialization with `ES256` alone, and the header
  parameters `alg`, `nonce`, `url`, and `jwk` or `kid`, which RFC 8555 section 6.2 asks for.
- RFC 7638, `partial`: the thumbprint of an EC P-256 key alone, the one key this client makes.
- RFC 2986, `partial`: writes a certificate signing request with an ECDSA P-256 key, an empty
  subject and a subject alternative name. It reads none.
- RFC 7517, `partial`: the public JWK of an EC P-256 key, in the `jwk` header of the first request.
- RFC 7518, `partial`: `ES256` alone, with the 64-octet signature of section 3.4.
- RFC 5280, `partial`: reads the fields of an issued certificate that the client needs: the
  serial number, the validity, the Authority Key Identifier, the subject public key and the subject
  alternative names. It does not check the chain, which the client of a handshake does.
- RFC 8259 is the JSON of the request bodies, and of the answer bodies the client reads: the
  directory, the order, the authorization, the problem and the renewal information. `serde_json` reads and writes it, so the index lists it
  without a mark of this crate.

## Tasks

- [x] Create `crates/acme/` with its description, and add it to the crate map and rules of
      `docs/00-project/01-architecture.md`. A build of the workspace proves the crate graph.
- [x] `jws.rs`: base64url, the JWK of a P-256 key, the RFC 7638 thumbprint, and the flattened JWS.
      A test holds the thumbprint of a fixed key against a literal that `openssl` and `jq` made.
- [x] `der.rs`: the CSR and the TLS-ALPN-01 certificate. A test parses each with `openssl req` and
      `openssl x509` output fixed as literals. A test reads the four fields of a fixture leaf.
      The two `openssl` tests check nothing on a machine without `openssl`, and say so. Two more
      tests verify each signature with ring, so the check does not rest on `openssl` alone.
- [x] A fuzz target, `certificate_read`, over the DER reader of `der.rs`, with seeds from real
      leaves. The fuzz workflow and `AGENTS.md` list it.
- [x] `order.rs`: the machine, with a test per status move of RFC 8555 section 7.1.6, and a test
      that a forbidden move ends the order. A fuzz target, `order_step`, feeds it any answer.
- [x] `client.rs`: the HTTPS request, the nonce, the `badNonce` retry and the `User-Agent`. A test
      runs it against a canned authority in the test process, as `fetch.rs` tests do.
- [x] `node.toml` reads the six entries of the Configuration section, with a test per refusal.
      A test holds that `DNS.Example.` and `dns.example` are duplicates, and a test refuses
      `tls-alpn-01` on a node with only `quic_listen` and `http3_listen`.
      `manual/configuration.md` gains all six in the same commit.
- [x] `tadoru/src/certificates.rs`, `tls.rs`, `https.rs` and `quic.rs` take an empty slot. For
      each of DoT, DoH, DoQ and DoH3, a
      test holds that a connection to an empty slot fails. It then holds that the next handshake
      after a store succeeds. A test changes the source from files to ACME and holds that no
      transport then serves the file certificate (needs `certificates.rs` from file 01). A gate
      for tests only stops the publisher before its first `set_server_config` call. While the
      gate holds, the test holds that the publish has not returned. It then opens the gate, waits
      for the return, and opens a full handshake on each of the four transports.
- [x] The source generation in `listeners.rs`. A test holds an order of a canned authority
      at its finalize step and changes the source to files. It then lets the order finish. The
      test holds that every transport still serves the file certificate, and `current` is unchanged.
      The generation lives in `listeners.rs`, beside the slots. The renewal task that drives a real
      order comes later, so the test reads the generation as an order does at its start, and hands
      `publish_issued` a write of `current` that records whether it ran.
- [x] The generation check of the file reload. A test holds a reload after it builds its
      configurations and changes the source to ACME. It then lets the reload finish. The test
      holds that every transport serves the ACME certificate. Where no ACME certificate exists
      yet, the test holds that every transport closes the connection after the ClientHello.
      The reload had two guards before this one: the revision it read must still run, and a slot
      in ACME mode is never written from files. The generation is the one rule the design gives
      every writer, and it holds where those two would not.
- [x] `responder.rs` and its bind in the preflight of `listeners.rs`. A test gets the key
      authorization for a pending token and 404 for any other path.
- [x] TLS-ALPN-01 in the accept loop and the close in `tls.rs`. `tls.rs` and `https.rs` take the
      challenge table here, where the accept loop first reads it. The plan put the table in the
      task of the empty slot, which had nothing to read from it. A test opens TLS with ALPN
      `acme-tls/1` and checks the extension of the certificate it receives. A second test holds
      that the challenge handshake gets no ticket, and that a third offers no resumption. Tests
      send an upper case SNI name, no SNI, an IP address as SNI, and a malformed SNI name. Only
      the first gets the challenge certificate (needs `tls.rs` from file 01).
      The malformed name is not a test, because a rustls client cannot send one. A ClientHello
      whose name rustls does not give to the accept loop is refused as one with no name, which the
      test of no SNI holds.
- [x] `store.rs`: the layout, the modes and the `current` write. A test holds the modes, and a test
      holds that a crash before `current` leaves the old certificate serving. A test holds that a
      leaf whose key or names differ from the order is never stored.
- [x] `run.rs`: one order from start to end. It reads or makes the account key, drives the order
      machine through `client.rs`, puts each challenge in the HTTP-01 table or the TLS-ALPN-01
      table and takes it out after, writes the certificate with `store.rs`, and publishes it under
      the source generation. A test runs a whole order against a canned authority with each
      challenge. A test holds an order at its finalize step, changes the source generation, and
      lets the order finish. It holds that the order writes no certificate and no `current` to
      `pki/acme/`, and publishes nothing. A test holds that a refused or a dropped order takes its challenge out. The plan put
      this in one task with the renewal time. It is a task of its own, so each PR stays one piece
      a reviewer can read.
- [x] `task.rs`: the renewal time, ARI, the backoff and the clock gate. `order.toml` gains the ARI
      state here, the window and the time to ask again, because this task reads and writes it.
      The tests run one turn of the task at a time against a canned authority, with a wall clock
      the test sets. The plan was a paused tokio clock, but a paused clock jumps while a real
      socket of the canned authority is idle, and the request timeout then fires.
- [x] The binary spawns the ACME task. The refusal of a non-empty `acme_names` in `node_refusals`
      goes, with its sentence in `manual/configuration.md`. Until a task orders a certificate, a
      listener on an empty slot refuses every handshake for good, so the refusal stays until here.
      `certificates.rs` gains a load from the issued bytes. The publish then builds its
      configurations before the lock, and writes no file before the generation check.
      `tadoru/src/renewal.rs` builds the task, and each commit serves what `pki/acme/` holds where
      the slots wait for it. The publish of each revision wakes the task, after the commit, so the
      task never reads the old revision against the new slots. A test takes the generation of an ACME source,
      changes the source to files, and then calls the publish of the task with an issued
      certificate. It holds that every transport serves the file certificate and that the write
      to `pki/acme/` never runs: the end-to-end form of the test of the source generation. The
      plan held a canned authority at its finalize step for this. That authority lives in the
      tests of `acme`, which the binary cannot reach, and the run tests of `acme` hold the order
      side of the same check.
- [x] The health states and the two metrics. The task reports each order and its next planned
      attempt through `task::Event`, and the binary turns the events into the health report and the
      metrics, so `acme` depends on no metrics crate.
- [x] A test against Pebble, the test authority of Let's Encrypt, ignored unless `TADORU_PEBBLE`
      names its directory. It issues with both challenges. It ran against Pebble 2.10.1, built with
      `go install` rather than the container of the plan, because no container runtime runs on
      the machine that wrote it. `TADORU_PEBBLE_CA` came with it, because Pebble serves HTTPS with
      a certificate of its own authority.
- [x] `manual/encrypted-dns.md` gains an ACME section: the entries, staging first, the router
      forwards of port 80 and 443, the limits link, and the cluster note. `manual/backup.md` says
      that ACME makes a passphrase necessary. `manual/troubleshooting.md` gains the refusals and the
      problem types an operator meets.
      The page names the "Rate Limits" page of letsencrypt.org rather than linking it. Its URL
      holds `docs`, which `tadoru/tests/manual.rs` refuses in every page.
- [x] `docs/00-project/05-storage-layout.md`: the layout of `pki/acme/`, and the ACME task in the
      table of write ownership.
- [x] `docs/00-project/03-rfc-index.md`: RFC 8555 moves to `partial`, because DNS-01 waits for
      phase 09. RFC 8737, RFC 9773, RFC 7515, RFC 7638 and RFC 2986 gain rows.
- [ ] The live check: the server issues from the Let's Encrypt staging directory, then from
      production, and a phone on mobile data uses DoT with it (needs a public host name and the
      router forwards).
- [x] `tadoru acme rotate-account-key`, through `keyChange`. `manual/cli.md` gains it. A test runs
      it against the canned authority.

## Testing

**Unit and integration, in `cargo test`.** No test reaches the Internet.

- The thumbprint of a fixed P-256 key equals a hand-written literal.
- A CSR names exactly the names of its order, and `openssl req -verify` accepts it.
- A challenge certificate holds one `dNSName` and a critical extension of OID 1.3.6.1.5.5.7.1.31
  whose value is the SHA-256 of the key authorization.
- A canned authority walks a whole order: directory, nonce, account, order, challenge, finalize,
  download. The slot holds the new certificate at the end.
- A `badNonce` answer is sent again with its nonce, and a fourth one ends the order.
- A `rateLimited` answer with `Retry-After: 3600` schedules the next attempt one hour later.
- An ARI window that ended starts an order at once, with `replaces` in it.
- A restart with a valid `current` sends no request to the authority.
- An untrusted clock holds the task, and a trusted clock releases it.
- Every refusal of the Configuration section, by name.

**Fuzz.** `certificate_read` and `order_step`, from `crates/acme/`:

```bash
cargo +nightly fuzz run certificate_read fuzz/corpus/certificate_read fuzz/seeds/certificate_read
cargo +nightly fuzz run order_step fuzz/corpus/order_step fuzz/seeds/order_step
```

**Against Pebble.** Pebble checks both challenges on the loopback address. Its DNS helper,
`pebble-challtestsrv`, answers every name with 127.0.0.1, so the test needs no real name. The test
answers HTTP-01 on port 5002 and TLS-ALPN-01 on port 5001, the ports of the test configuration of
Pebble. `TADORU_PEBBLE_CA` names the authority that signed the HTTPS certificate of Pebble. The
test records each request of the authority, so a test passes only where Pebble reached both
responders. Start the two servers in the Pebble source, where the configuration and the
certificate are, and run the test in this repository:

```bash
go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest
go install github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@latest
cd /path/to/pebble
pebble-challtestsrv -defaultIPv4 127.0.0.1 -defaultIPv6 "" -dnsserver 127.0.0.1:8053 \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" &
PEBBLE_VA_NOSLEEP=1 pebble -config test/config/pebble-config.json -dnsserver 127.0.0.1:8053 &
cd /path/to/tadoru
TADORU_PEBBLE=https://localhost:14000/dir \
  TADORU_PEBBLE_CA=/path/to/pebble/test/certs/pebble.minica.pem \
  cargo test -p acme --test pebble -- --ignored
```

The DNS helper turns off its own challenge servers, because the test serves the challenges on
those ports.

**Live.** With `acme_directory = "letsencrypt-staging"`, the health report reads `ok` after the
first order. `openssl s_client -connect dns.example.net:853` shows the staging issuer. Then the
production directory, and the phone of `01-dot.md`.

## References

- [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) - Automatic Certificate Management
  Environment (ACME). Section 6 is the requests, section 7 the objects, section 8 the challenges.
- [RFC 8737](https://datatracker.ietf.org/doc/html/rfc8737) - ACME TLS ALPN Challenge Extension.
- [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) - ACME Renewal Information (ARI).
- [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) - JSON Web Signature (JWS).
- [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638) - JSON Web Key (JWK) Thumbprint.
- [RFC 2986](https://datatracker.ietf.org/doc/html/rfc2986) - PKCS #10, the CSR format.
- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) - the X.509 certificate profile that
  `der.rs` reads and writes.
- [Let's Encrypt rate limits](https://letsencrypt.org/docs/rate-limits/) and
  [staging environment](https://letsencrypt.org/docs/staging-environment/).
- [Pebble](https://github.com/letsencrypt/pebble) - the test authority of Let's Encrypt.
- `08-encrypted-transports/01-dot.md` - the TLS listener and the configuration rebuild.
- `09-authoritative-zones/09-acme-dns01.md` - DNS-01, in phase 09.
- `00-project/05-storage-layout.md` - `pki/acme/` and its scope.
