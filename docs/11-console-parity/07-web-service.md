# Web Service

Tracked in [#568](https://github.com/bitcldr/tadoru/issues/568).

## What

This feature adds the functions of the web service of the console of the reference server that
Tadoru lacks.

- `tls_server_name` becomes the name of the certificate that the server makes for itself, and of the
  help page of DoH. A new zone keeps its explicit name server, as today.
- `console_http3 = true` serves the console and the API over HTTP/3 too, on the UDP port of each
  address of `console_listen`.
- A browser that opens the path of DoH gets a help page, not a bare error.
- A certificate file that changes serves the next handshake within about a minute, without a
  restart.
- One address can serve plain DoH from a reverse proxy and the HTTP-01 challenge of ACME, as port 80
  of a host often must.
- `tls_pkcs12_file` names a PKCS #12 file: a certificate and its key in one file, with a password.
  The password is a secret of the node, which a route and a command write and nothing reads back.
- `tls_self_signed = true` makes the server create and keep a certificate of its own, for a node
  with no other source.

## Why

The Encryption, the Listening, and the Disk and API tabs of This node wait for this feature. The
rows of `tadoru-console/docs/07-parity/00-phase.md`, "Where each function goes", are:

- "One domain name, a certificate reload, PKCS #12, self-signed certificates", on the Encryption tab
- "One port for plain DoH and HTTP-01, and the help page of DoH", on the Encryption and Listening
  tabs
- "HTTP/3 for the console", on the Disk and API tab

The row "A write of a secret setting: a PKCS #12 or a proxy password (11.07, 11.08)" of
`tadoru-console/docs/99-reference/server-requests.md` names the route of a secret.

An exit criterion of phase 11 says: "The console answers over HTTP/3. A new certificate file serves
the next handshake without a restart. A PKCS #12 file and a self-signed certificate each serve a
listener."

Without it:

- A certificate that certbot renews serves only at the next hourly read.
- A person who pastes the DoH address into a browser gets a 400 with no word.
- A host with one public port 80 cannot serve both the proxy of DoH and the challenge of ACME.
- A certificate exported from Windows, or from a router, comes as a PKCS #12 file, and the server
  reads PEM alone.
- A node on a private network with no name in public DNS has no way to get a certificate, so its
  console and its DoT need the socket or a hand-made certificate.

## Spec

- [RFC 7292](https://datatracker.ietf.org/doc/html/rfc7292): PKCS #12. A file holds bags of
  certificates and keys, each bag can be encrypted with a password, and a MAC over the whole file
  proves that nobody changed it. [RFC 8018](https://datatracker.ietf.org/doc/html/rfc8018) gives
  PBES2 and PBKDF2, which modern exports use. RFC 7292 appendix C gives the older schemes, such as
  `pbeWithSHAAnd3-KeyTripleDES-CBC` and `pbeWithSHAAnd40BitRC2-CBC`, and the KDF of PKCS #12.
- [RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114): HTTP/3. Section 3.1 lets a server name
  an HTTP/3 endpoint with `Alt-Svc` ([RFC 7838](https://datatracker.ietf.org/doc/html/rfc7838)).
- [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001) section 4.6: 0-RTT data can be replayed.
  A server that takes it must accept that risk for each request.
- [RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000) section 9: a QUIC connection can move to
  a new address of its client, unless the server turns migration off.
- [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) section 4.1: a DoH `GET` carries the
  query in the variable `dns`.
- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) section 12.5.1: `Accept` lists media
  ranges with weights, and a weight of 0 means "not acceptable".
- [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) section 8.3: the HTTP-01 challenge is
  `GET /.well-known/acme-challenge/<token>` on port 80, from anywhere on the internet.
- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280): the certificate that the server makes
  for itself carries its names in `subjectAltName`.

## Design

Crates: `config` for the settings, the certificate sources and the reader of PKCS #12. `server` for
the help page and the shared HTTP listener. `api` for the routes of a secret and for HTTP/3 of the
console. `state` for the backup of the new files. `tadoru` for the certificates, the watch, the
secret store and the listeners.

### The name of the server (decision 324)

`tls_server_name` in `node.toml` stays the setting, with its rules of today: a host name of two
labels or more, with no final dot, not an IP address and not a wildcard. Today it names the
encrypted listeners in the answer of designated resolver discovery (`_dns.resolver.arpa`). It gains
two readers:

- **The certificate that the server makes.** Its first name in `subjectAltName` (below).
- **The help page of DoH.** The page names `https://<tls_server_name>` with the port and the path.

**A new zone keeps an explicit name server.** `POST /api/zones` keeps the order of today: the
`name_server` of the request, then `zones.name_server` of `server.toml`, then a refusal. The check
that a name inside the zone has addresses stays (`config/src/zone_defaults.rs`). A name that clients
reach over HTTPS says nothing about authoritative DNS, so it is no default of an NS record. The
console can offer `tls_server_name` as a suggestion that the person picks.

**The check of the name widens.** Today the check refuses a name with no encrypted DNS listener
(`config/src/node.rs`). With the change, an address in `console_listen` or `api_listen` also counts,
because the name then names the certificate of those doors. A console-only node with
`tls_self_signed` and a name loads.

Discovery reads the name too. Today `tadoru/src/designation.rs` reports a problem in the health,
"the local zones answer with no address". It does so where `tls_server_name` is set and
`advertise_encrypted` is on, the default, even with no encrypted DNS listener. With the change, a
node with no encrypted DNS listener advertises nothing and reports no problem of discovery, whatever
its name.

### A certificate reload on a change of its file (decision 326)

Today the binary reads the certificate files at each revision and every hour (`reload_certificates`
in `tadoru/src/main.rs`). A digest over both files stops a rebuild where nothing changed. A race is
known (`Listeners::reload_certificate`): a revision whose preflight read the old files can store
them at its commit, after a reload stored the new ones.

**The watch.** Every 30 seconds, a task reads the metadata of each named file: the device, the
inode, the size and the time of the last change, after symbolic links. It covers
`tls_certificate_file`, `tls_private_key_file` and `tls_pkcs12_file`.

**Two states.** The watch keeps what it saw apart from what serves.

- `observed` is the metadata of the last read. It comes from `fstat` of the descriptors that the
  read opened, not from a separate `stat` of the path. So a link that moves during a read is seen as
  the file that the read took.
- `published` is the digest of the content that serves.
- Where the metadata of a path differs from `observed`, the watch runs the reload of today, with
  every check of ADR-059 through the descriptors that it opens.
- Where the reload fails, a `pending` flag stays set. The watch tries again at each period, and
  writes its warning once for each new `observed`, not at each try. Take a key and a certificate
  that certbot replaces one after the other. They fail once, as a pair that does not match, and
  serve at the next period.

**The race closes.** The read of a preflight keeps the metadata of the descriptors that it opened.
The commit that stores what that read built makes it `observed`, so a file that moved since the
read differs at the next period, and the watch reloads it. Where what serves is not what the
preflight read, because a read of the watch stored newer files before a commit that kept them, the
commit sets `pending`. A publish still checks that its revision and its source generation run
(`Listeners::store_certificate`).

- The commit reads no file itself, because it runs under the publishing lock, and a mount that
  stalls must not hold that lock (review CW-C-002). The plan read the metadata again at the
  commit. The next period reads it outside the lock, 30 seconds later at most.
- A revision that names other files keeps what serves only where the source is the same. A read of
  the old files between its preflight and its commit then never stays serving under the new ones
  (review CW-C-001).

- The hourly read stays, for a file system that does not move the time of a change.
- A metadata read costs a `stat` of each file. It reads no key unless something changed.
- The time to serve is the period, plus the read in progress where one holds the gate of a PKCS #12
  file, plus the read itself. The KDFs of one read are bounded (below). Its I/O is not: a mount that
  stalls holds the read for as long as it stalls ("As built, task 15c2").

### The help page of DoH (decision 326)

**When it answers.** Today the reader of a request checks, in order: the trust of the plain listener
of a proxy, the path, the method, `Accept` (406, `server/src/https/request.rs`), and then the
variable `dns` (400). The page takes its place between the method and `Accept`:

- The checks of trust, path and method come first, and keep their 403, 404 and 405.
- A request with a variable `dns` in its query, under any spelling that decodes to `dns`, takes the
  DoH path, even where the value is malformed or the variable repeats. The check of `Accept` then
  runs as today, with its 406, and the DoH answer of today stands.
- A `GET` with no variable `dns` takes the check of the page, before the check of `Accept`. It gets
  the page where its `Accept` gives `text/html` a weight above 0, and a weight at least that of
  `application/dns-message`. The server reads each `Accept` header and each media range of it, with
  its weight, as RFC 9110 says. A range `*/*` counts for neither. A browser sends `text/html` first,
  so it gets the page.
- A `GET` with no `dns` that does not ask for HTML keeps the answer of today: 406 where its `Accept`
  takes no `application/dns-message`, and 400 where it does.

**What it says.** The page says that the address is a DNS over HTTPS endpoint of this server. At
each revision, the binary builds one page for each listener of `https_listen`, `http3_listen` and
`http_listen`, and the Unix socket of `http_socket` gets the page of a proxied request. So each page
names the port of its own listener, and the page of the socket names none.

- Where `tls_server_name` is set, it gives the URL to set:
  `https://<tls_server_name>[:<port>]<http_path>`, with the port where it is not 443. It also names
  DoT and DoQ with the name and their ports where this node serves them.
- On the plain listener of a proxy, the public port is not known. The page gives the URL with no
  port, and says that it assumes the proxy serves port 443.
- Where `tls_server_name` is absent, the page names no host and no port. It gives the path, and says
  to use it with the address in the bar of the browser. The `Host` of a request is a claim that the
  server does not repeat.
- So the page holds nothing of the request.

**Its headers.** `Content-Type: text/html; charset=utf-8`,
`Content-Security-Policy: default-src 'none'; style-src 'sha256-<hash>'; frame-ancestors 'none';
base-uri 'none'; form-action 'none'` for its one inline style, `X-Content-Type-Options: nosniff`, and
`Cache-Control: no-store`. It holds no script and no form. Each name and path on the page is escaped
for HTML.

`http_help_page` in `node.toml`, `true` by default, turns it off.

**As built (task 4, after the plan pass of decision 561).**

- The page comes after the check of the client that a trusted proxy names, so a proxy with no
  client header keeps its 400. It sits right before the check of `Accept`.
- A variable keeps the DoH path where its name, decoded once, is exactly `dns`. `DNS` and `dN%73`
  are other names.
- `Accept` is read once for both answers. `text/*` and `application/*` count, and `*/*` counts for
  neither. A range of HTML counts only where each of its parameters but the weight is
  `charset=utf-8`, which the page has, so `text/html;level=1` chooses no page. The ranges of a DNS
  message keep the rule of before, which reads no parameter. Equal weights give the page.
- The page passes the admission of a query, with no query: the claims of the connection against the
  running policy, and its gate (`DnsService::admit_request`, which `handle` shares). So a revoked
  PROXY connection or proxy, or a gate that drains, gets the reset or the close of a query, not 200.
- The page of a proxy door has no port and no `Alt-Svc`. It answers the plain listener, `doh.sock`,
  a connection that a PROXY header opened, and a proxy of `http_trust` on any listener, HTTP/3 too.
  The URL there assumes that the public port is 443.
- The policy adds `frame-ancestors`, `base-uri` and `form-action`, which `default-src` does not cover.
- The page shows the name of `tls_server_name` and the ports of DoT and DoQ to anybody who reaches
  the listener, on purpose. It holds nothing of the request.
- A page view counts as a 200 in `dns_https_responses_total`.

### One port for plain DoH and HTTP-01 (decision 326)

Today the check refuses one address in `http_listen` and in `acme_http_listen`
(`config/src/node.rs`, "one address serves one of them"). And the plain listener of DoH refuses a
sender outside `http_trust` at the accept, before it reads any HTTP (`server/src/https.rs`). With
the change, one address can be in both lists.

**The sender.** Every check of trust below reads the HTTP sender, as `Peer::sender` reads it today:
the source that a PROXY header named, where the peer is in `proxy_protocol_from`, or else the peer.
A layer-4 load balancer relays the bytes unopened and writes no HTTP header, so the sender behind it
is the proxy that wrote the request. A load balancer that is in `proxy_protocol_from` and not in
`http_trust` never makes its relayed client trusted.

**Three modes of one address.** An address in `http_listen` alone serves DoH alone, as today. An
address in `acme_http_listen` alone serves the responder alone, as today. An address in both serves
the shared mode below. The listener of an address reads its mode from the running snapshot at each
accept. So a revision moves an address between the modes with no new bind, and a connection keeps
the mode it was accepted in.

**The responder lives in `acme`.** `server` does not depend on `acme` (`01-architecture.md`). So the
binary hands `server` a lookup of the pending tokens, a closure over the table of challenges of
`acme/src/responder.rs`. `server` serves the challenge path with it, and knows nothing else of ACME.

**The shared mode.** At the accept, after the PROXY header where there is one, the listener reads
the sender.

- **A trusted sender**, in `http_trust`, is served as the plain listener serves it today: HTTP/1.1
  and HTTP/2 with prior knowledge, exempt from the caps of each client. Its requests of DoH pass,
  and its requests of the challenge path go to the responder. Each request of DoH reads the trust of
  the snapshot that answers it (`Relays::trusted_by`). So a revision that removes the proxy refuses
  its next request.
- **Any other sender** is served under the bounds of the responder alone (`acme/src/responder.rs`).
  That is HTTP/1.1 alone, which the ACME authority speaks, and at most 64 such connections at once.
  A request has 10 seconds to arrive, and a body of at most 1 KiB. The challenge path is answered:
  `GET` alone, a token of the right form, and 404 for a token that no order waits on. A request of
  any other path gets 403 once its head is read, before any body, and the connection closes.
- **The namespace.** An `http_path` under `/.well-known/acme-challenge/` is refused, so the two
  paths cannot overlap.
- Each mode keeps its bounds on the one socket. The 64 connections of the responder count the
  untrusted senders of the shared mode. A connection that waits for its PROXY header is not yet a
  sender, so it waits among 64 places of its own (as built, review SH-A-001).

The schema says that the two lists can share an address. `manual/configuration.md` drops the refusal
of today, and `manual/encrypted-dns.md` gives the example of port 80.

**As built (task 5, after the plan pass of decision 592).**

- One listener kind serves an address of `http_listen`, of the HTTP-01 responder, or of both
  (`tadoru/src/listeners.rs`). The bind takes the entry of `http_listen`, with its device, or the
  address with no device. So `tcp_backlog` applies to an address of `acme_http_listen`, and its
  connections count in the gauge of the plain listener. A served address keeps its device until a
  restart, as every served address does.
- The binary hands `server` a table of the mode of each address and a lookup over
  `acme::Http01Tokens` (`server::https::Http::with_modes`). `server::https::plain` reads the mode
  and the trust of the peer from one load of that table in the accept loop, before the task of
  the connection starts (review SH-P-001). An address that a published table does not hold closes
  its connections; only an `Http` that no revision gave a table serves DoH alone (SH-P-003).
- In the shared mode, a peer of `proxy_protocol_from` waits for its PROXY header in one of 64
  places of its own, taken before a byte is read (SH-P-002). The header gives the place back. A
  header that names a sender outside `http_trust` then takes a place of the responder, or the
  connection closes, so strangers that hold the 64 places of the responder never close the
  header of a load balancer that relays a proxy (SH-A-001). The responder of the challenge alone reads no PROXY header and counts no client
  against the limits of connections, so an authority whose budget is spent still reaches a token;
  its 64 places bound it (SH-P-004). A stranger of the shared mode is held to the limits of a
  client.
- The responder (`server::https::challenge`) refuses HTTP/1.0 with 505, a body past 1 KiB with
  413, and a body that stalls with 408, and reads a head of 16 KiB at most. Its answers do not
  count in `dns_https_responses_total`; the 403 of a stranger does (SH-P-005).
- Each request of a proxy reads the mode of the revision that answers it: the challenge path where
  the address answers it, and no answer where the address no longer answers DoH.
- A revision that removes a proxy resets its next request on the open connection before its body
  is read, as `07-proxy-protocol.md` says. Its next connection gets 403 (Q2 of decision 592).
- `acme::responder` keeps the table alone. Its socket, its serving loop and its tests moved to
  `server`, and the ignored Pebble test answers HTTP-01 from the table itself (Q1).
- The refusal of a wildcard of `http_listen` on the port of an entry of `acme_http_listen` (O1)
  needs no code: `http_listen` refuses a wildcard already, and a test holds that.
- The fuzz target `plain_route` holds the choices of the mode, the trust and the path, and the
  answer of the challenge (SH-P-008).

### A certificate from a PKCS #12 file (decisions 325 and 329)

`tls_pkcs12_file` in `node.toml` names an absolute path to a PKCS #12 file. It is a third source of
the certificate, beside the two PEM files and ACME. One revision names one source, as today, so the
check refuses `tls_pkcs12_file` beside `tls_certificate_file` or `acme_names`.

**The file.** It holds the key, so it takes the checks of the key file of ADR-059:

- The server reads it in place, and checks it through the descriptor that it opened.
- The target of a link is a regular file, owned by root or the service account.
- It has no bit for other users and no group write bit.
- It is at most 64 KiB. A chain and its key take a few KiB.

**Two halves.** The reader of PKCS #12 does the work of the container alone: the PFX, the MAC, the
safes, their decryption, and the bags. It hands a list of certificates in DER and one key in PKCS #8
to a judge. That is the judge of the PEM files today, in `tadoru/src/certificates.rs`. That judge
checks that the key matches the leaf (`keys_match`), and that the key is of a kind that `ring`
takes. It checks that an RSA key has at least 2048 bits, and the dates of the leaf, as it does for
PEM. So rustls and that judge stay the only code that judges a certificate, and ADR-061 stands
whole.

**The rules of the reader**, each checked before the step that it guards:

1. The file is DER, and parses as a PFX of version 3, with an authenticated safe of type `data`. A
   file in BER, with lengths that it does not state, is refused, with the `openssl pkcs12` command
   that writes it again in DER.
2. It has a MAC. A file with no MAC is refused, because nothing then proves that the password is the
   one that the file was written with.
3. The MAC uses HMAC with SHA-1 or SHA-256, with at most 100,000 iterations and a salt of at most 64
   bytes.
4. The authenticated safe holds at most 4 safes, and no safe holds another safe.
5. An encrypted safe uses PBES2 with PBKDF2, HMAC-SHA-1 or HMAC-SHA-256, and AES-128-CBC or
   AES-256-CBC. Or it uses `pbeWithSHAAnd3-KeyTripleDES-CBC`, or `pbeWithSHAAnd40BitRC2-CBC`. Every
   other scheme is refused, scrypt included.
6. A safe holds at most 16 bags. A bag of a shrouded key uses one of the schemes of rule 5 but RC2.
7. Each KDF has at most 100,000 iterations and a salt of at most 64 bytes. All the KDFs of one file,
   the MAC included, share a budget of 400,000 iterations.
8. A safe in RC2 holds no key: no `keyBag` and no shrouded key bag. RC2-40 is weak, so it guards
   only certificates, which are public. OpenSSL 1.1 writes its certificates that way by default. A
   key under RC2 is refused, with the `openssl pkcs12` command that writes the file again.
9. The file holds exactly one key. Every key bag counts, before any filter by its attributes.
10. The chain is ordered by the DER bytes of the names as the file holds them, with no check of a
    signature (decision 665, ADR-361). A certificate whose DER is byte for byte that of an earlier one is
    folded into it and left out as a copy, with a note (decision 663). The leaf is the certificate
    whose subject is the issuer of no other certificate of the file. Each next one is the
    certificate whose subject equals the issuer of the one before. The chain stops at a root, a
    certificate whose issuer is its own subject, before the search for another link. It also stops
    where the search finds no certificate whose subject is the issuer. A single certificate that signs
    itself is a chain of one. Two leaves, two certificates that fit one place on the chain, or a
    cycle on the chain, are refused. A certificate that is not on the chain is left out, with a
    note in the log, a cycle among such certificates too (decision 663). The judge then checks that
    the key matches the leaf.
11. A bag of another type, such as a secret bag or a CRL bag, is refused. So is a certificate bag
    that is not X.509.

**The budget of the KDFs.** The reader checks each value that the file holds in the clear before any
KDF runs. These are the MAC and the scheme of each encrypted safe. They are also the scheme of each
shrouded key in a safe of type data, where OpenSSL puts its key. A shrouded key inside an encrypted safe is known
only once that safe is decrypted, after the MAC. Its scheme is then checked against its own bound
and against what is left of the budget, before its KDF runs. So the whole file
costs at most 400,000 iterations of PBKDF2 or of the KDF of PKCS #12. That is a fraction of a second
on a small machine. The reload runs on the blocking pool. One reload runs at a time, and a reload
that asks while one runs waits for it, with at most one waiting.

**The password.** A secret of the node, never in configuration (ADR-012 rule 5).

- The reader keeps the password as text, apart from the bytes that each KDF takes from it.
  - The KDF of PKCS #12, for the MAC and for the schemes of PBES1, takes the password as UTF-16BE
    with a terminator of two NUL bytes (RFC 7292 appendix B.1).
  - PBKDF2 of PBES2 takes the password as its UTF-8 bytes, with no terminator (RFC 8018).
- Where no password is set, the reader uses the empty text. For the KDF of PKCS #12 alone, an empty
  password has two forms, no bytes and the two NUL bytes of the terminator, and exporters write
  both. The reader tries each against the MAC, and uses the form that passes for every KDF of PKCS
  #12 of the file. PBES2 takes the empty text as no bytes.
- A secret that is set but unreadable, such as a file with the wrong mode, is no empty password. The
  source is refused with "the secret of this file is unreadable", and the health says why. As built
  (task 15a), the refusal reads "node.toml: tls_pkcs12_file names PATH, and its password
  secrets/node/tls_pkcs12_password is unreadable: FAULT", where FAULT is the sentence of the word
  that the health gives, such as "the mode of the file is not 0600". It comes before the file is
  opened, so no empty password is tried in its place. As built (task 15b), this refusal, and a
  refusal of the MAC or of a safe under a second password, end with the way to set the password:
  "Set the password with PUT /api/node/secrets/tls_pkcs12_password, or with the server stopped,
  with tadoru secret set tls_pkcs12_password". A start that the password stops has no API, so it
  needs the command of task 10. Task 9 names the command alone: "Set the password with tadoru
  secret set tls_pkcs12_password, which asks the server while it runs and writes the file with it
  stopped" (review SK-A-005).

**The reader (decision 329).** A reader of our own, in `config/src/pkcs12.rs`, over the parts of
RustCrypto (ADR-001). As built, it parses the file in place with the reader of `der`. It takes the
version, the digest of the MAC and the KDF from `pkcs12`. It checks the MAC with `hmac` and the KDF
of `pkcs12`, which takes the password as bytes. It decrypts PBES2 with `pbkdf2`, `aes` and `cbc`,
and reads its IV with the types of `pkcs5`. It decrypts the schemes of PBES1 with the KDF of
`pkcs12` and `cbc`, `des` and `rc2`. It reads the names of a
certificate in place with the reader of `der`, as the bytes of the file, and parses no DER by
hand. It does not take `x509-cert` (decision 665 Q3, N1 not used, ADR-361). In a fuzz
build (`cfg(fuzzing)`) the bounds of rule 7 are 16 iterations and a budget of 64, so a target runs
fast.

**The crates and their versions.** `cargo tree` on a scratch copy of the workspace, with the
dependencies below in `config`, adds 20 packages (as built, task 12b):

| Crate         | Version | Features                              | What the reader takes from it                         |
| ------------- | ------- | ------------------------------------- | ----------------------------------------------------- |
| `pkcs12`      | 0.1.0   | `kdf`                                 | The types of a PFX, its MAC and its bags, and the KDF |
| `pkcs5`       | 0.7.1   | none                                  | The type of the AES IV of PBES2. No feature: the reader runs PBKDF2 and AES itself, and `3des` slices an IV unchecked (decisions 646 and 649) |
| `hmac`        | 0.12.1  | none                                  | The MAC                                               |
| `sha1`        | 0.10.7  | none                                  | SHA-1 of the MAC and of the KDF                       |
| `aes`, `cbc`  | 0.8.4, 0.1.2 | `zeroize`                        | AES-CBC of PBES2. `zeroize` wipes the key schedule and the state of CBC |
| `des`, `rc2`  | 0.8.1, 0.8.1 | `zeroize`                        | Triple DES and RC2 of PBES1, wiped the same way       |
| `pbkdf2`      | 0.12.2  | default (`hmac`)                      | PBKDF2 of PBES2, run by the reader so that the key it derives is wiped (decision 649) |
| `der`         | 0.7.10  | `alloc`, `oid`                        | `Decode` and the types of DER that the reader names   |
| `x509-cert`   | 0.2.5   | not a dependency of `config`          | Nothing: the reader reads the names with `der` (decision 665 Q3, N1 not used, ADR-361). It stays in the build through `pkcs12` |
| `cms`         | 0.2.3   | default                               | The type of an encrypted safe                         |
| `spki`        | 0.7.3   | default                               | The identifier of an algorithm                        |

The reader names the types of `der`, `cms` and `spki` itself, and `pkcs12` does not export them, so
`config` takes them as direct dependencies (`cms` for the tests alone). `sha2` 0.10.9 is in the workspace already. Through `pkcs12`,
`pkcs5` and the ciphers, they bring in the rest of the 20:

- `const-oid` 0.9.6
- `der_derive` 0.7.3, `pem-rfc7468` 0.7.0 and `flagset` 0.4.7
- `cipher` 0.4.4, `inout` 0.1.4 and `block-padding` 0.3.3

Each is MIT or Apache-2.0. With no feature of `pkcs5`, `scrypt` and `salsa20` stay out of the
build.

**Why not the pre-release.** `pkcs12` 0.2.0-pre.0 is the next line. It pulls in release candidates
of `der`, `digest`, `spki` and `x509-cert`, and `cms` 0.3.0-pre.1. Both lines add a generation of
the traits of the ciphers beside one that the workspace holds: 0.1 adds `cipher` 0.4 beside 0.5.2,
and 0.2 adds candidates. The reader needs nothing that 0.2 adds, and 0.1 is made of releases. So it
takes 0.1.0.

**Where a crate changes.** The versions are pinned in `Cargo.lock`, as every dependency is. A move
to a new line, such as 0.2 once it is released, is a task of its own. That task runs the tests of
each rule and both fuzz targets again. It comes with a new ADR that amends point 4 of ADR-343
(review A343-009). The log is append-only, so a note under ADR-343 names the new ADR. A crate that
stops being kept is replaced the same way, because the reader uses only its types, its KDF and its
ciphers.

**As built, task 11 (decision 642, the plan pass PK-P-001 to PK-P-010).**

- **A preflight first.** The reader reads the values of the MAC, the count and type of each safe,
  and the scheme, salt and iterations of each encrypted safe, before any KDF runs. It checks each
  value against rules 1 to 5 and 7, and charges the budget. A refusal of the preflight runs no KDF,
  and a test counts the calls. Nothing of the preflight counts as trusted before the MAC passes.
  The checked scheme of each encrypted safe goes on to task 12, which charges no KDF of a safe
  again. Task 12 adds the bags of each plain safe to the preflight, with rules 4b and 6 and the
  scheme of each shrouded key. For an encrypted safe, rules 4b, 6 and 8 read what only the MAC
  makes trusted, so they come after it, as rules 9 to 11 do.
- **A count of iterations** is read as wide as DER writes it, so a count past `i32` or `u32` is
  refused by its bound, and not as a file that does not read.
- **The unit of the budget** is the iterations of one call of a KDF. A key and its IV are two
  calls, so a scheme of PBES1 costs its iterations twice. The budget does not count the blocks of
  output of a call. A key longer than one digest takes up to two blocks, and HMAC takes two hashes
  for each iteration. Nor does it count the length of the password, which the secret of a node
  holds to 1,024 bytes.
- **The empty password.** Each try is charged before it runs. The terminated form comes first, and
  a file that the budget allows no second try is refused.
- **In place.** The reader decodes the PFX, the authenticated safe and each encrypted safe with the
  reader of `der`, its borrowed types and the types of `pkcs5` and `spki`. A safe in the clear can
  hold a key. Its bytes stay in the buffer of the caller, and the reader owns no copy of them. Of
  `pkcs12`, it takes the KDF, the version and the MAC. The types of `pkcs12` own their bytes, and
  the bytes of an owned type cannot be wiped. The reader wipes two buffers that it owns, the
  password as the KDF takes it and the key of the MAC. The buffer of the password has its final
  size before its first byte, so it never grows. The state of HMAC and the hashes inside the KDF of
  `pkcs12` are not wiped.
- **BER** is the refusal of a length that is not stated, wherever `der` meets it. An OCTET STRING
  in pieces has a tag that DER does not know, and `der` refuses it before its length, so it is
  unreadable.
- **The cipher before `pkcs5`.** `pkcs5` 0.7.1, with the feature `3des`, slices the IV of Triple DES
  of PBES2 without a check of its length. So that feature stays off (decision 646). The reader also
  checks the identifier of each cipher against rule 5 before `pkcs5` reads its IV. It reads the
  fields of PBKDF2 itself. So a PRF outside the set, or one with no parameters, is a scheme outside
  the set before `pkcs5` sees it. Tests hold both.
- **Rule 4** has two halves. Task 11 checks the count and the type of each safe: data or
  encryptedData, holding data. A bag of safe contents, a safe inside a safe, is a bag, so task 12
  refuses it with the bags of every safe.
- **A shrouded key in a plain safe.** OpenSSL 3 puts its shrouded key in a safe of type data, not in
  an encrypted one. So its scheme sits in the clear too, and task 12 adds it to the preflight.
- **The crates** come with the task that uses them, because Rust 1.100 warns about a dependency
  that no code uses: `pkcs12`, `hmac`, `sha1` and `der` with task 11a, and `pkcs5` and `spki` with
  11b. The rest come with task 12, and `x509-cert` comes with none (decision 665 Q3, N1 not
  used). `zeroize` is already in the workspace. `cms` is a dependency of the tests alone, for the
  encoder that writes the files that no exporter writes.
- **The fuzz target `pkcs12_read`** (task 11c) opens any bytes as a whole file, with three
  passwords: `secret`, the empty text, and `another-password`, which one seed takes. Its oracle
  tells the phase of a refusal by what the reader says it reached, not by the refusal:
  `open_noting`, hidden from the docs, says whether the preflight and the MAC passed (decision
  668). Besides no panic, it holds the rule of the size, and that no refusal holds a password. The
  preflight passes for all three or for none, with one refusal. The MAC alone gives `Refused`, at
  most one password passes it, and a file that opens is refused with a byte more or less. The replay under `cargo test` runs with the bounds of a server. Its seeds are
  files of OpenSSL 3 with `-iter 8`, which open within the bounds of a fuzz build, and what the
  encoder of the tests makes of two of them. A file of exactly 64 KiB opens.
  Its padding is an attribute of the bag of its key, so its bags stay those of OpenSSL. A file of
  one byte more is a seed too, because libFuzzer bounds an input by its largest seed, and the rule
  of the size needs an input past 64 KiB.

**As built, task 12 (decision 649, the plan pass PK12-P-001 to PK12-P-009).**

- **The bags of a plain safe are part of the preflight.** Each bag is read in place, with the
  reader of `der`. A safe inside a safe, more than 16 bags, and a key under RC2 are refused before
  any KDF runs. The scheme of each shrouded key goes through the same check as the scheme of a
  safe, and its KDFs are charged there.
- **Every byte is walked as DER before it is read** (decision 658). The walk reads each TLV down
  to its leaves, to a depth of 32. So a length that is not stated is BER at any depth, and a child
  that runs past its parent does not read. It runs over the file, then over each OCTET STRING that
  carries DER: the authenticated safe, each plain safe, and each X.509 certificate. In task 12b it
  also runs over each decrypted safe and each decrypted key. A read that takes a header and skips
  its content, as the read of the value of a bag does, then skips only bytes that a walk read. The
  findings were PK12-C-001, PK12-K-001 and PK12-K2-001.
- **The SafeBag of `pkcs12` is not used.** Its decode copies the value of a bag into a plain `Vec`,
  which can hold a clear key. It also does not encode back what it decodes, because it wraps its
  value in a second `[0]`.
- **A certificate bag** is read as an OCTET STRING only where its kind is X.509. A bag of another
  kind, such as SDSI, keeps its kind alone, for the refusal of task 13 (rule 11).
- **One safe at a time, after the MAC.** Each encrypted safe is decrypted into a buffer that is
  wiped. While that buffer lives, its bags are checked (rules 4b, 6 and 8). Then the scheme of
  each of its keys is checked and charged, and then its keys are decrypted. The buffer is wiped before
  the next safe. So the keys of one safe are all charged before any of them is derived, and a
  safe whose key passes the budget derives none.
- **The result is owned.** `Opened` holds the bags of the file in file order. A key, clear or
  decrypted, sits in its own buffer that is wiped. A certificate of X.509 holds its DER, and any
  other bag holds its kind alone.
- **PBES2 runs PBKDF2 itself**, with `pbkdf2`, into a key buffer that is wiped. The derived key of
  pkcs5 has no wiping drop. Then `cbc` with `aes` decrypts, and pkcs5 reads only the IV that the
  reader checked. So `pkcs5` takes no feature, and `scrypt` and `salsa20` leave the build. PBES1 derives its key and its IV with the KDF of `pkcs12` and SHA-1, in the
  form of the password that the MAC took. Then `cbc` decrypts with Triple DES or RC2. The key of RC2
  is always the five derived bytes with 40 effective bits, because `Rc2::new_with_eff_key_len`
  panics outside its range.
- **Not wiped:**
  - the output of the PRF inside `pbkdf2`, which holds the whole key where a count is 1
    (PK12-P-008)
  - the state of HMAC and of the KDF of `pkcs12`
  - the temporaries of the ciphers on the stack
- **`Undecrypted`** is a padding that fails after the MAC passed. Its text begins "the MAC matches
  the password, but the encrypted content" and says that the content did not decrypt. It names no cause, because a second
  password, a damaged file and a writer that sealed bad data each give it (PK12-P-009). A second
  password can also give a padding that holds and DER that does not. A plaintext that does not
  read says "a decrypted safe" in its reason.

- **A shrouded key** decrypts to one DER SEQUENCE, a PKCS #8 `PrivateKeyInfo`, or it is
  `Undecrypted`. Its plaintext is walked as DER first, so a key with a malformed child is
  `Undecrypted` too. A clear key bag that holds no SEQUENCE does not read. The fields of the key are
  for the judge of task 15, so a damaged ciphertext under a MAC that passes can still give a key
  that frames as one SEQUENCE and is wrong. The judge refuses it. A refusal from the bags of a decrypted safe says "a decrypted safe" in its reason.
- **RFC 7292 is partial.** Task 11 brings the PFX, its MAC in the mode of password integrity, and
  the authenticated safe. Task 12 brings the decryption and the bags, and task 13 the judgment of
  the bags.
- **RFC 8018 and RFC 5958 are partial.** Of RFC 8018, the reader takes PBES2 with PBKDF2,
  HMAC-SHA-1 or HMAC-SHA-256, and AES-128-CBC or AES-256-CBC. It refuses PBES1 of RFC 8018 and
  every other scheme. Of RFC 5958, it reads `EncryptedPrivateKeyInfo` and hands on the
  `PrivateKeyInfo` inside it. The reader refuses
  some things that the RFC allows: BER, the modes of public-key integrity and privacy, a MAC of
  PBMAC1 (RFC 9579), and every scheme outside rule 5.

**As built, task 13 (decisions 663 and 665, the plan pass PB-P-001 to PB-P-008).**

- **The order of the rules.** After the MAC and every decryption, rule 11 runs first, over the
  bags in file order: a bag of another type is `BagType`, and a certificate that is not X.509 is
  `CertificateType`. Then rule 9 counts every key: `NoKey` or `ManyKeys`. Then rule 10. A file that
  the MAC refuses is `Refused`, never a bag of the wrong type.
- **The names in place (decision 665 Q3, ADR-361).** Each certificate is read with the reader of `der`: the
  Certificate, its TBS, the optional version, the serial as an INTEGER of any length, the
  algorithm, the issuer, the validity and the subject, then the algorithm and the signature. The
  rest of the TBS is skipped for the judge. The issuer and the subject are compared as the bytes of
  the file, as `webpki` reads them. No SET is decoded, sorted or encoded again. So two orders of
  one SET, two orders of the RDNs, and one text as PrintableString and as UTF8String are two
  names. A serial of 22 bytes reads, which a decoder of the profile of RFC 5280 refuses. A
  certificate that does not read this way is `CertificateUnreadable`, with its place and the error
  of `der`, after the MAC and the decryption. `x509-cert` is not taken, so the root `Cargo.toml` and
  the lock do not change. ADR-361 supersedes point 4 of ADR-343 and its Consequences for that.
- **A place** is the rank of a certificate among the certificates of the file, from 1, in file
  order. Keys and other bags do not count. Every refusal and every note names places.
- **Copies (decision 663).** A certificate byte for byte equal to an earlier one is noted as
  `LeftOut::Copy { place, of }` before the order, so a copy of the leaf, an intermediate, a root
  or a self-issued certificate changes no chain. Two certificates that differ in any byte are two.
- **The walk.** No leaf is `NoLeaf`, two are `TwoLeaves`. Two certificates that fit the place
  after a link are `OnePlace`, with the place of that link, and a next link already on the chain is
  `Cycle`. The stop at a root comes before the search, so it matters only for a link that issued
  itself. Two roots of one name after an intermediate are `OnePlace`, and the walk prefers neither
  (PB-P-001). Every certificate that the walk does not reach is `LeftOut::OffChain`, two of one
  name or a cycle among them too.
- **The hand-off.** `Opened` holds the chain, leaf first, the place of each link, the notes, and
  the key in a buffer that is wiped. `key()` is a borrow. Task 15 wraps it as a borrowed PKCS #8 key
  for rustls, and keeps `Opened` alive while rustls and the judge read it, so no owned copy of the
  key outlives the buffer unwiped (PB-P-007). `Debug` shows the places and the notes alone. The
  attributes of a bag are walked as DER and not kept, because no rule reads them.
- **The cost of a name.** A name is bytes to compare, so a file costs its walk and a few passes of
  64 by 64 compares: a constant times the square of the count of certificates, at most 64. Each
  compare of names or of DER reads no more bytes than the two hold, and the file holds them all
  within 64 KiB. A chain of two whose link is one RDN of 2,200 values in reverse order, a name of
  about 28 KiB held twice in a file of 57 KiB behind a valid MAC, opens in about 6 ms in a debug
  build.

**As built, task 14.**

- **The fuzz target `pkcs12_inside`** starts after a valid MAC. The first byte of an input names a
  seal: the password (`secret`, the empty text in either form, or `another-password`), the digest
  of the MAC, and the way. The sealer of the tests (`tests/support/pkcs12_seal.rs`) writes the PFX
  around the rest and computes its MAC. In the first way the rest is the authenticated safe as it
  stands. In the other three, the rest is the bags of one safe, which the sealer encrypts under
  PBES2 with AES-256-CBC, under Triple DES or under RC2-40, so a change reaches the bags of a
  decrypted safe. Each KDF of the sealer takes one iteration. The sealer names no item of `config`,
  so the target, `tests/regressions.rs` and the seeds of the unit tests share it.
- **Its oracle** holds every rule of `pkcs12_read` on the file of the sealer. It adds four rules.
  The MAC takes the password of the seal wherever the preflight passes, and only the bare form can
  be refused there, as `OverBudget`. A file whose one safe is under RC2 never opens (rule 8). Where
  the sealer encrypted the safe, the input holds each certificate of the chain as the whole content
  of an OCTET STRING. And what comes after the MAC does not hang on its digest: where both files are
  within 64 KiB, the same rest under the other digest gives the same chain, places, notes and key,
  or the same refusal.
- **The seeds** come from the encoder of the tests: the authenticated safe of each file of OpenSSL
  with `-iter 8` and of the file of large names, and bags for rules 4b, 6, 8, 9, 10 and 11, in the clear or in a sealed safe. Each
  password, digest and way leads one seed at least. The files that the sealer makes of the seeds
  that reach the bags are seeds of `pkcs12_read` too, named `bags-*`. Each seed is held, in a fuzz
  build and in a server, to whether it opens or to its refusal after the MAC.

**As built, task 15a.** `tadoru/src/certificates.rs` reads the file once, through the checks of a
key file on its descriptor, into a boxed slice of `MAX_FILE` + 1 bytes that is zeroed before the
first read and wiped when it drops. A loop of `read` fills it, so the bytes never move into a new
allocation. One function, `judge`, checks the chain and the key of every source: the PEM files, an
issuance of ACME and a PKCS #12 file. So `issued` now takes the floor of 2048 bits of RSA too. The
ACME account makes keys of P-256, so no certificate that served before changes.

**As built, task 15b.** `tls_pkcs12_file` is `config::CertificateSource::Pkcs12`. The binary reads
it as `certificates::Source::Pkcs12`, with the password of the book that the start opened. The
start makes one `Arc<SecretBook>` and gives it to the listeners and to the secret task. A read
notes the generation of the password from the book that it held. The store of the watch checks it
under the read lock of the book, after the publishing lock and the slots, and writes nothing, not
even a refusal, where it moved. A refusal that the password can cause names the way to set it.

**As built, task 15c1 (decisions 692 and 693).**

- **The order of the reads.** Each read of a file source takes a number. The certificate and its
  health keep the number of the read that wrote them last, and an older read writes nothing over
  them (`Watched::Superseded`). This holds for the PEM files too, so a preflight that read old
  files no longer rolls back newer ones at its commit.
- **The commit.** `Same` and `New` became one result, which keeps what the preflight built. The
  commit decides under its locks, in four steps. Where the password moved since the preflight, it
  publishes nothing: what serves stays, with a read pending, a problem that says that the password
  changed, and a read of the watch at once. A
  certificate of ACME leaves ACME mode for that read. Where nothing served, the slot waits for the
  first read. Where a newer read wrote since, the commit keeps it. Where the content that serves
  is the one it read, it keeps the configuration and its sessions. Otherwise it installs what it
  read.

**As built, task 15c2.**

- **One read at a time.** The gate covers the read of a PKCS #12 file alone. The preflight waits
  for it, and the watch never does: a busy gate marks the watch due, and its release wakes it. For
  5 seconds after that release, the other readers let the watch go first. A commit with another
  source forgets a due watch. At most one read runs, and at most two wait, one revision and one
  change of the secret, where the design said one.
- **The limits of delay.** A changed file serves after the next period (30 seconds, or an hour for
  a file system that does not move the time of a change), the read in progress where one holds the
  gate, and its own read. The KDFs of one read are bounded. Its I/O is not: a mount that stalls
  holds the gate, and never the publishing lock, the slots or the book. The loop of the watch moves
  the time of its last content read only when a content read ran.

**As built, task 15d (decisions 692 and 693).**

- **The try.** A write of `tls_pkcs12_password`, or a clear with the empty password, opens the file
  of the running revision with the value, through the gate, with every check of the file and the
  judge, and stores nothing. A refusal of the MAC, or of a safe under a second password, is 422
  `secret-refused` with `DoesNotOpen`. Every other refusal is `CannotServe`, "the running
  certificate source cannot serve with this value". `CannotServe` replaced `SourceUnread`, which no
  code made. A revision that names no PKCS #12 file tries nothing, as before.
- **The reload.** After the commit, the file is read again with the password of the book at the
  generation of the commit, because it can have changed since the try, and the store of the watch
  runs under every guard. Its answer is `served`, or `failed` with `does_not_open`, `refused` (the
  new reason of the schema, for any other refusal) or `moved`.
- **The moved branch.** Where the revision or the source moved since the try, the reload decides
  and writes under the publishing lock, the slots and the read lock of the book. A source that is
  no PKCS #12 file gets nothing written. Where a read already took the new password, nothing is
  written, and the answer is `served` where it served. Otherwise a read is pending, the health says
  that the password changed while a revision landed, and the watch reads at once. A commit whose
  preflight read the old password keeps a certificate that a read with the new password already
  served, with a clean health.
- **The start.** A start that the password stops names `tadoru secret set tls_pkcs12_password`,
  which task 10 runs with the server stopped. `tadoru/tests/pkcs12_start.rs` runs the way out end
  to end, through the built binary.
- The note of task 7, "The hook has no reader yet, so the try passes and the reload is `none`", no
  longer holds: the certificate is the reader of `tls_pkcs12_password`.

**As built, the review of 15b to 15d (decision 719).**

- The commit checks the generation of the password and installs what its preflight read in one
  section, under the read lock of the book (PS-X-001, PS-A-001).
- A reload whose revision or a newer read moved after its own check runs the moved branch, so its
  answer is `served` where the new password serves, or `moved` with a read pending and the notice
  (PS-A-002).
- A slot that waits for its first certificate keeps the number and the refusal of its reads. The
  health names its file and its refusal, and the log warns once for each new file, with words that
  claim no old certificate (PS-X-002, PS-A-006). The commit of a revision whose preflight read is
  older than that refusal keeps the refusal, and installs nothing (PS-Y-001, decision 728).
- After a switch of source, the health names the file of the new source once it serves (PS-A-003).
- The read at once of a commit waits for the revision of that commit (PS-A-004). A test runs the
  loop of the watch, and sees that loop wait for that revision before the first period (PS-Y-002).
  A watch that does not read at an asked look is due no more (PS-A-005).
- A refusal of a safe under a second password gives no hint to set the password (PS-A-007). A
  revision that names `tls_pkcs12_file` beside `acme_names` is refused on `tls_pkcs12_file`, the
  input that the console shows the words under.

**As built, task 15f (review PS-Y-003).** A slot of files that waits for its first certificate
reads `waiting_for_files`, a new word of `CertificateHealthState`, and `reload_failed` once a read
of it was refused, with the refusal in `problem` and no `expires_at`. The refusal takes the word
that a refusal of the files already has, as a failed first order of ACME takes `renewal_failing`
(`08-encrypted-transports/06-acme.md`): one word per source for a failure, before the first
certificate and after it. `waiting_for_files` is a problem like `waiting_for_acme`, because every
handshake fails until the first read serves. The console agreed the word.

### The secrets of a node (decision 326)

The password of a PKCS #12 file is the first secret of a node. The proxy of feature 08 adds the
second.

**Where it lives.** A file of mode 0600 under the state root: `secrets/node/<name>`, in a directory
of mode 0700, owned by the service account.

- It is not configuration, so no generation holds it, and no revision of `node.toml` changes it.
- It is not an account, so `auth.sqlite` does not hold it. No command of any kind carries it to
  another node: not a configuration command, and not a secret command of ADR-023. The storage layout
  says "not replicated" in its row.
- A start reads each file through its descriptor, and checks that it is a regular file of the
  service account with mode 0600 in a directory of mode 0700. A file that fails is not read. The
  secret then counts as unreadable, not as absent, and the health and a warning say why. A start
  removes a temporary file that a stopped write left.

**The backup.** The backup takes every directory that the storage layout marks secret, `secrets/`
and `pki/` included, encrypted (`state/src/backup.rs`).

- So once `secrets/node/` or `pki/self-signed/` exists, a backup with no passphrase is refused, as
  it is today for the material of ACME.
- A restore puts the secrets of its archive back only with the passphrase.
- A restore of an older archive can put back an older password beside a PKCS #12 file that changed
  since. The start then fails, as below, and `manual/troubleshooting.md` gives the way out.
- `manual/backup.md` states each of these.

**The value.** It is `tadoru_core::Secret`, the type that exists, whose `Debug` prints `<redacted>`.
It gains a drop that overwrites its bytes, where it does not yet have one. No other type holds the
value. The drop wipes a value that the process lets go. It does not keep a value that the process
still holds out of a core dump. Whether the server can dump core is the choice of the operator
(decision 608). The server changes nothing, and `manual/troubleshooting.md` says how to turn dumps
off (task 7f).

**Who writes it.** An API handler never writes a file. A route sends the value to the secret task of
the binary over a channel, as the cache routes reach the cache. The task is the one writer of
`secrets/node/` while the server runs.

**A value that a certificate source reads is tried first.** Take a certificate source of the running
revision that reads this secret. An example is `tls_pkcs12_file` for `tls_pkcs12_password`. The task
opens that file with the new value before it writes anything. A clear tries the empty password the
same way. A secret that only a route reads is not tried on the network, such as the password of the
proxy of feature 08. It is checked against the bounds of the kind of the running proxy alone, and a
value that the kind cannot carry is 422 `secret-refused`. Where `outbound_proxy_user` is set, a
request reads it, and the answer is `reload: next_request`: the next request takes it. Otherwise
the answer is `none` (review A343-001).

- Where the file opens, the write goes on.
- Where it does not, the route answers 422 with the rule token `secret-refused`, with the reason,
  and the old value stays. So a route never writes a value that the file of the try, under the
  revision of the try, does not open.

**The order of a write.**

1. The task writes the value to a temporary file of mode 0600, opened with `O_EXCL`, in the same
   directory.
2. It syncs the file.
3. It renames the file over the name of the secret. That rename is the commit: from it on, the new
   value is the value.
4. It syncs the directory.
5. It moves the generation of that name of secret, and runs the reload of each source that reads it:
   the certificate, for `tls_pkcs12_password`.

A clear removes the file and syncs the directory. The removal is its commit. Then it moves the
generation of its name and runs the reload, as step 5 does. Step 5 runs after every commit, also
where the sync of step 4 failed.

**What a client learns.**

- Where the commit and the sync pass, the route answers 200, with the result of the reload (below).
- Where a step before the commit fails, the route answers 503 with the rule token
  `secret-unwritten`, and the value of before stands.
- Where the commit passes and the sync of the directory fails, the route answers 503 with the rule
  token `secret-uncertain`. The new value is in place and serves, and a crash can still lose it. A
  read of the list shows what is in place.
- A write and a clear are idempotent: a retry of the same value, or of a clear, ends in the same
  state. A `DELETE` of a secret that is not set answers 200 with `reload: none`, so a retry of a
  clear whose reply was lost succeeds.
- A request that the client drops does not stop the task. The task finishes the write that it began.
- `changed_at` is the time of the last change of the file, from its metadata. A clear leaves none.

**The generation of each secret.** The store keeps a generation for each name of secret, which each
write or clear of that name moves. A write of one name moves no other. Feature 08 asked for this, in
place of one epoch for the node. So a write of `tls_pkcs12_password` does not reopen the tunnels of
the proxy (decision 339).

**The reload and the generation.** A reload records the generation of `tls_pkcs12_password` at its
start, beside the revision and the source generation of today. A publish stores its certificate only
where all three still run. So an hourly reload that read the old password before a write cannot
publish after it. A write answers 200 with `reload`:

| `reload`  | Meaning                                                                           |
| --------- | --------------------------------------------------------------------------------- |
| `served`  | The certificate of the file opened with the new value, and serves the next handshake |
| `failed`  | The value is in place, and the reload after the commit failed. `reason` says why. The old certificate keeps serving, and the health names the failure (decision 331) |
| `next_request` | A route of feature 08 reads this secret, and the next request takes it. No certificate reads it |
| `none`    | No source of this revision reads this secret                                      |

A value that the file refuses at the try gets 422 `secret-refused` before the write, so it never
reaches 200. A reload after the commit can still fail, because something can change between the try
and the publish:

- The file is replaced by another one, which the value does not open.
- A revision lands, with another file or another source.
- The guard of the publish finds the revision or the source generation moved, and drops the stale
  result.

Each case answers 200 with `reload: failed` and its reason. The value stays committed, the old
certificate serves, and the watch or the next revision reloads again. The try proves only that the
value opens the file and the revision that it tried.

**When a start fails.** A start reads each source with no revision to fall back to. A source that
does not open then stops the start (`08-encrypted-transports/01-dot.md`). A route cannot reach such
a password, but a restore or a change of the file by hand can. So `tadoru secret set` also runs with
the server stopped (below), and `manual/troubleshooting.md` gives the refusal of the start and the
command that fixes it.

**The routes.**

| Method and path                         | Role                                     | Request             | Answer                                     |
| --------------------------------------- | ---------------------------------------- | ------------------- | ------------------------------------------ |
| `GET /api/node/secrets`                 | `operator`, `admin`, or the socket       | none                | `200`, each secret: `name`, `set`, `readable`, `changed_at` |
| `PUT /api/node/secrets/{name}`          | `admin`, or the socket                   | `{"value": "..."}`  | `200`, `{"reload": ...}`                   |
| `DELETE /api/node/secrets/{name}`       | `admin`, or the socket                   | none                | `200`, `{"reload": ...}`                   |

- `name` is one of a closed set. This feature adds `tls_pkcs12_password`, and feature 08 adds
  `outbound_proxy_password` (ADR-346). Another name is `404`.
- `value` is 1 to 1024 bytes of UTF-8, with no NUL and no line break. A longer one is `413`, and
  another bad value `422`.
- A value that the file of a running source does not open is 422 `secret-refused`. A failure of the
  task is 503 `secret-unwritten` or `secret-uncertain`.
- **No route returns the value**, and no log line, problem, trace field or command record holds it.
- **A redacted error path.** These routes read their body with a fixed parser. A body that is not
  `{"value": <string>}` gets a fixed problem, with no detail of the parser. The usual conversion of
  JSON errors repeats parts of the input (`api/src/problem.rs`). A test sends a value with a marker,
  in each bad form and in each failure of the task, and finds the marker nowhere.
- A session needs the forgery token for a `PUT` and a `DELETE`, as every write does. A `GET` needs
  none.
- The log line of each change names the secret and the actor, never the value.

**The socket (ADR-343).** ADR-025 point 3 says that the kernel word on the socket proves an
operator, never an admin. ADR-343 amends that point for these three routes alone, as ADR-031,
ADR-041 and ADR-087 granted it others. The reason: the users that the socket admits, root and the
service account, can read and write `secrets/node/` on the disk already. A request on the socket can
carry a bearer token or a session cookie. Then that credential decides, as today, and not the user
of the socket.

**The command.** `tadoru secret set tls_pkcs12_password` reads the value from standard input. On a
terminal it turns off the echo. It removes one final line break, `\n` or `\r\n`, and refuses a value
with another line break or a NUL. `tadoru secret clear <name>` and `tadoru secret list` match the
routes. `set` and `clear` print the result of the reload, and `list` prints one line for each
secret.

- With the server running, each goes over the socket. The lock of the state root and its owner
  choose the path, and before the command sends anything it checks that the process that answers
  runs as the owner of the state root and holds its lock. So a process on the socket beside a free
  lock, or a server of another state root, never gets a value, for root too (task 9). With the
  server stopped, `list` refuses.
- With the server stopped, `tadoru secret set` and `tadoru secret clear` write the file themselves,
  under the lock of the state root, in the order of a write above. That is the way out of a start
  that a password stops. `tadoru acme rotate-account-key` is the precedent. With the server stopped
  there is no running source, so nothing is tried first. The next start reads the file.
- Run as root over a state root of another user, `set` and `clear` refuse, as `tadoru restore` does.
  A file of root counts as unreadable at the next start, and stops it again. The manual runs the
  command as the service account (review A343-008).

**As built (task 7, after the plan pass of decision 600).**

- The files are `tadoru/src/secrets/files.rs`, the task is `tadoru/src/secrets.rs`, and the names
  and words are `tadoru_core::node_secret`. Each secret has one temporary name,
  `secrets/node/.<name>.tmp`, because one writer holds the directory.
- `secrets/` and `secrets/node/` are each opened with no-follow and judged on their descriptor:
  the account that runs the server, mode exactly 0700. A write makes a missing one with mode
  0700 and judges it the same way: the code never changes the mode of a directory and never
  removes one by its name (decision 610, after review SK-C2-001 and SK-C2-002). So a directory
  that a umask narrowed, or that another process put at the name, is refused with its word and
  left as it is. A file is judged the same way: a regular file, mode 0600, 1 to 1024 bytes, and
  the rule of a value.
- A write or a clear ends committed, uncommitted or unknown. After an error of a rename or an
  unlink, a look at the name by device and inode decides, and only `ENOENT` proves an absence. An
  unknown result makes the name unreadable with `unsettled`, and the next change reads the disk
  first. Each write syncs `secrets/node/`, `secrets/` and the state root.
- The book holds each name with its generation behind a read and write lock. A publish of task 15
  checks the generation with `SecretBook::while_current`, after the lock of the revision and the
  slots of the certificates. The task takes the write lock alone, to swap the book.
- The hook has no reader yet, so the try passes and the reload is `none`. A clear of a secret that
  is not set tries nothing, and its answer comes from the sync of `secrets/node/`.
- The stop of the server stops the task after the snapshot of the cache, and before the writers of
  the configuration, the runtime and the owner lock. It warns after 30 seconds and waits on. A
  change in progress finishes, and each change that waits is refused.
- The health gives `secrets`, a list of `{name, reason}` with words of closed sets alone, to a
  caller with a credential. The line of the start gives the file and the word too.
- No answer of the task holds text: a step and a code of the system, or a word. The test of a write
  of one name that leaves another name alone came with the second name, in feature 08 task 13
  (`tadoru/src/secrets/tests/proxy.rs`).

**As built (task 8, after the plan pass of decision 618).** Four parts, 8a to 8d, land as one stack.

- `api::node_secrets` holds the three routes and `SecretControl`, the API's end of a channel of
  `SecretAsk`. `ApiState::node_secrets` carries it, beside `secrets` of the health. In the binary,
  `secrets::routes` holds the other end. It answers a list at once from the book. Each change
  runs as a task of its own, which awaits the secret task, logs the change and answers.
- One change runs at a time: the control has one permit, and a second change gets 429 `busy`. The
  permit goes with the ask, and the binary drops it after the line of the change. So a route that
  gave up at its wait of 20 seconds lets no second change in beside the first.
- The reader of a body is a visitor of a map alone (review SR-P-001). An array is refused, as is a
  second `value`, another member, a value that is not a string, and trailing input. Each refusal
  is one fixed 400 `unreadable-body`. The value goes into a `Secret` at the first copy that this
  code makes. The fuzz target `secret_body` holds the reader to a second reader that keeps each
  member.
- The wipe holds for the buffers of `Secret` alone. Decision 608 leaves these copies unwiped:
  - the buffer that the guard of the body grows, and the `Bytes` of the body
  - the buffers of `hyper`
  - the scratch of `serde_json` for a string with escapes
  - the text of an error of `serde_json`, which the route drops unread
- The answers: 200 with `reload` and, for `failed`, `reason`. 413 `secret-too-long`, 422
  `invalid-secret` and `secret-refused`. 503 `secret-unwritten` for a failure before the commit,
  for a stop, and for a change that the channel did not take: after the stop of `secrets::routes`
  while the API still serves, or with the channel full for the whole wait (reviews SR-C-001 and
  SR-K-002). 503 `secret-uncertain` for a failed sync, an unknown result, and a change that the
  channel took with no result: the wait passed, or the reply was dropped (review SR-K-001).
- `secrets::routes` watches the reply of a change while the change runs. A caller that goes away
  gets a `debug` line, and the change goes on (review SR-K-003).
  A retry writes the value of the retry, also over a change of another admin in between.
- The guard refuses an admin row with one sentence for every such row, and each handler checks its
  caller again, with the forgery token of a session (review SR-P-010). The rows take no socket
  until task 9. A `DELETE` keeps a limit of 16 KiB, so the guard reads and drops its body.
- The line of a change is the binary's, so it is written also where the client went away. It names
  the secret, the account and the result, never the value. The stop of the start stops
  `secrets::routes` first: it answers what waits, `Stopping` for a change, and joins each change
  that it took, and then the secret task stops (review SR-P-002).

**As built (task 9, after the plan pass of decision 760 and the review of decision 763).** Three
commits, 9a to 9c.

- 9a, `api::guard` and `api::node_secrets`. The three rows take the socket. The guard admits the
  kernel's word on a row of an admin that takes it, and a test holds the table to exactly `PUT`
  and `DELETE /api/node/secrets/{name}`. Each handler checks again on its own: the kernel's word
  counts on the socket's door alone, where no credential arrived, and then the actor is `uid:N`.
  It is not an admin: `changer` takes it for these two routes, and no `Caller` of the role of an
  admin is made. A token or a session that arrived decides, the forgery token of a session
  included, also in a second `Cookie` header. The tests hold the guard and the handlers apart,
  with a check of each taken out once (review SK-P-003).
- 9b, `tadoru/src/socket/held.rs` and `tadoru secret list`. `Held` keeps one connection for the
  whole command, with the uid and the pid that the kernel names for its peer. The command sends
  nothing to a peer whose user is not the owner of the state root, or that does not hold the lock
  of the state root: `fcntl(F_GETLK)` for a write lock over the whole of `owner.sqlite`, opened to
  read alone through the descriptor of the state root, names the holder (reviews SK-P-002 and
  SK-A-001). So a server of another state root on the same runtime directory gets nothing. Every
  request after goes over that connection, so a listener that takes the name later gets nothing.
  The answer goes into one wiped buffer of its largest size, and `cli/secret/reply.rs` reads it in
  place, for closed words alone: the reload, the names and the words of the list, and the `type`
  of a problem. An answer with a backslash is refused whole, so `serde_json` copies no escaped
  string into its scratch. The parser sees only `&RawValue` fields, each closed word is matched by
  hand, and the error of the parser is dropped unread, so no error repeats a byte of the answer
  (review SK-Y-001). The `detail` of a problem is never read, and an answer that does not read is
  never printed (reviews SK-P-001, SK-X-001 and SK-X-002). With the server stopped, `list`
  refuses.
- 9c, `tadoru secret set` and `clear` over the socket. The lock and the owner choose the path
  (review SS-P-007). The user who owns the state root takes the lock, and asks the socket only
  where it is held. Another user, such as root, takes no lock and asks the socket; nobody there,
  or a free lock, is the refusal of the owner, so root never sends a value beside a stopped
  server either (review SK-A-002). A held lock with nobody on the socket says what was seen:
  another command, a server that starts or stops, or another runtime directory (review SK-P-004).
  This replaces the refusal of a running server of task 10. Once the command asked the socket, it
  never goes to the files.
- 9c, the value. `set` reads the list first, so a refusal, or a server that knows no such name,
  comes before the value is asked. The body is written by hand into one wiped buffer of its
  largest size, with the JSON escapes of `"`, `\` and each control byte, and goes to `hyper` as a
  `Buf` that is wiped at its drop. On an error or at the end of the time, the task of the
  connection is ended and awaited, so no copy of the body that the command owns outlives the
  answer. The copies inside `hyper` stay unwiped (decision 608).
- 9c, the words. A request that `hyper` gave back, or that never found room, says `nothing
  changed`. So does a connection that the other end closed while the value was asked: a poll of a
  second descriptor of the socket sees `POLLHUP` before the request goes, as `hyper` may not have
  read the close yet (review SK-A-004). A
  request that may have left with no whole answer, or an answer that does not read, says that the
  result is not known, and that the list cannot say which value is in place (review SK-P-005). A
  refusal of the list ahead of a change says `nothing changed` too (review SK-A-003). A 401 names
  the users that the socket takes and an older server, with the command that ran (review
  SK-P-007). A reload that failed ends with 1.

**As built (task 10, after the plan pass of decision 695).** `tadoru/src/cli/secret.rs`.

- Task 9 was not there, so task 10 brings the command group, `set` and `clear`, and the reader of
  the value. Until task 9, a running server makes the command refuse, with `PUT` or `DELETE` of
  the route of the secret.
- The command opens the state root once, following a link at its path as the server does, and
  uses that descriptor for every step after (review SS-P-001). The user of the command must own
  it, root included: a file of another user is unreadable at the next start. The lock is
  `Owner::take_existing`, which makes no file. A state root with no `owner.sqlite` is refused,
  because a start makes it, also a start that fails. The command then proves that the connection of
  the lock is a descriptor of the lock file of that directory: by its device and inode, it lists
  the descriptors of that file before and after the lock (`state::descriptors_of`), and one must be
  new. A descriptor that the process held before, such as one inherited on standard input, is no
  proof (review SS-X-001). The mark of a restore is looked up relative to the descriptor, and
  `Files::at` walks the secrets from it.
- A held lock is matched on its type. Only then the socket is asked, to choose the words: a running
  server, another command, or a probe that failed (review SS-P-007).
- The value is read with `read(2)` straight into one wiped buffer of 1027 bytes, with no buffered
  reader. A pipe is read to its end, a terminal to its first line break, and one final `\n` or
  `\r\n` is removed. The rule of `NodeSecret::check` holds the rest. The read of a terminal polls
  every 50 ms, so a cancel or a suspend stops it, and what it read is wiped.
- On a terminal, the handlers of SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP come first. Then
  the echo goes off at once, what was typed before is dropped, and the echo is checked. Only then
  the prompt shows, unbuffered (reviews SS-P-002 and SS-P-003). A cancel puts the mode back,
  releases the lock and exits with 130. A suspend drops the receiver of the read, with a value that
  a read that was done sent to it, stops the read and wipes what it read, puts the mode back and
  stops the process (review SS-Y-001). It then waits for a resume that comes after this suspend: a
  resume that came before is drained first (review SS-Y-002). On resume, it turns the echo off,
  asks again and reads anew, so only what is typed after the resume is the value (review
  SS-X-002). The mode goes back the same way, with what is typed and not read dropped, so the rest
  of a line that was too long does not reach the shell. A put-back that fails is said on every
  path, and before the stop of a suspend (review SS-X-003). SIGKILL, and a SIGSTOP of another
  process, leave the echo off.
- The tests of the terminal run the reader in a child process, so its handlers of the signals do
  not stay in the binary of the tests (review SS-A-003).
- A directory at the name of a secret is refused with its own words, and left (review SS-P-006).
- The command claims the lock before it asks, so a start while it asks is refused. No record of the
  change is kept beside the file and the line that the command prints (decision 695, Q8).

### A certificate that the server makes (decisions 326 and 330)

`tls_self_signed = true` in `node.toml` is a fourth source. The check refuses it beside another
source.

**The certificate.** A key of ECDSA P-256 and a certificate that signs itself, made by the writer of
`acme::der` with `ring` (decision 347). That writer already makes the certificate of the challenge
of TLS-ALPN-01. It is made wider for IP names in `subjectAltName` and for a key that it is given. So
`08-encrypted-transports/06-acme.md` keeps its rejection of `rcgen` at run time, and `rcgen` stays a
dependency of the tests alone (review A343-002).

- Its `subjectAltName` holds `tls_server_name` where it is set, each IP address of the encrypted
  listeners and of the doors of the console and the API, and `localhost`. The names are lowercase,
  without duplicates and sorted, and each address is in its canonical form, so the set of names has
  one spelling.
- It is valid for 397 days, the most that a browser takes for a certificate of a public authority.

**The first certificate (decision 330).** Take a revision that turns the source on. Its preflight
makes the first certificate at once, before the commit. So the listeners have it at their start.
Where something holds the store at the commit, such as a backup, no certificate serves until the
renewal task can take it (as built, ADR-370).

- It is made even while the clock gate does not trust the clock (ADR-053). A Raspberry Pi with no
  clock of its own starts that way. Its `notBefore` is then the clock floor, the earliest time that
  the gate accepts. So a client with a true clock does not find it from the future.
- Once the gate trusts the clock, the server makes it again, with dates from the true clock.
- A revision whose set of names differs from the set of the certificate makes a new one in its
  preflight too. So a change of names serves at once, not at the next hourly check.

**The store: one generation at a time.** As ACME stores its certificates (`pki/acme/`):

- `pki/self-signed/<serial>/key.pem` and `chain.pem`, each mode 0600, in a directory of mode 0700.
- `pki/self-signed/current`, which names the directory that serves on its first line, and the one
  before it on a second line, so a start knows which two to keep (review SS-P-009).
- A new generation writes its directory, syncs both files and the directory, then writes `current`
  to a temporary name, renames it into place, and syncs `pki/self-signed/`. The rename of `current`
  is the commit.
- A preflight writes only the directory of its generation. The commit of its revision renames
  `current`. A revision that a later check refuses drops its generation. The drop does no work on
  the tree, so it waits for no backup, and the directory goes at the next run of the renewal task,
  at the prune of the next commit, or at the next start. After a crash the next start removes it.
  So its fingerprint never serves (review A343-012 and SS-P-001; as built, ADR-370).
- `current` is written under the lock of the certificate slots of the listeners, with the guard of
  the revision and the source generation, as the `current` of ACME is. So a stale renewal cannot
  rename `current` after a newer one.
- The certificate that serves is always the one that the durable `current` names. The server never
  serves a generation from memory alone. A rename of `current` that fails, or a sync after it that
  fails, puts the old pointer back, and the certificate part of the commit fails. The revision is
  in force already, because its generation of the configuration became active before its commit:
  the old pair keeps serving, the health names the failure, and the renewal task commits the same
  generation later, under the same checks of its stamp and of the source generation. Where the old
  pointer cannot be put back either, the store is unresolved: the old pair keeps serving, and each
  revision that needs a new generation is refused at its preflight until the store works (as
  built, ADR-370). Each later
  call of the store puts the old pointer back first, and does nothing else until that works. Until
  a sync of `current` works, the store removes no generation that a pointer which a crash could
  leave names (reviews SS-P-002, SS-P-004 and SS-X-004).
- The store keeps exactly two generations: the one that `current` names and the one before it. A
  start removes every other directory, such as one that a crash left before its commit.
- A start reads `current`, and checks that its key matches its certificate. A pair that does not
  read, or does not match, stops the start, as a bad key file does
  (`08-encrypted-transports/01-dot.md`). A start with no `current` finds no generation that serves.
  It removes the other directories, and makes a new certificate (review A343-015).
- A stopped process can leave a rename of `current` that no sync made durable. So a start syncs
  the store before it trusts `current` and before it removes anything, and a sync that fails stops
  the start with every directory kept (review SS-X-003).
- Each change of the tree holds the `flock` of `pki/self-signed/lock` exclusive. A backup holds it
  shared from its listing of the store to its last read. It opens `pki/` once and reads through
  descriptors, holds each directory and file of the store open from the listing to the end, and
  refuses where a name no longer names what the listing opened, so the archive holds `current`
  and each generation that it names at one moment. No archive carries `lock`. Beside a running server, a backup refuses a
  store with no `lock` (task 16a, reviews SS-P-003, BL-P and BL-X). A change waits for a backup,
  and checks after its hold that the name still names the file that it locked.
- Task 18 takes the flock before the publishing mutex of `config::Live` and the slots of the
  listeners, for the write of a preflight, the commit and the drop of a candidate, then does the
  checks of the stamp and of the source generation under them. Where a step cannot take the flock
  first, a bounded wait fails it. So no wait for a backup happens under them (reviews BL-P-003 and
  BL-A-001). As built (ADR-370): the bind half of the preflight waits for the flock within one
  deadline of 30 seconds for the open of the store and its write together, and the renewal task
  within one of its own at each run, under no lock of the listeners, and a wait past it is "the
  store is busy". The commit of a revision only tries it. A try that fails leaves the generation
  waiting in the slots, and the renewal task commits it, with the flock first and the slots after,
  every minute until it can. After a change of names, the old names then serve for that time.
  Whatever path commits, the slots serve the generation that the durable `current` names, so a
  preflight that kept an older one never rolls back a renewal (review SR-P-001). The task writes
  `current` under the slots alone, never under the publishing mutex, so a disk that stalls in
  that write delays the commit of a revision until the write ends, and nothing serves a
  certificate that `current` does not name meanwhile (decision 823).
- `<serial>` is the serial number of the certificate, in hexadecimal.
  `manual/troubleshooting.md` gives the way out: remove `pki/self-signed/`, and start again. The
  server then makes a new certificate, with a new fingerprint.

**Renewal keeps the key.** The server makes a new certificate 30 days before the end of the old one.
It also makes one where the set of names of the revision differs from the set of the certificate.
And it makes one where the clock becomes trusted after a first certificate from the clock floor. The
new certificate keeps the key of the old one.

- So a pin of the public key (SPKI), which a client of DoT or DoH can hold, survives a renewal.
- A pin of the certificate, and the exception that a browser keeps, do not survive. The operator
  checks the fingerprint again after each renewal, about once a year, and after a change of names.
  The log line of each new certificate says so, and gives both fingerprints.
- The check of the end runs at each start and every hour. A renewal comes only where its new end
  is later than the old one. While the clock gate does not trust the clock, the dates of a new
  certificate are those of the floor, so a certificate from the floor near its end stays, and the
  health says why, as `renewal_failing`, or `expired` once it ended (as built, review SR-P-004).
- A certificate from the floor carries `dates from the clock floor` as an organizational unit of
  its subject, so a restart and an upgrade, whose floor differs, still know it (as built, review
  SR-P-003).
- A renewal that fails, such as a state root that cannot be written, leaves the old certificate
  serving, with a warning, and tries again at the next hour.

**The fingerprints.** SHA-256 over the leaf, and SHA-256 over its public key, are in the full health
and in `tadoru health`. The manual tells the operator to compare the first with what the browser
shows at the first visit, and after each renewal.

**What it does not do.** A browser that accepts the certificate makes no client of DoT or DoH trust
it. Each client needs the certificate or the pin of its key set by hand. The manual says so.

**Why the refusal goes.** ADR-088 rejected a certificate that the server makes, as an option, and
its point 3 lists the sources of a certificate: the files of ADR-059 and ACME. So did
`10-web-console/01-console-listener.md`: a browser warns at each visit, and an operator who accepts
the warning once accepts it for an attacker too. Three things change that trade:

- It is off by default, and an operator turns it on for a node that has no other way.
- The certificate changes only at a renewal, a change of names, or the first trusted clock. The
  server announces each with its new fingerprint. A change at any other time is the sign of an
  attack.
- The fingerprint reaches the operator over the socket, which no attacker on the network can touch.

ADR-344 records it. It amends point 3 of ADR-088, and supersedes its rejected option and the line of
`01-console-listener.md`. ACME keeps its rule of no placeholder
(`08-encrypted-transports/06-acme.md`): `tls_self_signed` is a source of its own, not a stand-in
while an order waits.

### HTTP/3 for the console (decision 326)

`console_http3` in `node.toml`, `false` by default. With `true`, each address of `console_listen`
also answers HTTP/3 on its UDP port. `api_listen` takes no HTTP/3: its clients are scripts and the
command line, which gain nothing from it.

**Where it lives.** The `api` crate gains `quinn`, `h3` and the glue of `http3-quic` (ADR-367),
which the DoH3 listener of `server` runs on too. That fits ADR-088, which puts the doors of the API
in `api`. An adapter, `api/src/http3.rs`, turns each request stream of `h3` into an `http::Request`
with a body that streams, calls the router, and writes the response back.

- Before the router, the adapter puts the address of the QUIC peer into the request, where a TCP
  door puts its peer today. It inserts no peer credential, as point 6 of ADR-088 says for a TCP door
  (review A343-014). So the remote layer of today (`api/src/guard.rs`) runs before the role guard,
  as on TCP: it reads the trust of the peer and the header of a proxy.

- The same router serves both, and a request over HTTP/3 meets the same layers. They are the
  session, the forgery token of a write, and the rate limits of a login. They are also the limit of
  the body of each route, and the policy of the console files, its CSP included.
- A stream that the client resets drops its request, as a TCP connection that closes does. A write
  that a handler sent to a task of the binary still finishes there.

**The adapter as built (task 19).** The codes are those of ADR-367 point 8.

- The setup of HTTP/3 has the 10 seconds of a handshake. Past them, the connection closes with
  `H3_EXCESSIVE_LOAD`. A head has 30 seconds from its accept, as on the TCP doors. A late head
  drops its stream, which the glue resets with `H3_REQUEST_REJECTED`, and the router never sees it.
- A head is malformed where its `Content-Length` is not one field of 1 to 19 digits, or where it
  holds a field of a connection: `connection`, `keep-alive`, `proxy-connection`,
  `transfer-encoding`, `upgrade`, or a `te` other than `trailers` (RFC 9114 sections 4.1.2 and 4.2).
  It resets with `H3_MESSAGE_ERROR` before the router. So `guard::body` reads the same length that
  the adapter holds the body to.
- A head is malformed too where its pseudo-header fields hold one twice, one after a regular field,
  `:status`, or one that RFC 9114 does not define (section 4.3). `h3` 0.0.8 folds them before its
  caller sees them, so the glue reads the names of the field section of the first HEADERS frame
  before `h3` does (`http3_quic::head`, ADR-369), with the Huffman code of RFC 7541 for a literal
  name. The fuzz target `head_read` holds it. The DoH3 listener refuses such a head too. It
  knows no dynamic table, as the server offers none, and leaves a section that it cannot read to
  `h3`, which refuses it.
- A body longer than its `Content-Length`, or one that ends short of it, resets with
  `H3_MESSAGE_ERROR`. The 400 that the guard of the body makes of it never goes out, because the
  adapter reads the fate of the body before the head of an answer. The end of the data comes from
  the `DataReader` of the glue (ADR-367 point 9).
- A stop of the answer, or a connection that closes, drops the router at once. So does a reset of
  the body by the client, while the router reads the body or once the body dropped. After a reset
  or a stop, the stream resets with `H3_REQUEST_CANCELLED`. A router that keeps an unread body and
  waits on other work does not see the reset until it reads or drops the body. No route of the API
  does: `guard::body` reads each body whole, and a route with no body drops it.
- A body that the router leaves unread, such as one past its limit, stops after the whole answer,
  with `H3_NO_ERROR` (RFC 9114 section 4.1). The body gives its receive half back when it drops,
  so the glue does not stop it with `H3_REQUEST_CANCELLED` before a 413 goes out. Until then the
  adapter reads that half and drops what it reads, as h2 does, so a reset shows at once. A reset
  with `H3_NO_ERROR` is a client that stops a body that the answer does not need, and cancels
  nothing.
- A request keeps its stream until the client has the whole answer, which the stop of the send
  half says, or the 30 seconds of a write. `h3` ends a request when its stream drops, and after a
  GOAWAY of the client the connection closes once every request ended, so the close cuts no
  answer on its way. The DoH3 listener of `server` keeps its streams the same way.
- Each request has its own `logs::Watch`. Past the deadline of a delivery, its bytes go back at once
  and its stream resets with `H3_REQUEST_CANCELLED`. The head, each part and the end of an answer
  each have 30 seconds, then the same reset. The streams of a connection share its credit
  (MAX_DATA), so a peer that holds it back stalls all of them, but each stream still resets at its
  own deadline.
- An answer loses the fields of a connection.
- A peer in the IPv4-mapped form is closed with `H3_NO_ERROR` before the setup, and counts in
  `dns_api_forged_peers_total` of its door, as on TCP. A request that finds its connection at
  another address closes the connection: migration is off, so this fails closed. No test moves a
  path, because quinn drops the packets of a new one.
- An answer that `h3` writes itself before the head resolved, such as 431, ends with FIN only once
  it went out whole. A deadline that cuts it resets it with `H3_REQUEST_REJECTED` (the glue).

**The client of a request.**

- The address of a client is the address of the QUIC connection, which its handshake proved, in its
  canonical form.
- The server turns migration off, so the address of a connection stays the address that the
  handshake proved. A rebuild of the configuration at a new certificate keeps it off, which is where
  it came back on before in `server/src/quic.rs` (RM-002). A test holds it after a reload.
- A connection from a peer in `api_trust` is a proxy, as over TCP (ADR-089). Its request names its
  client in `api_client_header`. Such a peer that names no single client gets 400 with the type
  `proxy-header`. A TCP door answers it the same way (`api/src/guard.rs`). So a proxy set up wrong
  shows at once, and the failed logins of its users never count as its own address.
- A header from any other peer is not read.

**`Alt-Svc`.** A response over HTTP/1.1 or HTTP/2 carries `Alt-Svc: h3=":<port>"; ma=86400` only
where both of these hold:

- the UDP door of that address serves now, after the commit of its revision
- the peer of the request is not in `api_trust`, because a browser behind a proxy reaches another
  port, which only the proxy knows

An operator behind a proxy sets `Alt-Svc` at the proxy. The manual says so.

**The UDP port of a door is its own.** A browser keeps an `Alt-Svc` for a day. Take a later revision
that gives the UDP address and port of a door to a DNS listener. A browser then sends its requests
of the console there, and the DoH3 listener takes the handshake with the same certificate. So
`Node::validate` refuses an address and port of `console_listen` that `listen`, `quic_listen` or
`http3_listen` also holds. It does so whatever `console_http3` says, as it refuses two TCP doors on
one port today.

A `node.toml` that holds such a pair loads today. After the upgrade it stops loading, at a start and
at the next revision. The refusal names both lists, and `manual/troubleshooting.md` gives its row
with the upgrade that causes it (review A343-013).

**The bounds.** The values of the DoH3 listener of `server/src/quic.rs` and of the TCP doors of the
console (`10-web-console/01-console-listener.md`):

| Bound                                         | Value                                                              |
| --------------------------------------------- | ------------------------------------------------------------------ |
| Connections of HTTP/3, on all doors           | 256. A handshake past it gets a refusal of the connection. A connection holds its place from its admission until quinn drops it, three probe timeouts after its close, and until each of its requests ended, so a closed connection, a failed handshake and a door that stopped still count |
| Connections of one peer                       | 16, as the TCP doors. A proven address takes its seat before the handshake, and an unproven one after it. Past it, the attempt is refused. A seat stays taken until quinn drops the connection, also for a handshake that failed after the client proved its address with a Retry |
| Handshakes at once                            | The Retry threshold, 64. It counts the handshakes in flight, and the attempts from an unproven address that took no seat yet, until they take one or quinn drops them. An unproven attempt reserves its count under the lock of the count, so doors that admit at once cannot pass it together. Past it, every new client of an unproven address gets a Retry first. The 256 places bound the handshakes |
| Streams of a request on one connection        | 100                                                                |
| Requests of HTTP/3 that run at once, in all   | 1024, and 64 of one peer, where a peer of `api_trust` has no cap of its own. A request takes its place after the take of its stream. A stream past it gets `H3_REQUEST_REJECTED` |
| Receive window of a stream, of a connection   | 64 KiB, 256 KiB, so 256 connections hold at most 64 MiB, as the TCP doors. What the glue gathers, and the trailers that `h3` keeps, take a budget of 256 KiB more per connection, and a frame of up to 17 KiB in the call that decodes it (ADR-367), so about 132 MiB in all |
| Decoded header section of a request           | 16 KiB                                                             |
| Unidirectional streams that the peer opens    | 8, as `server::quic`: the control and QPACK streams, and room for the reserved types of RFC 9114 section 6.2.3 |
| Send window of a connection                   | quinn holds up to 10 MB of answers not yet acknowledged by default, outside the budgets above. Task 20 sets it to 256 KiB, as the receive window of a connection, so 256 connections hold at most 64 MiB more |
| Idle timeout                                  | 30 seconds of QUIC. Apart from it, the HTTP/3 loop ends a connection after 30 seconds with no request in flight |
| Datagrams, backlog, incoming buffers          | No datagrams. A backlog of 256 attempts, and incoming buffers of 64 KiB per attempt and 4 MiB per door |
| The GOAWAY and the drain                      | The write of the GOAWAY is bounded at 1 second, and the drain at 10 seconds, as the TCP doors. At the stop of a door, the door and its connections share one deadline, 10 seconds after the stop, which also ends a setup and a drain that began before the stop. The door aborts what is left 250 ms after it. The port is free about 11 and a quarter seconds after the stop |
| Memory in all                                 | About 192 MiB of buffer bounds (the three windows and the glue budget above), plus about 130 to 260 MiB of state that passes and is estimated: decoded heads, TLS, and the state of streams and tasks. Add 4 MiB of incoming buffers per door |

- TLS 1.3 alone, which QUIC always is, so ADR-100 holds, with the certificate of the node.
- Tickets come from a ticketer of the UDP doors, apart from DoQ and DoH3, with no store of sessions
  (decision 348, review A343-005). It is built with each configuration, as `api::tls::server_config`
  builds one for the TCP doors (ADR-100, ADR-175 point 7). The bounded keys of ADR-305 point 9
  (`server::tickets::Tickets`) do not reach the UDP doors, as they do not reach the TCP doors.
  Bounded keys for the doors need `Tickets` to move first to a crate that `api` can use.
- No 0-RTT. A request in 0-RTT data can be replayed (RFC 9001 section 4.6), and a write of the API
  must not run twice. With `max_early_data_size` at 0, a resumed client sends no early data that the
  server reads, and its first request waits for the handshake.
- A new certificate rebuilds the QUIC configuration of each door, and the endpoint takes it for the
  next handshake, as the DoH3 listener does.
- At a stop, each endpoint closes with `H3_NO_ERROR`, after the drain bound of the TCP doors.
- As built (task 20): the GOAWAY names the first request that the loop did not take, so a client knows which
  of its requests to send again. A request takes its place after the take of its stream. At its stop, a door
  waits up to 1 second for its endpoint to go idle, then moves the endpoint to a spare loopback socket twice,
  because quinn 0.11 keeps the old socket after a rebind until a packet comes on the new one, so the port is
  free about 11 and a quarter seconds after the stop. The doors share one set of places. A door stays in that
  set until its stop ends, so the stop of the process closes a door that still drains.
- As built (task 20a): the doors share one set of places, and each place, seat and count of an unproven
  attempt returns only once quinn dropped its connection, its task ended and each of its requests dropped.
  Each request task holds the places of its connection in its last field, so they drop after everything the
  request owns of the connection. quinn 0.11 says nowhere that a connection drained, so the endpoint of each
  door runs on a runtime of our own (`api::quic::tracking`), and the door accepts an attempt through it. This
  relies on quinn spawning the driver of a connection inside `Incoming::accept`, which quinn 0.11 does: the
  runtime lends the places to that spawn, and the driver holds them until it ends with the drain. The test
  `a_place_returns_once_quinn_dropped_the_connection` pins this reliance. Where an accept ever starts a driver
  that took no places, the doors latch: they close it, refuse every later attempt before its accept with the
  reason `untracked`, and log one `ERROR` line, which `manual/troubleshooting.md` explains. The gauge
  `dns_api_quic_connections_held` shows the places taken. At its stop, a door gives each connection the
  deadline of its stop, each setup and drain ends by it, and each connection whose handshake ended closes with
  `H3_NO_ERROR`, also where its task is aborted. A handshake that the stop cuts can still close with code 0.

**Its life.** `console_http3` applies with its revision.

- The preflight binds the UDP socket of each address of `console_listen`.
- The commit serves the endpoint, and only then does `Alt-Svc` name it.
- A revision that turns it off closes the endpoint, and `Alt-Svc` stops with it.

### The routes and settings of this feature

| Method and path                         | Role                                 | What changes                                         | Console page                         |
| --------------------------------------- | ------------------------------------ | ---------------------------------------------------- | ------------------------------------ |
| `GET /api/node/secrets`                 | `operator`, `admin`, the socket      | New: which secrets of the node are set and readable  | This node, Encryption tab            |
| `PUT /api/node/secrets/{name}`          | `admin`, the socket                  | New: write a secret, tried first, with the result of the reload | This node, Encryption tab |
| `DELETE /api/node/secrets/{name}`       | `admin`, the socket                  | New: clear a secret, with the result of the reload   | This node, Encryption tab            |
| `GET`, `PATCH /api/node`, schema        | As today                             | `console_http3`, `http_help_page`, `tls_pkcs12_file`, `tls_self_signed`. `http_listen` beside `acme_http_listen`. The wider check of `tls_server_name`, and the refusal of a UDP port of a door that a DNS listener holds | This node, Encryption, Listening, and Disk and API tabs |
| `GET /api/health` (full)                | As today                             | The two fingerprints of a certificate that the server made, and the state of a secret | This node |

Each new setting applies with its revision.

### What an operator sees

- A renewed certificate that serves within about a minute.
- A help page at the address of DoH, in a browser.
- Port 80 that serves both the proxy of DoH and the challenge of ACME.
- A PKCS #12 file that serves, with a password that the console sets, tries and never shows.
- A certificate of the server's own from the first start, with its fingerprints, renewed with the
  same key.
- A console that a browser reaches over HTTP/3, where no proxy stands in front.
- A backup that needs its passphrase once a secret of the node or a self-signed certificate exists.
- The new refusals in `manual/troubleshooting.md`, in the task of each:
  - of a PKCS #12 file: BER, no MAC, a wrong password, a scheme outside the set, a key under RC2, a
    bound passed, no key or two keys, a chain that does not order, and an unreadable secret
  - of a secret: too long, a bad value, refused by the file, not written, and not certain
  - of a start: a password that does not open the file, and a self-signed pair that does not match
  - of a listener: two sources of a certificate, an `http_path` under the challenge path, and a UDP
    port of a door that a DNS listener holds

### Failure and crash points

1. A PKCS #12 file that the password does not open: the revision is refused where it names the file.
   A new value that the file refuses gets 422 and lands nowhere. A change of the file between the
   try and the publish answers `reload: failed`. A later change that the value of now does not open
   leaves the old certificate serving.
2. A start with a password that does not open the file, after a restore or a change by hand: the
   start stops. `tadoru secret set` with the server stopped fixes it.
3. A write of a secret that stops before its rename: the value of before stands. After its rename:
   the new value stands and reloads, and the answer says whether its sync is certain.
4. A crash after a secret was written and before the reload: the next start reads it.
5. A crash in the middle of a new self-signed generation: `current` still names the old one, and the
   start removes the new directory.
6. A revision whose preflight read old certificate files: its commit sees the new metadata, and the
   watch reloads at its next period.
7. A file system that does not move the time of a change: the hourly read still finds it.
8. A QUIC flood on the doors of the console: the Retry, the bounds of connections, of each peer and
   of requests hold, and the TCP doors keep serving.

### The ADRs this feature needs

Task 2 writes three, after ADR-342 of feature 06:

- **ADR-343.** "A certificate can come from a PKCS #12 file that a reader of our own opens, and a
  node keeps its own secrets in files of mode 0600 that a route and the socket write". It extends
  ADR-059 and ADR-012 rule 5, and amends point 3 of ADR-025 for the three routes of a secret. A PKCS
  #12 file is a third source of the certificate of the node, so it amends point 3 of ADR-088 too. It
  said that `x509-cert`, which `pkcs12` uses, joins the readers of X.509 that the binary holds, for
  the names. ADR-361 supersedes that part: the reader reads the names in place with `der`, and
  `config` takes no `x509-cert`. The readers of X.509 stay `x509-parser` for the dates, as ADR-061
  says, `webpki`, and the reader of `acme::der`. Its points
  are the third source, the checks of a key file, and the rules and bounds of the reader. It names
  the crates of RustCrypto with their versions, why it takes no pre-release, and what a change of a
  crate takes. It gives the hand-off to the judge of `certificates.rs`, so ADR-061 stands. It also
  gives the directory `secrets/node/`, the order of a write, the try before it, and the generation
  of each name. Its last points are the routes, the grant to the socket, the command with the server
  stopped, and that no route returns a value.
- **ADR-344.** "A node can make a certificate of its own, from its first start, kept, renewed with
  its key, with its fingerprints over the socket". It amends point 3 of ADR-088, and supersedes the
  reason of the rejected option of ADR-088 and of the line of
  `10-web-console/01-console-listener.md`. The writer of `acme::der` makes the certificate (decision
  347). Its points are that it is opt-in, and the first certificate from the clock floor. They are
  also its store, its names, its renewal with the same key, and its fingerprints. ACME keeps no
  placeholder.
- **ADR-345.** "The doors of the console can answer over HTTP/3". It extends ADR-088, ADR-100,
  ADR-175 and ADR-305, with the ticketer of the UDP doors (decision 348). Its points are
  `console_listen` alone, the same router, no 0-RTT and no migration. It also gives the client of a
  proxy with ADR-089 whole, and `Alt-Svc` only for a direct peer and a door that serves. Its last
  points are the UDP port of a door kept from the DNS listeners, and the bounds.

Two came later, with tasks 18a and 19:

- **ADR-367.** The listeners of HTTP/3 run `h3` on the glue of `http3-quic`, with bounds on what
  `h3` holds. It amends ADR-345 point 2.
- **ADR-369.** The glue reads the names of the head of a request, to refuse a malformed head. It
  amends ADR-367 point 2.

The rest needs no ADR. The name, the watch, the help page and the shared port are settings and rules
of a listener.

### Decisions

1. 324 (the maintainer): `tls_server_name` names the certificate that the server makes and the help
   page. A new zone keeps no default name server.
2. 325 and 329 (the maintainer): a reader of PKCS #12 of our own, over the parts of RustCrypto, with
   its rules, its bounds, two fuzz targets and a test for each rule. Decision 329 replaces the part
   of 325 that named a crate of PKCS #12.
3. 326 (the maintainer): Q2 to Q4 and Q6 to Q8 take pick A, with the fixes of the plan pass.
4. 330 (the maintainer): the first self-signed certificate is made at once in the preflight, from
   the clock floor while the clock gate does not trust the clock. The server makes it again once the
   clock is trusted. A preflight makes it again where the names change.
5. 331 (Zeus): a write that commits and whose reload then fails answers 200 with `reload: failed`
   and the reason. The old certificate keeps serving, and the health names the failure.
6. Zeus, for WS-A-003: the reader does the work of the container alone, and hands the chain and the
   key to the judge of `certificates.rs`. The chain is ordered by the names, with no check of a
   signature. ADR-061 stands whole.
7. 347 (Zeus, after the review of the ADRs): the writer of `acme::der`, made wider for IP names and
   a given key, makes the certificate of the node. `rcgen` stays a dependency of the tests alone.
8. 348 (Zeus, after the review of the ADRs): the HTTP/3 doors take tickets from a ticketer of their
   own, built with each configuration, with no store of sessions. The bounded keys of `server` do
   not reach them, as they do not reach the TCP doors.

## Tasks

Each task that adds a route or a field writes `manual/api.md` again:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. A task that adds a setting gives it a
rule in `Node::RULES` and a row in `manual/configuration.md`. It also writes fresh seeds of the fuzz
targets `setting_write` (`config`) and `settings_body` (`api`). A setting lands with its whole
behavior, and a helper lands dormant until the task that turns it on. Each task is one commit of
about 400 changed lines of code and docs, with its tests on top. The estimate of each is in
brackets.

- [x] 1. Docs: this feature file, with the row of phase 11 in `docs/README.md`. [docs]
- [x] 2. Docs: ADR-343, ADR-344 and ADR-345 in `docs/00-project/02-decisions.md`, the rows of
      `secrets/node/` and `pki/self-signed/` in `docs/00-project/05-storage-layout.md`, and the line
      of `10-web-console/01-console-listener.md` that ADR-344 supersedes. [about 350]
- [x] 3a. `tadoru`: the stamp of a certificate file, and what a read of the two files saw, from the
      descriptors that it opened, dormant until task 3b. Tests: a `chmod` moves the stamp, and a
      read notes the file that it opened while its link moves. [about 100]
- [x] 3b. `tadoru`: the watch of the metadata of the certificate files, `observed` apart from
      `published`, `pending`, and the check after the commit of a revision.
      `manual/encrypted-dns.md`, `manual/configuration.md` and `manual/troubleshooting.md`. Tests:
      - a new file at the path serves within one period
      - a link moved to a new target is seen, and a move during the read is the file that the read
        took
      - a key and a certificate replaced one after the other: one warning, and the pair serves at
        the next period
      - a revision whose preflight read old files: the new files serve at the next period
      - a revision that names other files serves what its preflight read from them
      - a file with the same content builds nothing
      - the task reads the content once an hour [about 350]
- [x] 4. `server`, `config` and `tadoru`: the help page, its place before the check of `Accept`, its
      choice of `Accept`, one page for each listener, its headers, and `http_help_page`.
      `manual/encrypted-dns.md`. Tests:
      - a `GET` with a browser `Accept` and no `dns`: 200 and the page, with its headers
      - `text/html;q=0`, and `application/dns-message` with a higher weight: the answer of today
      - an `Accept` with no `application/dns-message` and no `text/html`: 406, as today
      - a malformed `dns`, a repeated `dns`, and `dn%73`: the DoH path
      - two listeners on two ports: each page shows its own port, and the plain listener of a proxy
        shows none
      - no `tls_server_name`: no host on the page, whatever the `Host` of the request
      - the checks of trust, path and method keep their answers
      - off: the answer of today [about 350]

      It lands in three parts (decision 561):
- [x] 4a. `pipeline`: `DnsService::admit_request`, the claims and the gate of `handle` for a request
      with no query, with `handle` on the same helper. Tests: a revoked claim drains the gate, and a
      drained gate admits nothing. [about 50]
- [x] 4b. `server`: the page and its doors, the reader with the page before the check of `Accept`,
      the admission of a page, and the second reader of the `doh_request` fuzz target, dormant
      until 4c. Tests: the tests of task 4 on the reader and over each transport, a revoked claim
      and a closed gate, and the page of a proxy door with no port and no `Alt-Svc`. [about 500]
- [x] 4c. `config`, `api` and `tadoru`: `http_help_page`, its schema, the pages of each revision,
      and the manual. Tests: the setting, its schema, and the pages of a revision. [about 120]
- [x] 5. `config`, `server` and `tadoru`: the shared mode of one address. The sender of
      `Peer::sender`, the lookup of tokens that the binary hands `server`, the trusted and the
      untrusted sender, and the reserved path. `manual/configuration.md`, `manual/encrypted-dns.md`
      and `manual/troubleshooting.md`. Tests:
      - a challenge from any address is answered, and DoH from it gets 403 before its body
      - DoH from a sender of `http_trust`, over HTTP/1.1 and HTTP/2, is answered, and it is exempt
        from the caps of a client
      - a load balancer in `proxy_protocol_from` and not in `http_trust`: its relayed client is not
        trusted
      - the 65th untrusted connection, a request past 10 seconds, and a body past 1 KiB: refused
      - a revision between each two of the three modes, on a served address, with no new bind
      - a revision that removes a proxy: its next request on its open connection gets the reset
        or the end, before its body is read, and its next connection gets 403 (decision 592)
      - an `http_path` under the challenge path: refused [about 400]

      It lands in two parts (decision 592):
- [x] 5a. `server`: the modes, the lookup of tokens and the responder on the plain listener, with
      the intake read in the accept loop, dormant until 5b. The fuzz target `plain_route`. Tests:
      the tests of task 5 on the listener, a revision between an accept and its task, stalled
      PROXY headers past 64, HTTP/1.0, a long head, a second request, a PROXY header on the
      responder alone, and the responder alone that counts no client.
- [x] 5b. `config`, `acme` and `tadoru`: the shared address, the reserved path, one listener kind
      for both lists, the table of each revision, and the removal of the socket responder of
      `acme`. The manual. Tests: the config, six moves between the modes, a removed proxy, and a
      start in the shared mode.
- [x] 6. `state` and `tadoru`: tests and docs for the backup of `secrets/node/` and
      `pki/self-signed/`, before either exists in use. `manual/backup.md`. Tests: an archive carries
      both, encrypted. A backup with no passphrase is refused once either exists. A restore puts
      them back with their modes, and only with the passphrase. [about 150]
      As built: the code of `state/src/backup.rs` already did all of it, because it takes every
      directory of `SECRET_DIRECTORIES` (`secrets`, `pki`, `cluster`), so the task adds tests and
      docs only. `crates/state/tests/node_secrets.rs` holds the four tests. No `tadoru` file changed.
- [x] 7a. `core`: the drop of `tadoru_core::Secret` that wipes its bytes, with `Zeroizing` from
      each allocation onward, `generate` too, and `Secret::from_utf8`. The closed sets of
      `node_secret.rs`: the names, the rule of a value, the words of an unreadable secret, of a
      refusal and of a reload. Tests: the bounds of a value, the names, the words, and bytes that
      are not UTF-8 [about 320]
- [x] 7b. `tadoru`: the files of `secrets/node/`, the read side. Each directory and each file is
      judged on its no-follow descriptor: the account that runs the server, mode 0700 or 0600, and
      for a file 1 to 1024 bytes and the rule of a value, read into one wiped buffer. The removal
      at a start of a temporary file that a stopped write left. Tests:
      - a file of the wrong kind, owner, mode, size or content is unreadable, not absent
      - a directory of the wrong kind, owner or mode makes every name unreadable, and is not
        repaired
      - a start removes a temporary file, never reads it as the value, and leaves a file it does
        not know [about 400]
- [x] 7c. `tadoru`: the write and the clear of `secrets/node/`, each with three results: committed,
      uncommitted and unknown, checked by device and inode through no-follow metadata. The sync of
      the whole chain of directories at each write. A missing directory is made with mode 0700 and
      judged as every directory is, and no directory is changed or removed (decision 610). Tests:
      - a write, a read and a clear, with mode 0600 and the directories 0700
      - each failure before the rename keeps the value of before; a failure of a sync after it is a
        commit with its error; a rename or a removal that took after an error is a commit, and one
        that a look cannot see is unknown
      - a retry of the same write ends in the same state, and a write after a failed attempt syncs
        the whole chain
      - a write into a directory that fails its check writes nothing and repairs nothing, also
        one with mode 0755 or 0500 that another process puts there after the mkdir
      - a failure after the mkdir leaves the directory
      - a temporary file that a failed clean-up left is removed at a start
      - each fault, from each start state, leaves the old state or the new one [about 300]
- [x] 7d. `tadoru`: the secret task. The book holds the generation of each name behind the lock
      that a publish of task 15 takes. The hook tries a value first, the reload follows every
      commit, an unknown result makes the name `unsettled`, and the stop waits for a change in
      progress. No route yet. Tests:
      - a write and a clear move the generation of their name, and a clear of a secret that is not
        set moves nothing and tries nothing
      - a refusal comes before any change on the disk, and a clear tries the empty password
      - a failure of the sync after the commit is uncertain and still reloads, and a failed reload
        keeps the committed value
      - an unknown result makes the name `unsettled` until the next change reads the disk
      - the stop waits for a write that it holds, and refuses the rest
      - a marker in a value is in no answer and no log line, the lines of blocking threads too
        [about 470]
- [x] 7e. `tadoru` and `api`: the read at the start under the owner lock, the stop of the task
      before the runtime and the owner lock, and the entry `secrets` of the health, a name and a
      word for each unreadable secret, for a caller with a credential. `manual/api.md`, regenerated,
      and `manual/troubleshooting.md`. Tests: the health with no credential, a bad credential, a
      credential and the socket, and each word of the schema [about 230]
- [x] 7f. `manual/troubleshooting.md`: a core dump of the server can hold a secret of the node, and
      an operator turns dumps off with `LimitCORE=0` in the service unit or with `ulimit -c 0`. No
      code and no ADR: the server changes nothing (decision 608).
      As built: the section "A secret of the node in a core dump" follows "A secret of the node
      that is unreadable". `packaging/tadoru.service` is not changed.
- [x] 8. `api` and `tadoru`: the three routes, the fixed parser and its problems, the result of the
      reload with its four values, `next_request` included, and the log line. `manual/api.md`,
      regenerated with the four values, and `manual/accounts.md`. Tests:
      - a value with a marker, in each bad body and in each failure of the task: the marker is in no
        answer, log line or trace
      - a value of 1025 bytes: `413`. A name outside the set: `404`. A line break: `422`
      - a `DELETE` of a secret that is not set: 200 and `reload: none`
      - an operator reads the list and cannot write. A viewer reads nothing
      - a session write with no forgery token is refused, and a `GET` needs none [about 400]

      It lands in four parts, as one stack (decisions 618 and 623):
- [x] 8a. `api`: the reader of the body of a write, a visitor of a map alone, and the fuzz target
      `secret_body` with its oracle, its seeds and its lines of CI. No route reads it yet. Tests:
      the seeds, the oracle and the replay of the regressions. [about 150]
- [x] 8b. `api`: the channel to the secret task, `SecretControl` with its one permit, the asks and
      the answers in words, and the schemas of the answers, dormant until 8c. [about 250]
- [x] 8c. `api`: the three routes, their problems and their rows of the guard, dormant until 8d:
      the binary passes no channel, so the three answer 503 `unavailable`. `manual/api.md` and
      `manual/accounts.md`. Tests: the grammar of a body apart from the redaction, the marker at
      `trace` over a real connection, the roles, the forgery token and the checks of each handler
      with no guard, and each answer of a scripted task. [about 550]
- [x] 8d. `tadoru`: the task that hands the asks of the routes to the secret task, with its stop
      and its log line with the actor, and the wiring of the start. `manual/troubleshooting.md`.
      Tests: each answer of the real task, a held write past the wait of its route, a client that
      goes away, and the stop with a held write. [about 300]
- [x] 9. `api` and `tadoru`: the grant of the socket for the three routes, and `tadoru secret set`,
      `clear` and `list` over the socket, in front of the stopped path of task 10, which keeps its
      reader of the value. `manual/cli.md`. Tests:
      - the socket writes and reads, and a bearer token or a cookie on the socket decides instead of
        the user [about 250]

      It lands in three parts (decision 762):
- [x] 9a. `api`: the grant of the socket for the three routes, with the guard and each handler
      tested apart. `manual/api.md`, regenerated, and `manual/accounts.md`. [about 100]
- [x] 9b. `tadoru`: `socket::held`, one connection to the process that holds the lock of the state
      root, and `tadoru secret list` over it. `manual/cli.md`. [about 350]
- [x] 9c. `tadoru`: `tadoru secret set` and `clear` over the socket, in front of the stopped path of
      task 10. `manual/cli.md`, `manual/troubleshooting.md` and `manual/encrypted-dns.md`.
      [about 450]
- [x] 10. `tadoru`: `tadoru secret set` and `clear` with the server stopped, under the lock of the
      state root. `manual/cli.md` and `manual/troubleshooting.md`, with the start that a password
      stops. The reader of the value comes here, before task 9 (decision 695). Tests: a write with
      the server stopped, and the refusal while it runs. A run as root over a state root of another
      user is refused, and a start after a write reads the new value. A value from standard input
      with one final line break, `\r\n`, and two lines. No echo on a terminal. [about 330]

      It lands in three parts, as one stack (decision 623):
- [x] 10a. `state` and `tadoru`: the bound state root, `Files::at`, `state::process_holds` made
      public, the command group and `tadoru secret clear`. Tests: the lock and its words, the owner
      rule, no state root and no lock file, the mark of a restore, the swaps of the state root, a
      directory at the name, and a clear with the server running and stopped [about 450]
- [x] 10b. `tadoru`: `tadoru secret set` from a pipe or a file, the reader of the value into one
      wiped buffer, and the refusal of a terminal until 10c. Tests: the rule of the final line
      break, the bound of the buffer, the property of fragments, a start that reads the value, and
      the marker in no text [about 200]
- [x] 10c. `tadoru`: the terminal: the echo off before the prompt, the signals at the prompt, and
      the mode put back. Tests: a pseudoterminal with its control, the order of the command and a
      start, and each signal [about 300]
- [x] 11. `config`: the first part of the reader of our own. The PFX in DER, the MAC with both forms
      of the empty password, and the preflight of every value in the clear. Rules 1 to 4, with the
      count and the types of the safes. Rules 5 and 7 for the schemes of the encrypted safes. The
      budget of the KDFs by its calls, with the bounds of a fuzz build. The crates that it uses, at
      the versions of the table. The `description` of `config` names the reader.
  - [x] 11a. `config`: the reader to the MAC, with the preflight of the MAC and of the list of the
        safes. The crates `pkcs12`, `hmac`, `sha1` and `der`. Tests with files that OpenSSL 1.1.1w,
        3 and 1.0.2 write, checked in as test files with `make.sh`, and files that the encoder of
        the tests writes. A trace of the calls of the KDF shows that no refusal of the preflight
        runs one:
        - a file in BER, and a length not stated inside the authenticated safe: refused, with the
          command
        - no MAC, a wrong password, a changed byte, and a MAC past its bounds: refused
        - a file with the empty password in each form opens, the bare form checked by OpenSSL, and
          a password that is set never tries the bare form
        - a password outside ASCII opens files of PBES1 and PBES2
        - a file past 64 KiB, five safes, and a safe of another type: refused
  - [x] 11b. `config`: the preflight of the scheme of each encrypted safe, rules 5 and 7, with each
        KDF charged before the MAC runs. The crates `pkcs5` and `spki`, and `cms` for the encoder of
        the tests. Tests:
        - scrypt, AES-192, HMAC-SHA-512, RC4, and Triple DES of PBES2 with a short IV: refused, with
          no panic
        - a key length that its cipher does not take, and an encrypted safe that does not hold data:
          refused
        - a salt or iterations past their bounds, and a budget that the safes pass: refused before
          the MAC
  - [x] 11c. `config`, `.github/workflows` and docs: the fuzz target `pkcs12_read` of the whole file,
        with the bounds of a fuzz build. Its seeds come from OpenSSL with `-iter 8`, and from the
        encoder: truncations, a length too long, trailing bytes, and a file of exactly 64 KiB. Its
        name goes in `ci.yml`, `nightly-fuzz.yml`, `01-wire-format-and-transports/08-fuzzing.md`,
        `crates/config/tests/regressions.rs`, and the lists of `AGENTS.md`. A bounded run of 60
        seconds. After 11.02 task 26, which adds `list_import` to the same files.
- [x] 12. `config`: the second part. The bags of every safe, the decryption of the safes and of
      the keys with the schemes that the preflight checked, and rules 4b, 6 and 8. Decisions 649
      and the plan pass PK12-P-001 to PK12-P-009.
  - [x] 12a. `config`: the bags of each plain safe in the preflight, before the MAC. It refuses a
        safe inside a safe (rule 4b), more than 16 bags, and a key under RC2 (rule 6). The scheme
        of each shrouded key goes through the check of a safe, with its charge. The bags are read in place, and a
        certificate of a kind other than X.509 is kept as its kind alone. Tests, each refusal with
        no call of a KDF:
        - the clear key and the clear certificate of files of OpenSSL equal `key.der` and
          `cert.der`
        - a key under RC2-40 and RC2-128, a key that passes the budget, a safe inside a safe, 17
          bags, and a key with a scheme, an IV, a count or a key length outside its rules: refused
        - 16 keys in a safe each pay their KDF
  - [x] 12b. `config`: the decryption of the safes and of the keys, rule 8, the bags of a decrypted
        safe, and the owned result, with each key in a buffer that is wiped. PBKDF2 of its own with
        `pbkdf2`, and the crates `aes`, `cbc`, `des` and `rc2` with their feature `zeroize`.
        Tests against `key.der` and `cert.der`, with the trace of each call. Tests of the budget
        across late keys, of padding that fails, and of a file of two passwords. A property test
        computes the MAC again around generated contents.
- [x] 13. `config`: the third part. The bags, rules 9, 10 and 11, the order of the chain by the
      names, and the hand-off of the chain and the key. The names are read in place with `der`, not
      with the crate `x509-cert` (decision 665 Q3, N1 not used, ADR-361), and copies fold (decision 663). Tests:
      - two keys, a key with no attributes beside another, two leaves, two certificates for one
        place, a cycle, and a CRL bag: refused
      - a certificate off the chain is left out with a note
      - one certificate that signs itself, a chain with its root, and a chain with no root: each
        orders
      - a test for each rule of the reader, which fails without that rule [about 300]
- [x] 14. `config`, `.github/workflows` and docs: the fuzz target `pkcs12_inside`, which starts
      after a valid MAC and reaches the bags, and the seeds of `pkcs12_read` that reach the bags.
      Their seeds come from the encoder of the tests, with the MAC computed again:
      `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds`. Its name goes in `ci.yml`,
      `nightly-fuzz.yml`, `01-wire-format-and-transports/08-fuzzing.md`,
      `crates/config/tests/regressions.rs`, and the lists of targets and seeds of `AGENTS.md`. A
      bounded run of each target, 60 seconds. [about 250]
- [x] 15. `config` and `tadoru`: `tls_pkcs12_file` as a source, its checks of a key file, and the
      secret as its password. A clear key bag stays in the buffer that the file is read into
      (PK12-P-001). So that buffer has its full size, `MAX_FILE` + 1 bytes, before the first read.
      It never grows, and it is wiped when it drops. The judge of `certificates.rs` for its chain and key. The generation
      of `tls_pkcs12_password` in the guard of a publish, and one reload at a time. The try of a new
      value, and the file in the watch of task 3. `manual/configuration.md`,
      `manual/encrypted-dns.md` and `manual/troubleshooting.md`. Tests:
      - a DoT handshake with the certificate of the file
      - an RSA key of 1024 bits, and a key that does not match the leaf: refused by the judge
      - two sources in one revision: refused
      - a new secret reloads the certificate, and the route answers `served`
      - a wrong secret answers 422 `secret-refused`, and the old value and certificate stay
      - an unreadable secret: refused, with no try of the empty password
      - an hourly reload that read the old password before a write: it does not publish
      - a file replaced, and a revision changed, between the try and the publish: 200 with
        `reload: failed`, the old certificate serves, and the health names it
      - a reload held between its last check of the generation of the secret and its publish,
        while a write of the secret commits: it does not publish [about 400]

  The plan pass of decisions 692 and 693 split it into five commits, which land as one stack after
  task 10:
  - [x] 15a. `tadoru`: the read of a PKCS #12 file into a buffer of `MAX_FILE` + 1 bytes that is
        wiped, through the checks of a key file, with the password borrowed. One judge for every
        source: the PEM files, an issuance of ACME and a PKCS #12 file, so `issued` takes the floor
        of RSA too. Dormant until 15b. Tests: the buffer, its wipe with a clear key in it, RSA of
        1024 and 2047 bits, a key that does not match its leaf, an unreadable password that opens
        no file, the checks of the descriptor, and an issuance of RSA under the floor.
  - [x] 15b. `config` and `tadoru`: the setting, its checks, the source, the read of the preflight
        and of the watch with the password and its generation, and the guard of the publish.
        `manual/configuration.md`, `manual/encrypted-dns.md` and `manual/troubleshooting.md`.
        Until 15d, a write of the password tries nothing and answers `reload: none`.
  - [x] 15c1. `tadoru`: the order of the reads of a file source, and the commit that keeps a newer
        read, or what serves where the password moved.
  - [x] 15c2. `tadoru`: one read of a PKCS #12 file at a time, with the watch first after a
        release, and the hourly read that the gate turned away kept due.
  - [x] 15d. `core`, `api` and `tadoru`: the try of a new password and the reload after its commit,
        the refusal `CannotServe` and the reason `refused`, and the recovery of a start through task
        10.
- [x] 15f. `core`, `api` and `tadoru`: a state of its own for a slot that waits for its first
      certificate from a file source, such as a PKCS #12 file with a wrong password. Until then
      the slot reports the states of ACME, `waiting_for_acme` and `renewal_failing`. Test: the
      state of a waiting files slot, with a problem and with none, over the API.
- [x] 16. `tadoru`: the store of a self-signed generation, `current` under the lock of the slots,
      the order of a commit, the two generations kept, and the checks at a start, with no source
      yet. `manual/troubleshooting.md`. Tests:
      - a crash before the rename of `current`: the start serves the old one and removes the new
        directory
      - a stale renewal after a newer one: `current` keeps the newer one
      - a key that does not match its certificate, and a pair that does not read: the start stops,
        and the way out works
      - no `current`: the start makes a new certificate
      - a revision whose preflight made a generation and that a later check refuses: `current`
        does not move, and the next start removes the directory
      - exactly two generations stay [about 350]
      Its section of `manual/troubleshooting.md` comes with task 18, when a start first calls the
      store (Zeus decision 749).
- [x] 16a. `state`: a backup takes the lock of `pki/self-signed/` shared, from the listing of the
      store to the end of its copy, and leaves the file `lock` out of the archive (review SS-P-003,
      Zeus decision 748). It comes before task 18. Test: a backup paused after its listing while a
      commit and a prune run, then a restore, and the start serves the restored `current`. [about
      150]
      As built, in two commits (decision 791): `state` opens `pki/` once and copies it through
      descriptors, with the identity checks and the refusals of the Design; then `tadoru`: a
      change checks the name of the lock after its hold, and `tadoru backup` says that it waits
      and which name of the store in another case it leaves out.
- [x] 16b. `state`: a backup reads `pki/acme/` with no snapshot, so a renewal between the listing
      and the read can leave an archive whose pointer names a certificate that the archive does not
      hold, and a restore then loses the certificate that served (review BL-Y-003, Zeus decision
      804). The fix coordinates the backup with the writer of ACME, or checks that each pointer
      names a generation that the archive holds and copies again where it does not. Test: a
      renewal that makes a new generation and moves the pointer between the listing and the read.
      As built (Zeus decision 813, the plan pass AB-P): the check and the copy again, with no lock
      and no change of the writer. `state::backup::acme` copies the store in up to five tries,
      through descriptors, and keeps a try where each file is the published file that its name
      named at the read and `current` names a certificate whose three files the try holds. Both
      hold against the writer of the server alone, which never renames a directory of the store; an
      outside swap of a directory and back during a try goes unseen (decision 817, AB-X-102). It
      does not promise the whole store at one moment (AB-P-001). Temporary files of a write stay
      out. A store that changes on each try refuses the backup; where a try held still with
      `current` at no whole certificate, that try goes in as it is, and `tadoru backup` says so.
      The listing of `pki/` decides which directory is the store as it finds it (AB-X-101). The
      identity of `pki/` is checked also on a node with ACME alone, with a refusal of its own
      (AB-P-003, AB-A-101). The tests with the writer of the server are in
      `tadoru/tests/acme_backup.rs`.
- [x] 17. `config` and `tadoru`: the wider check of `tls_server_name`, and no discovery and no
      problem of discovery without an encrypted DNS listener. `manual/configuration.md`. Tests: a
      console-only node with a name loads, and its health holds no problem of discovery. [about 150]
- [x] 18. `config`, `api` and `tadoru`: `tls_self_signed` as a source. The first certificate in the
      preflight, from the clock floor. A new one once the clock is trusted, and a new one at a
      change of names. Renewal with the same key, and the fingerprints in the health and in
      `tadoru health`. The flock of the store comes before the publishing mutex and the slots of
      the listeners, for the write of a preflight, the commit and the drop of a candidate, or a
      bounded wait fails the step, so no wait for a backup happens under them (reviews BL-P-003
      and BL-A-001). `manual/configuration.md`, `manual/encrypted-dns.md` and `manual/console.md`.
      `acme::der` writes the certificate, made wider for IP names and a given key (decision 347).
      Tests:
      - the names of `subjectAltName`, in one spelling, and 397 days, read by `x509-parser` and
        by `openssl x509`
      - a first start with a clock that the gate does not trust: a certificate from the clock floor,
        and a new one once it trusts the clock
      - a revision with new names: a new certificate in its preflight
      - a restart serves the same certificate
      - a renewal 30 days before the end keeps the public key
      - the fingerprints of the health match the leaf and its key
      - a commit of a generation under the slots of the listeners, and a stale one that the source
        generation refuses (review SS-P-007)
      - a dry run leaves `pki/self-signed/` as it was, because only the bind half of the preflight
        writes a generation
      - the flock of the store is taken before the publishing mutex and the slots: with the lock
        held shared, as a backup holds it, while a preflight writes, a commit waits and a
        candidate drops, the health answers and the old certificate serves (reviews BL-P-003 and
        BL-A-001)
      - a rename or a sync of `current` that fails keeps the old certificate serving, and the
        commit of the revision fails, `Unresolved` included [about 400]

  The plan pass of decision 810 split it into five commits, and the review of decision 818 into
  six, with ADR-370. The setting turns on in the last one, which carries the manual pages:
  - [x] 18.1. `acme`: the writer of the certificate of the node, with IP names, a given key, a
        short fixed subject where the first name does not fit, the floor mark, and `keyUsage` as
        `03 02 07 80` (decision 347, review SR-P-006). Tests read each field with `x509-parser`
        and `openssl x509`, and 500 random sets of names read back
  - [x] 18.2. `tadoru`: the store takes its flock before the locks of its callers, as `Locked`,
        within one deadline or with no wait; a commit checks the pair against what its write put
        there before `current` moves (review SR-P-002); the drop of a pending generation does no
        work on the tree, and a sweep removes it
  - [x] 18.3. `core`, `api` and `tadoru`: the origin `SelfSigned`, the fingerprints of the health
        (`certificate_sha256` in colon hexadecimal, `public_key_sha256` in padded base64) and
        their part in `tadoru health`, with the matrix of the states, before anything makes one
  - [x] 18.4. `tadoru`: the names of a node in one spelling, the dates from the gate, the floor
        mark, and the reasons of a new certificate, with no renewal that cannot end later (review
        SR-P-004), before anything calls them
  - [x] 18.5. `config` and `tadoru`: the source in the listeners, with nothing that turns it on
        yet: the check half names the names, the bind half writes, the commit tries the flock
        under the slots and leaves what it cannot commit waiting in the slots, and the renewal
        task takes the flock and then the slots, never the publishing mutex, and decides by the
        slots (reviews SR-X-101 and SR-Y-001). A disk that stalls in its write delays the commit of
        a revision until the write ends (decision 823). Tests with real handshakes by name, by IPv4
        and by IPv6, and the interleavings of reviews SR-P-005, SR-X-101, SR-X-102, SR-Y-001 and
        SR-Z-002
  - [x] 18.6. `config`, `api` and `tadoru`: `tls_self_signed` in `node.toml`, refused beside each
        other source and each PEM file alone, the start that runs the renewal task at once, then
        every minute while something waits or a certificate from the floor serves on a clock that
        is not trusted, and every hour otherwise. ADR-370, and the manual pages
- [x] 18a. `server`, `api` and `Cargo.toml`: our own glue between `h3` and `quinn` (decision 768,
      ADR-367), with a bound on each frame that is not DATA, the `stopped()` event of a stream, and a
      reset when a request is dropped. The DoH3 listener of `crates/server/src/http3.rs` moves onto
      it, which closes its buffer of a frame with no bound. Tests: a frame past the bound ends its
      stream with its code and grows no memory; a cancel after the request ends is seen; a dropped
      resolver resets the stream, not FIN [about 600]

  The plan pass of decision 771 split it into three commits, after ADR-367, and decisions 780
  and 783 split the second in three:
  - [x] 18a1. `http3-quic`: the crate, with its reader of the heads of frames alone, which is pure.
        A read never crosses the end of a frame, and each frame but DATA goes to `h3` whole. The
        bounds of each frame, and the payload of GOAWAY, CANCEL_PUSH and MAX_PUSH_ID that is one
        varint. The fuzz target `frame_read`. Tests: every split of the heads, and a harness that runs
        the real `FrameStream` of `h3` and measures the octets that it holds
  - [x] 18a2a. `http3-quic`: the transport of the glue over quinn. The connection, the opener and
        the streams, with reads in place, a breach that ends both halves and wakes a write that
        waits, and a frame that cannot be read or that FIN cuts closing the connection with
        `H3_FRAME_ERROR`. Tests with raw peers of quinn for each rule
  - [x] 18a2b. `http3-quic`: the budget of a connection, with one waker for each stream that waits,
        the room of trailers, no buffer kept between two calls, and a yield after a streak of
        handoffs. Tests with raw peers of quinn, floods of tiny frames among them
  - [x] 18a2c. `http3-quic`: the requests of the glue. The registry of `stopped()` and of the drop
        codes, the 431 of `h3` ended with FIN, the count of heads abandoned, and the end of the
        data from the count of empty DATA frames (`DataReader`). Tests with raw peers of quinn for
        each code
  - [x] 18a3. `server`: the DoH3 listener on the glue, with grease off, a deadline of 10 s for its
        setup and for each head, and `stopped()`. Every DoH3 test of today passes
- [x] 19. `api`: the adapter of HTTP/3 to the router, with a body that streams and a reset that
      drops the request, and no listener yet. The peer goes into each request before the router, so
      the remote layer of today reads it, with the header of a trusted proxy. Tests with a client of
      `h3`:
      - a `GET` of a page with its CSP, and a `POST` with a body under its limit and one over it
      - a write with no forgery token: refused
      - a failed login counts the address of the connection
      - a proxy of `api_trust` with a header counts its client, a forged header from another peer is
        not read, and a proxy with no header gets 400 `proxy-header` [about 400]

  The lane split it into two commits:
  - [x] 19.1. `api`, `http3-quic` and `server`: the adapter, `api/src/http3.rs` and
        `http3/body.rs`, which no listener calls until task 20. The glue reads the pseudo-header
        fields of a head (`http3_quic::head`) and resets an answer of `h3` cut in its frame, and
        the DoH3 listener refuses such a head and keeps each stream until its answer arrived. Tests with a client of `h3`
        and raw peers of quinn: a page with its CSP, a `POST` under its limit and over it,
        declared and streamed, and a body too slow; a body in parts with empty DATA frames; a
        malformed head and malformed pseudo-header fields; a body of another length; a late head;
        a setup with no credit; a reset, a reset after the body dropped, a stop and a close that
        drop the handler; an early answer whose body stops after it; a delivery past its deadline;
        the last answer after a GOAWAY; a cut 431; and a peer in the mapped form. An exhaustive
        test of the length of a body, and tests of the reader of pseudo-header fields. ADR-369
        and the fuzz target `head_read`
  - [x] 19.2. `api`: tests only, of the layers over HTTP/3: a write with no forgery token and one
        with it, the keys of a failed login and of a guessed credential, and the rules of a proxy of
        `api_trust`
- [x] 20. `config`, `api` and `tadoru`: the UDP door of `console_http3`, the refusal of a UDP port
      that a DNS listener holds, its rules of QUIC and its bounds, the reload of its certificate,
      and its stop. `manual/configuration.md` and `manual/console.md`. Tests:
      - a request over HTTP/3 to a door of `console_listen`
      - a `console_listen` port that `listen`, `quic_listen` or `http3_listen` holds: refused, with
        `console_http3` on and off
      - a resumed client that tries 0-RTT: its early data is rejected, and no request runs before
        the handshake
      - past the bound of connections, of one peer, and of requests: refused
      - a new certificate serves the next handshake, and migration stays off after it
      - a resumed client gets a ticket of the UDP doors, and a ticket of DoH3 does not open there
      - the upgrade of a `node.toml` with a `console_listen` port that `http3_listen` holds: the
        start refuses, with the row of `manual/troubleshooting.md`
      - `api_listen` answers no QUIC [about 400]

  Its transport sets quinn's `send_window` to 256 KiB, the row of the bounds, with a test that
  reads it back from the `Debug` form of the transport (review H3-A-202).
  - [x] 20.1 `config`: no DNS listener can take the UDP port of a door. A link-local entry with no
        scope meets every scope of the same address and port, so it fails closed (review HD-X-101).
  - [x] 20.2a `api`: the HTTP/3 loop drains with a GOAWAY that a client can trust, takes the place of
        a request after its stream, bounds the requests of one peer, and ends an idle connection.
  - [x] 20.2b `api`: the UDP doors, `quic.rs`, the QUIC TLS and the shared places of all doors
        (reviews HD-A-101 to 107, HD-X-102 to 105).
  - [x] 20.3 `config` and `tadoru`: the setting `console_http3`, the listeners, and the close of the
        doors at the stop of the process.
- [x] 20a. `api`: the bounds of the UDP doors under churn and at a stop, from the short check of task
      20 (decision 838). Before task 21. Admissions on two doors at once cannot pass the 256
      together (HD-Y-101). A door that stops stays in the count until quinn drops its closed
      connections, while its port is freed apart (HD-Y-102). A peer's seat stays taken until quinn
      drops its connection, including a proven handshake that fails (HD-Y-103). A forced drain closes
      each connection with `H3_NO_ERROR` before it aborts, on one shared deadline (HD-Y-104). Tests:
      concurrent admissions with draining predecessors, the stop of a door with backed-off handshake
      timers, churn with a peer cap of one and another peer as the control, and the close code of a
      forced drain. [about 250]
- [x] 20b. `http3-quic`, `server` and `api`: the DoQ and DoH3 listeners of `server::quic` count each
      connection until quinn drops it, with the mechanism of task 20a shared in `http3-quic` (decision
      842, the plan pass of task 20a, DB-P Q5). Today a place returns when its task ends, a closed
      connection that quinn still holds is not counted, and a listener that a reload retires takes its
      budget away with its loop. Plan pass first. Tests: churn past the budget with draining
      predecessors, a retired listener whose closed connections still count, and a peer that cannot
      push others out. It does not block task 21. [about 250]
      As built: the runtime of task 20a moved to `http3_quic::tracking`, and `api` and `server`
      share it. `server::quic` keeps a place, the client's permit and the count of an unproven
      attempt until quinn dropped the connection and the task that serves it ended: the serving of
      each connection runs inside an outer guard, and each DoQ stream and DoH3 request holds its
      own. A proven address takes its client's permit before its handshake, and an unproven attempt
      counts toward the Retry threshold until it takes its permit or quinn drops it. `tadoru` keeps
      one budget of 1000 for every DoQ and DoH3 address for the life of the process, so a reload
      carries it (decision 844), and the gauge `dns_quic_connections_held` shows the places taken.
      Where quinn ever starts a driver that took no places, the listeners latch, refuse every later
      attempt with the reason `untracked`, and log one `ERROR` line.
      `docs/08-encrypted-transports/03-doq.md` and the manual say what changed (review DQ-P, DQ-X,
      DQ-A, DQ-Y).
- [x] 20c. `server`: at a reload, each DoH3 connection of a retired listener that entered `serve` closes
      with `H3_NO_ERROR` when its task is aborted, unless it closed with another code first, so a client
      does not read a normal reload as an error (decision 845, the plan of task 20b, Q7). A connection
      in its QUIC handshake, or one whose handshake quinn finished before its task polled it again, has
      no guaranteed HTTP/3 close code (decision 850). Tests: an aborted setup closes with 0x100, a
      retired DoH3 listener in its setup and with a request in flight, and DoQ as the control. As built:
      `serve` closes with `H3_NO_ERROR` from its start, through a guard that holds a connection handle.
      quinn gives no handle before the handshake resolves except a 0-RTT one, which would serve before
      the handshake ends. Every close that sets its own code, such as 0x107 at the setup deadline, comes
      first and keeps it.
- [x] 21. `api` and `tadoru`: `Alt-Svc` alone, for a door that serves and a direct peer, after task
      20a. Tests:
      - `Alt-Svc` on a response over HTTP/2 from a direct peer, and none from a peer of `api_trust`
      - no `Alt-Svc` before the commit, and none after `console_http3` goes off [about 150]
      As built:
      - A TCP door of an address of `console_listen` puts `Alt-Svc: h3=":<port>"; ma=86400` on its
        answers over HTTP/1.1 and HTTP/2. The header names the UDP door of the same address, and the port
        is the one that UDP door is bound to. Every answer of the router carries it: a page, a file, a
        problem document, the 503 of the timeout. None of these carries it: an answer that the door makes
        itself, an answer over HTTP/3, an answer of `api_listen`. No answer sends `clear` (decision 847).
      - A door is named only where all five of these conditions hold:
        1. Its UDP door serves. The commit names it after `Live::start`. Three things end the name: the
           commit that stops the door (`forget_door`, before its stop), the stop of the process
           (`close_doors`), and the end of its accept loop. After `close_doors`, no commit starts a UDP
           door: its socket drops at once (review AS-Y-101). A door whose loop first runs after
           `Places::close` closes its own endpoint as it enlists, so its loop ends and its port comes free
           (review AS-Y-102).
        2. The UDP door has a certificate. `Live::install` ends the name before it removes the
           configuration, and names the door again only after the configuration is in place.
        3. The UDP doors take attempts. While the latch of `untracked` (task 20a) holds, no door is
           named, and no `clear` is sent.
        4. No DNS listener (`listen`, `quic_listen`, `http3_listen`) holds the same UDP port, on any
           address, in either family (decision 848). The table keeps the ports of the revision that runs
           apart from those of a candidate. `bind_checked` holds the candidate's ports before any bind. A
           refused bind drops them, and the commit makes them the running ports.
        5. The peer is direct, as the guard saw it. The door takes the snapshot that runs before the
           router and again after the answer. The header goes out only where both are the same pointer
           and `guard::trusts` says the peer is direct, so nothing was published in between. So the
           answers of the `PATCH` that turns `console_http3` on or off carry none, and the next request
           reads the new state.
      - The table is `api::alt_svc::Alternatives`, kept in `quic::Places` for the life of the process and
        sharing its latch. Each name has two copies: one in `quic::Live`, one in `quic::Accepting`. The
        first copy to drop ends the name. A copy ends or certifies only the name that it made.

Notes for Zeus:

- 24 tasks: 1 of docs, 1 of ADRs, 22 of code and tests. Of high risk: 2 (ADRs), 3, 4, 5, 7 to 21,
  20a, 20b and 20c.
  They change certificates, secrets, the doors of the API, DoH answers to untrusted clients, or
  which client a listener answers. Of medium risk: 1 and 6.
- Tasks 11 to 13 are the reader of our own, in three parts, each with its own rules.
- The console needs tasks 8 and 15 for the secret and the file, 18 for the self-signed source, 20
  and 21 for HTTP/3, and 3 to 5 and 17 for the rest.
- Feature 08 adds its proxy password to the closed set of task 8.
- Task 6 lands before task 7, so that the backup of a secret is held by a test before a secret
  exists.

## Testing

- **The name feeds the certificate and the help page**, a new zone still needs its name server, and
  a console-only node loads with no problem of discovery.
- **A renewed file serves within about a minute**, also after a revision that read it before.
- **A browser gets a page, and a resolver gets DoH**, by the weights of `Accept`, before its 406.
- **One port serves both paths, each by its own rule**, through each change of mode, with the sender
  that a PROXY header names.
- **A PKCS #12 file opens only with its MAC and its password**, within its bounds, and a key under
  RC2 is refused. The judge of the PEM files judges its chain and key.
- **A secret is tried first, written once, never read back, and never repeated in an error.** A
  start that a password stops has a way out with the server stopped.
- **A self-signed certificate serves from the first start, is kept, renewed with its key, and named
  by its fingerprints.**
- **The console answers over HTTP/3 with the same rules**, without 0-RTT, with the rule of a proxy
  of ADR-089, and advertises it only where a browser can reach it.
- **Controls.** With the new settings at their defaults, each listener and certificate behaves as
  today, with two changes. The watch reads the metadata of each named file every 30 seconds. And a
  browser that opens the path of DoH gets the help page, where today it gets 400.

Two new fuzz targets, `pkcs12_read` and `pkcs12_inside`, hold the reader of a PKCS #12 file. A
random change of a file fails its MAC, so the second target starts after the MAC, to reach the bags.

## References

- `08-encrypted-transports/01-dot.md` - the certificate files and their reload.
- `08-encrypted-transports/02-doh.md` - DoH, `http_listen` and `http_trust`.
- `08-encrypted-transports/06-acme.md` - ACME, its store, and the responder of HTTP-01.
- `10-web-console/01-console-listener.md` - the doors of the console.
- ADR-001, ADR-012, ADR-023, ADR-025, ADR-053, ADR-059, ADR-061, ADR-088, ADR-089 and ADR-100 in
  `00-project/02-decisions.md`.
- `tadoru-console/docs/07-parity/00-phase.md` - the tabs of This node.
- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280),
  [RFC 7292](https://datatracker.ietf.org/doc/html/rfc7292),
  [RFC 7838](https://datatracker.ietf.org/doc/html/rfc7838),
  [RFC 8018](https://datatracker.ietf.org/doc/html/rfc8018) and
  [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484).
- [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555),
  [RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000),
  [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001),
  [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) and
  [RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114).
