# Accounts

An account is what the management API authenticates. It has one of four roles, and it can have
rights on parts of the server beside the role. An account is not configuration, and there is no
account file: the whole of one lives in the part `auth` of `state.sqlite` inside the
[state root](glossary.md#state-root). The name, the role, the password verifier, the API tokens and
the sessions have one lifecycle, so they live in one place.

## The roles

| Role       | Can do                                                                                                                                                                                             |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `admin`    | Anything, including the accounts and setting somebody else's password                                                                                                                              |
| `operator` | Changes settings, rolls back, changes zones and their records, reads the configuration, the query log, the statistics and the recent lines of the log, clears the query log, flushes the cache, and asks any DNS server through the DNS client |
| `viewer`   | Reads the configuration, the zones and their records, the query log, the statistics and the cache                                                                                                  |
| `limited`  | Its own account: the session, the password and its own tokens. Everything else needs a [right](#groups-and-rights)                                                                                 |

A person who works on one zone is `limited` with a right on that zone. The other three roles read or
change the whole server.

Some routes need no account on the machine itself. That is for a caller on the management socket
whose user is the one the server runs as, or root. The server takes the operating system's word for who
connected and treats that caller as an operator. That holds for the configuration and [revision](glossary.md#revision)
routes, the blocking routes, the two cache routes, `GET /api/cache` and `POST /api/cache/flush`,
and the zone routes: the list, a zone, its records and its export, making, changing and deleting a
zone, its import, its freeze, its thaw, its checkpoint, and a change of its records. It holds for
the three routes of the secrets of the node and the three routes of `/api/secrets` too, below. Every
other route wants a token or a session. Only an administrator reads the account list, so a viewer
does not learn who exists. Whoever reads the recent lines of the log sees the names of accounts
there, such as in the line of a failed login or of a change, so an operator can learn who exists.

The server takes the word of the operating system only for a request that a browser cannot have
sent. Such a request has these three properties:

- It has no `Origin` header.
- It has no header whose name starts with `Sec-Fetch-`.
- It has no `Host` header, or its `Host` is `localhost`, `127.0.0.1` or `[::1]`, with or without a
  port. Where the request names a host in its first line, as in `GET http://localhost/api/server`,
  that host must be one of these too.

The command line and `curl --unix-socket` send such requests. A request that fails a rule gets no
such word. It is judged by its token or its session, and without one it gets 401, as on any other
route. So a request from a browser through a bridge to the socket, such as `socat`, must log in. A
browser adds these headers itself, and a page cannot remove them.

The secrets of the node, such as the password of a PKCS #12 file, have three routes.
`GET /api/node/secrets` says which secrets are set and readable, and needs the
right `modify` on `node`, which an operator and an admin have.
`PUT` and `DELETE /api/node/secrets/{name}` write and clear one, and need an admin. On the
management socket, root and the user of the server use all three with no account, because they can
write the files of the secrets on the disk already. The socket does what an admin does in six
places: the changes of a secret of the node, the list and the changes of `/api/secrets`, the
changes of a TSIG key (`POST /api/tsig-keys` and `DELETE /api/tsig-keys/{name}`), the make of the
client identity of transfers, the override of the signing of a name, and the grants of a list, the
last three below. It gives no other power of an admin. A caller on the socket that sends a token or
a session is judged by that credential instead, so an operator's token there cannot change a secret.
`tadoru secret` uses the socket this way. No route returns a value. The log names the account of
each change, or `uid:N` for a caller on the socket, never the value.

`GET /api/secrets` lists each kind of secret that no account holds: the passwords of the node, the
secret that all nodes share, and the keys that the server made or keeps, such as the key of its
certificate. Each entry says whether the secret is set and readable, which nodes have it, when it
last changed, and which command changes it. For a key, the server looks at the owner, the mode, the
size and the time of the file. It does not open the file. No entry holds a value, a path or a count.
`PUT` and `DELETE /api/secrets/{name}` write and clear a secret that all nodes share. There is one:
`oidc_client_secret`, the secret of this server as a client of an OpenID Connect provider. The
server stores it and does not try it. It stores it for one provider
([The provider of the client secret](cli.md#the-provider-of-the-client-secret)), and a write
answers `bound` to say whether this write did. All three routes need an admin, the list too, and a session
also sends its forgery token with a change. An operator or a viewer gets 403.

The server puts a change of a secret in place only within 20 seconds of the check of its caller. At
the end of that time, the request gets 503 `secret-uncertain`. A change that waits longer, behind
another one or for the disk, changes nothing: the log and the audit say `expired`, and the value of
before stands.

There are two secrets of the node: `tls_pkcs12_password`, the password of a PKCS #12 file, and
`outbound_proxy_password`, the password of the user of the outbound proxy. A write of the password
of the proxy is not tried on the network. The route checks only that the kind of the proxy of the
configuration that runs can carry it: SOCKS5 carries 1 to 255 bytes, and HTTP Basic carries no control character. A value
that the kind cannot carry is refused with `secret-refused`, and the value of before stays. Where
a user of the proxy is set, a write, and a clear of a value that is set, answer
`reload: next_request`: the next request through the proxy takes the new password. Where no user
is set, they answer `reload: none`, and a request that sends a user later reads the password of
its own moment. With no proxy set, the route checks only the rule of every secret. The answer reads the
configuration of the moment of the write, so a change of the proxy at the same moment gives the
answer of the configuration that the next request meets.

The client identity of transfers is the certificate that this node shows to a primary that asks
for one. `GET /api/node/transfer-identity` shows its pin, its certificate and its dates, and needs
the right `modify` on `node`, which an operator and an admin have. `POST /api/node/transfer-identity`
makes it, and with `{"replace": true}` makes a new one with a new pin, and needs an admin. On the management socket, root and the user of
the server use both with no account, because they can write `pki/transfer-client/` on the disk
already. A token or a session on the socket is judged by its role, so an operator's token there
cannot make one. A replace changes the pin, and each primary that pins the old one refuses this node
until it gets the new pin. With the `pin` that the admin saw beside `replace`, the server refuses a
replace where another admin came first. No route returns the key. The log names the account of each make, or
`uid:N` for a caller on the socket, how it ended, and the new pin where it made one, never the key.

The override of the signing of a name goes on with no proof of the parent zone, so it can make the
name unreachable for clients that validate. `POST /api/zone-signing/override/check` shows what
stands and the risk of each way, and `POST /api/zone-signing/override` takes one way: to serve the
zone signed again, to end its signing, also where only the hold of the name is left, or to delete a
signed zone whose records do not read. A change of the configuration ends a signing only after the
server saw, for the whole wait, that the parent zone has no DS record. Such a change needs no admin. It
needs the right that the change always needs: `modify` on the section `zones` for the settings of the
zone, or `delete` for a deletion of the zone. A rollback also needs `modify` on `history`. Before the wait
ends, and for a name of local use such as `home.arpa`, the server refuses the change, and only the
override ends the signing. Both routes need an admin. On the management socket, root and the user of the server use both with no account, because
they can write the keys and the state of the signing on the disk already. A token or a session on
the socket is judged by its role, so an operator's token there can do neither. The audit names the
account, or `uid:N` for a caller on the socket, and keeps what the preview showed.

`PUT /api/zones/{id}/signing` turns the signing of a zone on and makes its first key. It needs the right
that each change of the settings of a zone needs. Two steps need an admin: a new key where a key file is in
its place, and a new key for a held name. The parent zone can name the key that leaves, so a wrong step
makes the zone unreachable for clients that validate. On the management socket, root and the user of the
server do both with no account, because they can move the key file on the disk already. A token or a
session on the socket is judged by its role. No answer, log line or row of the audit has a part of a private
key. This version cannot sign zones yet, so it refuses each request.

`POST /api/zones/{id}/signing/keys/import` gives a zone a private key that you bring. It answers on the
management socket alone, to root and the user of the server, in a request with no credential. No account
can use it, also not an admin, and `api_listen` and `console_listen` have no such route. No answer, log line
or row of the audit has a part of the key. A bridge or a proxy in front of `api.sock` can carry the key over
a network with no encryption, and the server cannot see that. Import with a request on the machine itself.
This version cannot sign zones yet, so it refuses each request.

Three changes let the fetch of a list reach the network of the house, and only an admin makes
them: `private = true` on a source, a `url` outside the catalog of known lists that the outbound
proxy carries, and fetches of a `url` source through a proxy that no list fetch of the running
revision went through: another `outbound_proxy`, a new one, or one that sat unused while the lists
went direct ([Configuration](configuration.md#blocklist-sources-on-your-network)).
An operator's change that gives one, a rollback to a revision that held one, and a change of
`node.toml` that sends such a source through the proxy are refused with `needs-admin`. What the
running revision holds already stays, so an operator can keep such a source and change its other
keys. The server's own uid or root on the socket, with no credential, gives them too, because it
can write the file already: that is the fifth place where the socket does what an admin does. A
token or a session on the socket is judged by its role.

Why a list could not be read names addresses and ports. An admin, and the socket with no
credential, read that text in `GET /api/blocking/sources`, in the answer of a refresh and in
`GET /api/health`. An operator and a viewer read a short phrase of its kind instead, which names no
address, and so does the log. That hides the addresses and the reasons of a failure from a lower
role, and no more. The time a refresh takes still tells a refused connection from a silent one, a
global address of the house that no prefix of `rebind_inside` names is public to the rule
([Blocking](blocking.md)), and the forwarders that go through the outbound proxy are outside this
rule. The DNS client below can still probe the network, 60 targets a minute.

The DNS client, `POST /api/dns-client`, needs the right `modify` on `dns_client`, which an operator and an
admin have, with a token or a session on the socket too. It makes this server send a question to a server
that the caller names, so a viewer has no such right, and the limits of [The DNS client](dns-client.md) hold for every caller.

The recent lines of the log, `GET /api/logs`, need the right `view` on `logs`, which an operator and an
admin have, with a token or a session on the socket too. The lines hold the names of accounts, the addresses of clients and the
paths of files. With `store_names` off, a line at `info` or `warn` names no query. At `debug` and
`trace` the log names queries whatever `store_names` says, and the route shows what the log wrote.
[Observability](observability.md) says more.

`GET /api/debug-report` answers on the socket alone, and `console_listen` and `api_listen` answer
`404`. It needs the right `view` on `logs` too, or the server's own uid or root with no credential. The
answer holds the counters with their real labels, such as the address of an upstream and the ID of a
zone. It names the lines of the source that logged a warning or an error. With `log_text=true` it also
holds the text of those lines, which can name accounts, clients and zones. It holds no line of another
level.

## Groups and rights

A right is a level on one part of the server, or on one zone. An admin gives rights to an account, or to
a group of accounts. A group has a role of its own too. What an account can do is the sum of its role, its
own rights, and the role and the rights of each group that it is in. No entry takes a right away, so the
order of the groups has no meaning.

A level holds the levels before it: `view`, then `modify`, then `delete`. Each part has the levels of its
row, and no other.

| Section      | `view`                                             | `modify`                                                             | `delete`            |
| ------------ | -------------------------------------------------- | -------------------------------------------------------------------- | ------------------- |
| `zones`      | Each zone, its records and its export              | Make, change, import, convert, freeze and thaw a zone, and its records | Delete a zone       |
| `blocking`   | The lists, the sources, the switch, and the search by an address | Change `blocking.toml`, the list files and the switch, refresh a list | None                |
| `clients`    | The clients and their groups                       | Change `clients.toml`                                                | None                |
| `resolver`   | The settings of `server.toml`                      | Change `server.toml`                                                 | None                |
| `node`       | The settings of `node.toml`, and the health report | Change `node.toml`, and read which secrets and keys are there        | None                |
| `cache`      | The cache and its names                            | Flush the cache                                                      | None                |
| `queries`    | The query log and the statistics                   | None                                                                 | Clear the query log |
| `logs`       | The recent lines of the log, and the debug report  | None                                                                 | None                |
| `dns_client` | None                                               | Ask a DNS server a question through this server                      | None                |
| `history`    | The revisions and what each one changed            | Roll back, with the right on each part that it changes back          | None                |

A right on one zone names the zone by its name:

- `view` reads the zone, its records and its export.
- `modify` changes its records, imports its records, and freezes, thaws and checkpoints it. It refreshes a secondary
  zone too. The refresh of a stub zone or of the local root needs `modify` on the section `zones`.
- `delete` deletes it.

Where a block list reads a file of the zone, a change of its records and its delete need `modify` on `blocking` too.

A right on `home.lan` says nothing about `sub.home.lan`, which is a zone of its own. The settings of a zone, such
as its primaries or its signing, need `modify` on the section `zones`. The right stays where the zone goes, and holds again for a
new zone of that name.

No right gives what only an admin does: the accounts, the groups and the rights, the tokens of other
accounts, a change of a secret, of a TSIG key or of the client identity of transfers, a new key in the place of a
key file or for a held name, and the three grants of a list.

### What an account does not see

An account with a right on one zone does not learn that other zones are there:

- `GET /api/zones` lists the zones that the account can view. Every other zone answers `404`, as a zone that
  does not exist.
- The history shows the parts that the account can view. `hidden` is `true` where a revision changed something
  else too, and the answer does not say what.
- A refusal can come from a rule that reads another part. The account then reads fixed words with the same status. An
  account that can view all of the configuration reads the reason in the answer to the same change.
- The warnings of a change and the health report hold what the account can view.
- The reason of a stopped zone can name another zone, for example after a loss of the facts of the signing. It can also
  have a path of the server, or a count over every zone. The account then reads fixed words. An account that can view every zone reads the whole reason.

Two rights are different. `view` on `logs` shows the recent lines of the log as they are, and those lines name zones,
clients and accounts of the whole server. `view` on `queries` shows the names that every client asked for, with the
client, also the names of other zones. So give these two only to a person who can know all of these names.

A block list can name a file outside `blocklists/`, and the search then shows lines of that file. So a new source with
such a `path` needs `view` on the part of that file too, and on the section `zones` for a file of a zone. A file that
belongs to no part, such as `lists/house.txt`, needs `view` on `zones`, `blocking`, `clients`, `resolver` and `node`.

### Give a right

A group with the role `admin` makes each member an administrator, so it needs
[your password again](#your-password-again). `POST /api/account-groups` makes a group, and `PUT /api/account-groups/{group}/members/{account}` puts an account into
it. `PUT /api/account-groups/{group}/rights` sets all rights of the group, and `PUT /api/accounts/{account}/rights` all
own rights of an account. The body is the whole set, so a right that it leaves out goes. This gives an account one zone:

```bash
curl -X PUT https://dns1.lan:5343/api/accounts/b470dfe3a6d01b92/rights \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"sections": [], "zones": [{"zone": "home.lan", "level": "modify"}]}'
```

The answer has a `tag`. Send it as `If-Match` with the next change of the same set. If somebody else changed the set in
between, the answer is `409`, and nothing changed.

`GET /api/accounts/{account}/rights` shows the sum and which role, right and group gives each part. An account can read
its own. The next request of an account uses the new rights, and no session ends.

A server holds 256 groups at most. An account is in 64 groups at most. One account or one group has rights on 1,000
zones at most, and all of them together on 10,000. A right on the section `zones` holds for each zone and counts for
none of these.

The 64 groups of an account are those by hand and those that a login provider gave, each group once. A group of an old
login counts too, also when that login gives no right any more. If an account is full, an old link to a provider can be
the cause. Remove the link, or take the account out of a group. If a damaged file gives an account
more than 64 groups, each request of the account answers 500, and the log names the account.

### Groups of a login provider

A provider of OpenID Connect sends the groups of a person with each login. The map says which group there gives which
group here. This version has no login at a provider yet, so a line of the map gives nobody anything. You can fill the
map now. An administrator alone reads it:

```bash
curl -s --unix-socket $S -H "cookie: $JAR" http://localhost/api/sign-in-settings/groups
```

The answer has each issuer that has a line, and the `issuer` of [`sign-in.toml`](configuration.md#sign-intoml-how-people-sign-in)
with `in_force` set to `true`. To fill the map of an issuer before you change the file, add `?issuer=` with its address.

`PUT` at the same path sets all lines of one issuer, and the lines of another one stay. It needs
[your password again](#your-password-again), also where it only takes lines away:

```bash
curl -s -X PUT --unix-socket $S -H "cookie: $JAR" -H "x-csrf-token: $CSRF" -H 'content-type: application/json' \
  -d '{"issuer": "https://id.example.net/", "version": "3f0c9a7b5d2e4f618091a2b3c4d5e6f73f0c9a7b5d2e4f618091a2b3c4d5e6f7",
       "lines": [{"remote": "dns-admins", "group": "7de6046c6554b95c", "gives_admin": true}],
       "proof": {"password": "a long enough passphrase"}}' \
  http://localhost/api/sign-in-settings/groups
```

- `remote` is the name of the group at the provider. Each byte counts, also the case and a space. It has 1 to 1,024
  bytes, and an issuer has 256 lines at most.
- `group` is the identifier of the group on this server.
- `gives_admin` is what the read said about that group: whether it makes its members administrators.
- `version` is the one that the read gave for this issuer.

If somebody changed a map since your read, or if the group gives something else now, the answer is `409 map-changed`.
Nothing changed then, and your code is still good. Read the map again. Do the same if you do not get an answer.

A new line gives a person the group at the next login. A line that goes takes the group away at once, and no session
ends. At most 16 issuers have lines. Before you add another one (`409 too-many-issuers`), take away the lines of an old
one with an empty list. Each line that comes or goes has a row in `GET /api/accounts/history`: `group-map` or
`group-unmap`.

## The first administrator

A start with no account writes a one-time setup token, because nobody can use the API yet.
The token lasts a day, it works once, and presenting it spends it.

```bash
S=./data/run/api.sock
TOKEN=$(cat ./data/state/setup-token)
curl -s -X POST --unix-socket $S \
  -H 'content-type: application/json' \
  -d "{\"token\":\"$TOKEN\",\"user\":\"alice\",\"password\":\"a long enough passphrase\"}" \
  http://localhost/api/setup
```

That makes the account and spends the token in one transaction, and then the token file is
deleted. It is not a configuration change, so it produces no revision.

A page learns whether setup is still needed from `GET /api/setup`, which needs no account:

```bash
curl -s --unix-socket $S http://localhost/api/setup
```

`{"needed": true, "token_usable": true}` means that nobody can administer the server yet, and
that the token in the state root works. `"token_usable": false` means that the next start writes
a new token, for one of these reasons:

- The file `setup-token` is missing.
- The file does not read as a token.
- The file no longer matches the token that the server recorded.
- The token is more than a day old.
- On Linux and macOS, the file can be read by more than its owner, because its mode is wider than
  0600.

Restart the server, and the start writes a new token. Until that start, a token that you copied
before can still create the first administrator. Once an administrator can log in, the answer is
`{"needed": false}`. The answer never carries the token.

The server prints the token to a terminal only. A secret printed to a log lives in
`journalctl` and in `docker logs` for as long as those are kept. So the token goes to a
file at mode 0600 instead.

## Logging in

A program sends `Authorization: Bearer <id>.<secret>`. A browser logs in and gets a cookie
plus a forgery token. [API Reference](api.md) has the whole sequence as commands you can run, and
every route that takes them.

A change made with a cookie must echo the session's forgery token in the `x-csrf-token`
header. A browser sends a cookie whether or not the page meant to. So a cookie on its own
lets another site make a request in your name. A change without the header answers 403. A
bearer token needs no forgery token, because a browser does not send one by itself.

A page reads its session back with `GET /api/session` and the cookie alone. The answer is the one
the login gave: the account, the role, the forgery token, and `expires_at`, the time the session
ends in seconds since the Unix epoch. So a reload of a page, or a new tab, keeps the session. The
read does not make the session last longer: a session still ends eight hours after the login, and
a logout or a new password ends it at once. With no session the answer is 401, and a bearer token
gets 400. Because the cookie alone gets the forgery token back, somebody who steals the cookie can
make changes until the session ends. They cannot make an API token of that account with it,
because a new token needs the password of the account. With a stolen cookie of an admin they cannot
make another administrator either, and cannot set the password of another account, as
[Your password again](#your-password-again) says. They can still change roles below `admin`, rights and
settings. A new password of the admin does not undo that, so read the history of the accounts after a
leak.

The login answer and the read of the session send `Cache-Control: no-store` and `Vary: Cookie`.
A proxy that keeps a copy of an answer despite `no-store` keeps one per cookie, and so stores
forgery tokens. Do not put such a proxy in front of the server.

On a TCP [door](glossary.md#door), `api_listen` and `console_listen`, the cookie of a session is
`__Host-tadoru_session`, with `Path=/`, `Secure`, `HttpOnly` and `SameSite=Strict`. A browser keeps
a cookie with the prefix `__Host-` only from its own host name over TLS, and only with `Path=/`. So a
page of another host name, or of plain HTTP, cannot set it, and no page can set one with a longer path
that the browser sends first. A browser does not keep cookies apart by port, though: a service of
another port of the same host name, over TLS, can still replace it. Give the console a host name of
its own. On the socket the cookie is `tadoru_session`, with `Path=/api` and no `Secure`. Each door reads its
own name alone, so a `tadoru_session` cookie on a TCP door counts for nothing. A request that carries
the cookie of its door twice gets 400 `two-session-cookies`, because only another page sets the second
one. A login and a logout on a TCP door also end an old `tadoru_session` cookie. The upgrade to this
release ends each session of a TCP door once, so each user of the console logs in again.

The cookie of a session carries no `Secure` flag on the socket. So after a login, a bridge of plain
HTTP on the same machine works in every browser. A bridge or a proxy in front of
`api.sock` must pass `Host` on as the browser sent it. `socat` and Caddy do. With nginx, add
`proxy_set_header Host $http_host;`, because nginx sends the name of its upstream by default. A
proxy that changes `Host` to `localhost` or `127.0.0.1` lets a page that makes its own name resolve to `127.0.0.1`
act as an operator with no login. Do not run a bridge as root or as the user of the server. Each
program that reaches such a bridge acts as an operator with no login, and can also write a secret and
read the list of the secrets. An address of `127.0.0.1` does not help: each program and each user of
that machine reaches it. Give the clients the TCP listener `api_listen` instead, where each one logs
in. If you need a bridge, run it as a user of its own, which the server does not trust: each client
then sends a credential. If you put a
TLS proxy in front of `api.sock`, make the proxy add `Secure` to the cookie, or the browser sends it
to any plain HTTP port of the same host name. With nginx 1.19.3 or later, that is
`proxy_cookie_flags tadoru_session secure;`. With Caddy, it is `header_down Set-Cookie
"^(tadoru_session=.*)$" "$1; Secure"` inside the `reverse_proxy` block. Such a cookie still has no
`__Host-` prefix, so a page of another port of the same host name can set a `tadoru_session` cookie
that the browser sends first. Where other services share the host name or its parent domain, put the
proxy in front of `api_listen` or `console_listen` instead. A proxy there needs neither line,
because a TCP door sets `Secure` itself. It must pass the cookie on as the server wrote it: a
browser refuses a `__Host-` cookie with a `Domain` or a path other than `/`. So add no
`proxy_cookie_path` or `proxy_cookie_domain` for it in nginx, and no `header_down Set-Cookie`
rewrite of `__Host-tadoru_session` in Caddy.

A session stays on the server that issued it. A restore ends the sessions the archive
carried, and a failover in a later release asks for the password again.

### See and end sessions

`GET /api/sessions` lists your sessions that did not end, newest first. Each row has the public id,
the account, the start, the end, about the last use, the address of the login and the first 200
characters of the browser's `User-Agent`. The row of the session that asks has `current: true`. No
row has a secret. An administrator reads the sessions of one account with `?account=<id>`, and of
every account with `?account=all`.

The address and the `User-Agent` come from whoever logged in. A `User-Agent` proves nothing, because
the client chooses it. The server keeps printable ASCII of it alone, and each other byte as `?`.

`DELETE /api/sessions/{id}` ends one session. `DELETE /api/accounts/{account}/sessions` ends all of
an account, and with `?keep=current` all but the one that asks. You can end your own sessions. An
administrator can end those of every account. A session or an account of somebody else answers 404
to any other caller. If you end the session that you use, the next request gets 401. The audit has a row `end-session`
for each end of a session that did not end by itself.

An account has at most 64 sessions. A login past that ends the oldest one. The row of that end names
the server.

### Failed attempts

The server counts failed attempts in a window of one minute. A wrong password, a wrong setup
token, a wrong current password and a wrong password in `proof` count as logins. A bad
API token and a bad session count as credentials. The two have separate budgets, so bad tokens
never use up the budget of a login.

| What is counted                                       | Limit a minute |
| ----------------------------------------------------- | -------------- |
| Failed logins of one name from one address            | 10             |
| Every failed login from one address                   | 30             |
| Every failed login from one IPv6 `/48`                | 120            |
| Failed tries of one token or session from one address | 10             |
| Every failed token or session from one address        | 30             |
| Every failed token or session from one IPv6 `/48`     | 120            |

An address is the whole IPv4 address, or the first 64 bits of an IPv6 address. The rows of an
address apply to `api_listen`. Behind a proxy of `api_trust`, the address is the client that the
proxy names. On the socket, the
server counts the first row and the fourth: a login counts under the uid of the caller and the
name, a setup token under its token, and a wrong current password or a wrong password in `proof`
under the account of the caller. So the first row counts the logins of an account apart from its changes,
and all the changes together. The rows of an address count both. Past a
limit, the answer is 429 and says
how many seconds to wait. A try that answers 503 `accounts-busy`, because the accounts did not
answer in time, counts no failure. A good password or token clears the count of its name or
token from that address. The count of the address stays until its minute ends. So a stranger who guesses at your
name from another address does not lock you out. A program that still sends an old cookie of your session from another
address does not lock you out either.

Each failed login writes the line `a login failed` at `INFO`, with the door, the client and the
uid. The line names a name only where an account has that name, as the stored name of that
account. Where no account has the name, the line says `an unknown name`. It never holds a
password, or a name that no account has, because operators read the recent lines of the log, and
such a name can be a password that went into the wrong field.

A wrong code of a second factor writes another line in place of this one, at `WARN`:
`a wrong code of a second factor came with the right password`. It has the name of the account, the
door, the client and the uid too, and `kind`, which is `phone` or `recovery`. It never holds the code.

The server also counts the failed logins of each account over every address and door together,
in a sliding hour. A wrong current password on a change of your own password, and a wrong password
in `proof`, count there too. This count bounds a guess that many addresses share, such as
a botnet that sends ten guesses a minute from each of its addresses.

When one account reaches 100 in an hour, a login of that account answers 429 from an address that
has not logged in to it in the last 30 days, even with the right password. An address that has
logged in to it in that time logs in as before. The server keeps the last 64 such logins of each
account, and the failures, in memory alone. So a restart forgets both: the count starts again at
zero, and an address must log in again before it counts as one that has. An address counts only for
the password that it logged in with. So after a new password, set through the API, with
`tadoru accounts` or by a restore, each address must log in again with it. A change of your own
password counts as such a login from the address that sends it.
The login on the socket never waits for this count. A name with no account waits in the same way,
so the answer does not tell which names have an account. A good login does not clear the count, so
somebody with an account of their own cannot clear the count of another. A refused login adds no
failure to this count, so the count falls once the guesses stop, and a login from any address works
again within the hour. It counts against the limits of its address in the table above, as a wrong
password does. If you need to log in from a new address while somebody guesses, log in on the socket, or
from an address that logged in before.

When an account reaches the 100, the audit gets one row `login-guessed` for it, and no other in the
next hour. A single failed login has no row, because a stranger can send thousands.

At 100 in an hour, the server also writes one line at `WARN`, `the failed logins at one account
reached the threshold of an hour, from every address together`, with the name of the account, and
adds one to `dns_api_accounts_guessed_total`. It writes no other such line for that account in the
hour after. `GET /api/health` lists each such account in `guessed_accounts`, with its failures, to
an admin. For the line, every name with no account counts as one, and its line says `an unknown
name`. Even so, somebody who can read the metrics and makes failed logins of their own can learn
from the counter whether a name has an account. That is one more reason to keep `metrics_listen`
on an address that only you can reach.

## The code of a second factor

A second factor is an app on your phone that shows a new code of six digits every 30 seconds. An account that
has one needs the code beside the password. Each person [turns it on](#turn-a-second-factor-on) for the own
account.

`GET /api/session` says in `second_factor_since` since when the second factor of your account is on, and in
`recovery_codes_left` how many recovery codes are not used yet. The two are absent where no factor is on.
`GET /api/accounts` has `second_factor_since` for each account.

`POST /api/session` takes the field `code` beside the password. It is the six digits that the app on your
phone shows, or a recovery code. A proof takes it as `code` too, and so does a change of your own
password, beside `current`. Each code works once. A change that is refused does not use it up.

The server looks at the code only after the right password. So a wrong password gets the same answer for
each name, with a code or with none.

| Answer | What it means | What it counts |
| ------ | ------------- | -------------- |
| 422 `invalid-code` | The text is no code. The server looked at no password and at no account | Nothing |
| 401 `code-needed` | The password is right, and the account needs a code | Nothing |
| 401 `code-wrong` | The code is wrong, or it was used before | A code of the phone counts as a wrong code of the account. A recovery code counts as a failed login |
| 429 `too-many-codes` | The account had 10 wrong codes in the last 24 hours. `Retry-After` says when the next one is judged | Nothing |
| 503 `clock-wrong` | The clock of the server is wrong, so it judges no code of a phone | Nothing |

In a proof, each of these answers has `setting` set to `proof`. For a change of your own password, `setting` is
`code`. A login has `setting` only with `invalid-code`, where it is `code`.

The 10 wrong codes count over every address together, and a good login does not clear them. A recovery
code works at any time, also past the 10, but not for [new recovery codes](#new-recovery-codes). A new password
ends the wait.

The server keeps the count in memory alone. This is a known limit: a restart forgets the wrong codes, so 10 more
can follow. A code that was used stays used after a restart.

Each wrong code came with the right password, so somebody has that password. The answer of a good login
says in `wrong_codes_before` how many wrong codes came since the last good one. If they are not yours,
change your password. After 10 of them, the audit gets one row `codes-guessed`, and `GET /api/health`
lists the account in `guessed_codes` to an admin.

### Turn a second factor on

Two requests turn a second factor on for your own account. Nobody does it for somebody else, also no administrator. Both
need a session, so an API token gets 403 `proof-needed`.

1. Send `POST /api/accounts/{account}/totp` with [your password again](#your-password-again). The answer has a new secret,
   once: as `link` for a QR code, and as `secret` for an app that takes a typed one.
2. Scan the link with the app on your phone.
3. Send `PUT /api/accounts/{account}/totp` in the next 10 minutes, with `enrollment` of the first answer and the `code`
   that the app shows.

Until step 3 works, a login needs no code. If the first answer does not reach you, send step 1 again. The new secret takes
the place of the one before. So `enrollment` names the secret that you scanned. If another one waits by then, or if the 10
minutes are over, step 3 gets 409 `enrollment-replaced`, and the server does not look at the code.

The answer of step 3 has ten recovery codes, once. Write them down, because they are the way in if the phone is lost. The
answer also gives your session a new cookie, and a new forgery token in `csrf`. The old ones stop working, so a copy that
somebody took before is worth nothing. Your other sessions end. The API tokens stay, so revoke each one that you do not
know. The history gets a row `totp-on`.

If the answer of step 3 does not reach you, log in again. If the login asks for a code, the second factor is on. Then send
the next code of your phone, and make [new recovery codes](#new-recovery-codes). If the login asks for none, start again at
step 1.

A wrong code at step 3 counts as one of the 10 wrong codes of the account, but it writes no row `codes-guessed`. After 10
of them, wait or set a new password. A second factor that is on starts a new count.

The server seals each secret with a key in the file `secrets/accounts/seal.key`, which it makes for the first one. If it
cannot make or read that file, or if the file is gone or holds another key, step 1 gets 503 `no-seal-key`. Step 3 gets the
same answer for a right code, because after a restart the server cannot check a code without that file. Nothing changes,
the code does not count, and the log says why. Put the old file back, and send the step again. If a second factor is on
already, the answer is 409 `factor-on`. For a new phone, take the old one away first.

### New recovery codes

`POST /api/accounts/{account}/recovery-codes` makes ten new recovery codes for your own account, and the old ones stop
working. Nobody makes them for somebody else, also no administrator. It needs a session and
[your password again](#your-password-again), with a code of your phone.

The answer shows the codes once, and the server keeps only a hash of each. If the answer does not reach you, send the
request again with the next code of your phone. The codes that you did not see stop working then. This is why a
recovery code gets 422 `recovery-code-not-taken` here: if you use the last one and the answer gets lost, no code is
left. The refused code is not used up.

If the account has no second factor that is on, the answer is 409 `factor-off`.

## Names and passwords

A name is lower case letters, digits, and `-` `_` `.` at most 64 characters. Anything else
is refused, so that one person cannot become two accounts. A display name is up to 128
characters with no control characters, and it is what a person sees instead of the login
name.

A password is at least twelve characters, and there are no rules about which characters.
Length is what makes a password hard to guess, and a rule about punctuation mostly makes
people write it down. Passwords are stored as argon2id verifiers, never as text.

An account can exist with no password, which is what an administrator adding somebody
leaves behind. That person cannot set the first one themselves, because nothing can
authenticate as an account with no password. An administrator sets it, with `password` when the
account is made or later. Both need [the own password of the administrator again](#your-password-again).
After that, a change of your own password takes the password being replaced, so a borrowed session
cannot lock its owner out.

A new password ends every session and every API token of the account at once. This is so for
your own change, for an administrator's, for `tadoru accounts password` and for the setup token.
So a password that you change after a leak ends every way in that the old one opened on that account. A
token that the account made for another account stays: find it by `made_by` in the list of tokens, and
revoke it. The answer
of `PUT /api/accounts/{account}/password` counts the tokens that ended, as in
`{"tokens_ended": 2}`. The history of the accounts has a row `revoke-token` for each one, with its
identifier.

### A release with stronger settings for the hash

The verifier holds the settings of its hash: the memory, the passes and the lanes. A release can raise
them. No release did this until now, so today this part has no effect. After an update to such a
release, each old password still works. The next good login of a person gives the account a new hash of
the same password with the stronger settings. For an account with a second factor, a good login includes
the code.

This is not a new password. Every session and every API token stays, and the history of the accounts
gets no row. The login does not wait for the new hash. The log then has one of two lines, with the name
of the account in `user`:

- `the stored hash of a password got the stronger settings of this version`. The work is done.
- `the stored hash of a password keeps its weaker settings until a later login. The login was good`. The
  field `cause` says why, such as a full disk. The next good login tries again. For each cause and
  account, this line comes at most once an hour.

An account that nobody logs in to keeps its old hash. To replace it, set a new password. A hash that is
stronger than the settings of the release stays, for example after you go back to an older release.

After the write, the server also cuts the log of the state file, so that the old hash does not stay in
it. While another program reads the file, the cut can wait, and the server tries again each minute.
[What a removal leaves in the file](#what-a-removal-leaves-in-the-file) says more.

A backup from before the login still holds the old hash, so protect old backups as before. A restore of
such a backup brings the old hash back, and the next good login replaces it again.

## API tokens

A token acts as one account, with the role and the rights of that account. An account makes its own
token, unless an administrator makes one for it. A token is shown once, at
the moment it is made, and stored as a hash. A token that is lost is revoked and replaced
rather than recovered.

Every account can make a token for itself and revoke its own. An administrator sees and
revokes anybody's.

`GET /api/health` counts the tokens that end within 14 days as `tokens_ending_soon`, with no name. A token that rests
is not in the count.

A new token needs the session of a login and [your password again](#your-password-again), in the body of
`POST /api/tokens`. A session alone does not make one. So somebody who steals a session cookie cannot turn it
into a token of that account that outlives the session. An API token cannot make another one. A script that
makes tokens logs in first and sends the session cookie with its forgery token.
[API Reference](api.md) has the call.

A new password of its account ends a token, with every other token of that account, so a script
needs a new token after a change of the password.

### The end of a token

A token has no end unless you ask for one. Give `expires_in_days`, from 1 to 3650, to
`POST /api/tokens`. The answer and the list of tokens show the end as `expires_at`, in seconds since
1970. The server refuses the token from that second on. The row stays in the list until somebody
revokes it.

The server counts the end from its own clock, and compares it with that clock at each request. If
the clock is wrong when you make a token, the end is wrong by the same amount. If the clock steps
back past the end, the token works again until the clock reaches the end once more. To end a token
for good, revoke it.

### A token for another account

A script can have an account of its own, with only the role and the rights that it needs, and with
no password, so nobody can log in to it. An administrator makes its token:

1. Make the account with `POST /api/accounts`, with no password.
2. Give it its role, or its [rights](#groups-and-rights).
3. Send `POST /api/accounts/{account}/tokens` from a session, with your own password in `proof`.

The token acts with the role and the rights of its account, and not with yours. The list of tokens
names you as `made_by`, to you, to other administrators and to the account of the token. The history
names the two accounts. An account that is off gets 409 `account-off`.

The token does not end with your account. It works on when you change your password, when somebody
turns your account off and when your account goes. So when an administrator leaves, read the list of
tokens for `made_by`, and revoke what you no longer want.

### A token of an account from a login provider

This version has no login through a provider yet. The rule is here because the server already follows it for a state file
that has such an account.

A person can leave the provider, and this server hears nothing about it. So a token of an account that came from a
provider and has no password here works only while the last login of the person counts. A login counts for
`outside_login_days` of [`sign-in.toml`](configuration.md#sign-intoml-how-people-sign-in), and only while that provider is on. After that, the token
gets 401 with the type `outside-login-needed`. Only a request with the right token gets this type. It does not count as a
[failed attempt](#failed-attempts).

The token rests, and it does not end. It works again in each of these cases:

- The person logs in at the provider again.
- You turn the provider on again, and the last login still counts.
- You set a larger number of days, and the last login counts with it.

To end a token for good, revoke it.

The rule does not touch an account with a password here, and it does not touch a script account that an administrator
made. So if a person leaves for good, turn the account off or revoke its tokens. A password that you set on the account
takes the rule away from it.

`GET /api/health` lists each account whose tokens rest within 7 days in `tokens_resting_soon`, to an administrator. It
gives the name, the number of these tokens and the time.

## Your password again

Some changes last longer than your session, and a stolen session cookie or API token must not make them. So they
need the current password of your own account again. Most of them take it in the object `proof` of the body, and the
changes of the configuration in the last point take it [in a header](#a-proof-in-a-header):

```json
{"role": "admin", "proof": {"password": "a long enough passphrase"}}
```

These changes need it:

- a new API token
- new recovery codes, and a second factor that you take away
- a new account with the role `admin`, or with a first password, whatever its role is
- an account that gets the role `admin`
- an account that you turn on again and that is an administrator then, by its own role or by a group
- a group that gets the role `admin`, also one with no member, and a new group with that role
- a new member of a group with the role `admin`
- the password of another account, whatever its role is
- each change of the map of [the groups of a login provider](#groups-of-a-login-provider)
- another `console_url` in `node.toml`, each `PATCH /api/sign-in-settings`, and a rollback that changes `sign-in.toml`
  or `console_url`, which an administrator alone can make

A first password and the password of another account need it for each role, because whoever sets the password can
log in as that account. The server decides by the accounts and groups at the moment of the write. So if a group gets
the role `admin` just before you add a member to it, the answer asks for the proof.

Where the proof does not stand, the server changes nothing and answers in one of these ways:

- `403 proof-needed` with `setting` set to `proof`: you have a session, and the request has no proof. Send the request
  again with it.
- `403 proof-needed` with no `setting`: an API token asked. It cannot make this change, even with the right password.
  Log in, and use the session.
- `401 unauthenticated` with `setting` set to `proof`: the password is wrong. Your session goes on. All of these changes and a change of
  your own password have one count of a minute, and a login has another one. The count of your address and the count of
  an hour hold the logins and the changes together, as [Failed attempts](#failed-attempts) says.
- `401 code-needed`, `401 code-wrong`, `422 invalid-code`, `429 too-many-codes` or `503 clock-wrong`, each with
  `setting` set to `proof`: it is about the code of a second factor, as
  [The code of a second factor](#the-code-of-a-second-factor) says. The password is right, but for `invalid-code`,
  which comes before the server checks it. Your session goes on.
- `401` with no `setting`: your account, your role or your session changed during the request. Log in again.

A change of an account, a group, a member or a right that needs no proof asks for your right again too, at the moment of
the write. If you are no administrator any more, the answer is `403 forbidden`. If your session or your API token ended in
between, the answer is `401`. The server changes nothing in both cases.

### A proof in a header

The changes of the configuration in the last point take the proof in a header, because the body can be a whole file.
The header `Tadoru-Proof` has the same JSON object in base64url, with no padding:

```sh
PROOF=$(printf '%s' '{"password":"a long enough passphrase"}' | base64 -w0 | tr '+/' '-_' | tr -d '=')
curl -s -X PATCH --unix-socket $S -H "cookie: $JAR" -H "x-csrf-token: $CSRF" \
  -H 'content-type: application/json' -H 'idempotency-key: console-url-1' -H "tadoru-proof: $PROOF" \
  -d '{"console_url":"https://dns1.lan:5343"}' http://localhost/api/node
```

Such a change uses its proof once, also where the change then fails. If you do not get the answer, send the change
again with the same `Idempotency-Key`: a change that landed gives its answer with no proof. While the first try runs,
the answer is `503 still-writing`, and no proof is used. If a proxy in front of the server writes headers to its log,
leave out `Tadoru-Proof` there, beside `Cookie` and `Authorization`.

A proof that comes is always checked and used, also where the change does not need it, but for a repeat with the same
`Idempotency-Key` that has its answer already. So a wrong password in `proof` refuses a new display name too.
Only a change of your own password takes no `proof`, because `current` is the proof there. It answers
`422 proof-not-taken` and checks no password.

On the host, some of these changes need no proof, because whoever runs a command there can write the file of the
accounts. `tadoru accounts add` makes an account with any role and a first password, `role` changes the role,
`password` sets the password of any account, and `enable` turns an account on. No command makes an API token or changes
a group. A program on the management socket cannot make these changes with the word of the kernel alone. The changes
of `console_url` and the rollback are the exception: the user of the server and root can write the files of the
configuration, so these requests on the socket need no proof. `PATCH /api/sign-in-settings` takes no request with
the word of the kernel, so edit the file there.

## Changing an account

While the server runs, use the API. `POST /api/accounts` makes one. `PATCH` changes a
role, a display name or the name, and `disabled` turns the account off or on. `DELETE` removes the account with its tokens and its
sessions. `PUT /api/accounts/{account}/password` sets a password, ends the sessions and the API
tokens of the account, and answers how many tokens ended. `GET /api/accounts/history` says what
was done to the accounts and by whom. A change that can make somebody an administrator needs
[your password again](#your-password-again).

`GET /api/accounts/history` answers one page at a time, newest first, in the order of the
writes. Each row has a `seq`, a number that grows with each change. While the server runs it never
moves and is never used twice, and it belongs to this server alone: each node has its own. `limit` is
how many rows a page holds, from 1 to 1000, and 200 by default. To read an older page, send the
smallest `seq` of the page you hold as `before`: `?before=38&limit=200` lists the changes with a
`seq` under 38. An empty array is the end of the history. A change made while you read has a
larger `seq` and does not move an older page. A restore puts the history of the backup back, and
later changes take the numbers after it, so start again at the first page after a restore.

The routes take the account's identifier rather than its name, because a name moves and an
identifier never does. `GET /api/accounts` answers with both, so a person works by name and
a program works by identifier.

Or use `tadoru accounts`, which works whether or not the server is running, except `totp-off --all`.
That one needs the server stopped. Each of them refuses while a restore of the state root runs, and
after a restore that stopped half-way, because a restore can replace the accounts with those of its
archive. It then reads and changes no account.
[The command line](cli.md) has every subcommand and flag.

### Turn an account off

An account that is off stays, with its password, its groups and its history, and nobody can use it.
Turn it off on the host of the server, while the server runs or while it is stopped:

```bash
tadoru accounts disable bob
tadoru accounts enable bob
```

`disable` ends the sessions of the account at once. Its API tokens stay, and each request with one
gets 401 until the account is on again. A login of the account gets the answer of a wrong password. The
last administrator who can log in cannot be turned off.

`enable` turns the account on again, and its API tokens work again at once. It needs no password and no
other proof, also for an administrator, because a person on the host with the rights of the server
can change each account. The command says how many tokens work again, and so does the row `enable` in
the history. The tokens of [an account from a login provider](#a-token-of-an-account-from-a-login-provider) with no
password can still rest. The command cannot judge that login, so it says that they work while a login at the provider
counts. An account that already is off or on stays as it is, and the command says so.

Through the API, `PATCH /api/accounts/{account}` with `{"disabled": true}` turns the account off, and `false` turns it
on again. The answer has `sessions_ended` or `tokens_again` where the account changed. If some of these tokens still
wait for a login at the provider, `tokens_resting` counts them. The field `disabled_at` says since
when it is off. To turn on an account that is an administrator then, the API needs
[your password again](#your-password-again).

If you turned an account off after a leak, end its tokens before you turn it on again. Revoke each
one with `DELETE /api/tokens/{token}`, or set a new password, which ends all of them:

```bash
tadoru accounts password bob --password-file ./passphrase
tadoru accounts enable bob
```

A new password does not turn the account on.

### Take a second factor away

`DELETE /api/accounts/{account}/totp` takes the second factor of an account away, with its recovery codes. It needs a
session and [your password again](#your-password-again):

- For your own account, send a code of your phone, or a recovery code if the phone is lost. Your other sessions end, and
  this one goes on.
- For another account, you need the role `admin`, and the password and the code of your own account. All sessions of the
  other account end.

The API tokens, the role and the password of the account stay. The answer counts the sessions in `sessions_ended`, and
the history has a row `totp-off`. If the answer does not reach you, read the session or the list of the accounts again:
`second_factor_since` is absent where no factor is on.

If nobody can do that, take the second factor away on the host of the server. The server can run:

```bash
tadoru accounts totp-off bob
```

A login to the account asks for no second factor after that. If the account is off, it stays off. If it has no
password, set one with `tadoru accounts password` before the person logs in. The command also removes the recovery codes
and ends the sessions of the account. The API tokens, the role and the password stay. It needs no proof, because whoever
runs it can write the file of the accounts. The history has a row `totp-off`.

If the file `secrets/accounts/seal.key` leaked, somebody can compute the codes of every phone. Then take all second
factors away and remove the key:

1. Stop the server.
2. Run the command as the user of the server: `sudo -u tadoru tadoru accounts totp-off --all`.
3. Start the server, and have each person set up a second factor again.
4. Look through the API tokens, because the command keeps them. Revoke each one that you do not know.

Before it changes anything, the command makes sure that it can remove the key. If it cannot, for example because root
runs it, it refuses and changes nothing. It removes the second factors first and the key last. If it stops in between, run it again. If it
names a fault, such as a directory in the place of the key file, correct that first.

It keeps the key while a second factor is left. It also keeps the key while another program reads `state.sqlite`, because
`state.sqlite-wal` can then hold older copies of the second factors. Stop that program, and run the command again. The
next second factor that somebody sets up makes a new key.

An archive from before the command holds the old second factors, and one with a passphrase can hold the old key. So run
`tadoru accounts totp-off --all` again after a restore of such an archive.

## What a removal leaves in the file

A removed account, a new password, a logout, a session that ran out and a revoked token remove
rows from `state.sqlite`. The verifier of a password lets somebody guess the password offline, so
the server zeroes each copy of a removed row that it can reach. Three things hold, at three
moments:

- When the change answers, the row is gone, and nothing reads it again.
- At the same moment, the space of the row and every page that the change freed hold zeros. A
  backup after the change copies those zeros.
- Then the server folds the change into the file and empties `state.sqlite-wal`, so no older copy of
  the page stays in the two files.

A program that reads the file at that moment, such as a `tadoru accounts` command beside the
server, can hold the last step. The change still answers. The server retries at its start and every
minute. Until a retry ends it, `dns_auth_log_cut_pending` reads 1. When its own change waits for the
step, `tadoru accounts` says so on standard error, and `tadoru restore` in its report, each with the
reason. While a reader holds the file, the log grows only by the writes of the accounts, such as a
login. At the next reset of the log after it, SQLite keeps at most 1 MiB of the log on the disk.

The last step pauses the writes of the accounts. It copies the log into the file and syncs both,
as SQLite does on its own every 1000 pages. A request that reads an account waits for it, on a
thread of its own, so it holds none of the workers that answer DNS. DNS answers that need only a
worker go on, and work that needs a thread of its own, such as a DNSSEC validation, can wait where
every such thread is busy. At most 16 reads run or wait for a thread at once, and the rest wait for
one of those places. The reads of one request wait 3 seconds in all. Past that, the request
answers 503 `accounts-busy` and changes nothing. The copy is what the log held since the last step,
which is small unless a reader held the file for long.

Some copies stay, by design or because only a rewrite of the file clears them:

- The unused space inside a page that stays in use can keep a copy of a removed row. A rewrite of
  the file with the server stopped clears it: `tadoru rewrite --only state`, as
  [The command line](cli.md#tadoru-rewrite) says.
- A file that an older build wrote keeps what its deletions left in its free pages.
- An archive keeps what the part `auth` held at the end of the backup's copy of it, as
  [Backup and restore](backup.md#what-is-in-the-archive-and-what-is-not) says.
- The history of the accounts keeps each account name, the name of each actor, each display name
  that a change recorded, and the identifier of each token. It also keeps the address that each change
  came from, and the public id of the session or token that made it. Each login and logout
  has a row too, with its time and its address. A removal does not erase them, so
  `GET /api/accounts/history` can still say who removed whom.
- The blocks of the disk can keep old bytes after the file changes. That is outside the server.

## Locked out

The last administrator who can log in is not demoted, not removed, and not left without a
usable password. There is no file to repair that from.

If you are locked out anyway, there are two ways back. Use
`tadoru accounts password <name> --password-file ./passphrase`, which needs no current
password, no credential, and no stopped server. Or, for a server nobody can administer at
all, let a start write a setup token and redeem it. Both ways end the sessions and the API tokens
of the account, as every new password does.

A new password from the command leaves the second factor on. If the phone and the recovery codes are lost, run
`tadoru accounts totp-off <name>` on the host, as [Take a second factor away](#take-a-second-factor-away) says.

Give that redemption the name you cannot log in as. It mends that account rather than
refusing the name: the same account, the same history, and a new password. Give it another
name instead, and you get a second administrator beside the one you cannot use. If the account has a second factor,
the redemption takes it and its recovery codes away, so the new password alone opens the account.

A state root of an older build, which kept the accounts in a file of its own, `auth.sqlite`, is
the other way to lose the accounts. This build never reads that file, and a start logs one
warning that names it. The start makes the part `auth` empty and writes a setup token. Add each
account again with `tadoru accounts add`, then delete the old file and each file beside it whose
name begins with `auth.sqlite.`. Those are copies that a rewrite by the older build left, and a
copy can stay without the old file, so no later warning names it.

### An administrator of a login provider

This version has no login through a provider yet. The rules are here because the server already follows them for a state
file that has such a login.

An account can have the role `admin` of its own and no password, because the person logs in through a provider. While the
login of that person counts, the server writes no setup token. A role `admin` that comes from a group does not count for
this.

Sometimes the server cannot judge such a login: before it compared the settings of the provider after a start, while a
change of these settings runs, or when its clock is more than 5 minutes behind the last login. Then it writes no setup token and removes none. A setup token
that is there answers 401 with the reason, and the log says the same.

If the provider breaks, no token helps you, because the server still counts that administrator. Set a password on the
host with `tadoru accounts password <name> --password-file ./passphrase`.

A login counts for a number of days. After the last one ran out, a start writes a setup token again. A change of an
account through the API does the same.

The last administrator with a password stays, whatever a provider does. A provider can be down tomorrow.

The days follow the clock of the server. If the clock goes back by days, a login that ran out can count again until the
clock reaches its end once more. If you do not want to wait, turn the account off.
