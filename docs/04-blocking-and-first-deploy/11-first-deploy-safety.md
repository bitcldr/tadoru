# First Deploy Safety

## What

Four rules that make a box on a home network safe on the day it is plugged in.

It listens where it is told and nowhere else. It offers recursion to the networks it was told
about and refuses everybody else. It refuses an answer from the internet that points at a private
address. And it answers the private reverse zones itself, so nothing about the inside of the house
leaves it.

None of these is a feature an operator asks for. They are the difference between a first deploy
and an incident.

## Why

An open resolver on the internet is found and abused in hours. The abuse is amplification: a
forged query with a victim's source address, and a large answer sent to the victim. A homelab box
with a public address and recursion for everybody is a weapon somebody else fires.

Rebinding is the mirror image. A name on the internet answers with `192.168.1.1`. A
browser then connects to it as the site's own server. A page on the internet ends up
talking to the router. The answer costs nothing to refuse and it is the defense every
resolver has.

The reverse zones are a privacy leak rather than an attack. A query for
`10.0.0.5.in-addr.arpa` sent to the root servers tells a stranger the shape of a private
network. There is no answer out there to find either.

Phase 05 is where the resolver and its rate limits live, and phase 04 is the deploy. Review of
the plan moved these four rules forward for that reason, and this file is where they land.

## Spec

Three documents carry these rules. [RFC
5358](https://datatracker.ietf.org/doc/html/rfc5358) is about not being an amplifier. [RFC
6303](https://datatracker.ietf.org/doc/html/rfc6303) lists the locally served zones. [RFC
6761](https://datatracker.ietf.org/doc/html/rfc6761) has the special names every resolver
answers itself.

### Where it listens

The default `listen` is `127.0.0.1:5300`, which is loopback and an unprivileged port
(`03-config-store-and-api/02-config-files.md`). A first start therefore answers the machine it
runs on and nothing else.

A wildcard address is refused. `0.0.0.0:53` and `[::]:53` are not values this server accepts,
which the configuration reader already enforces. An operator names the addresses they mean, one
at a time.

Two reasons, and the second is the one people forget. A wildcard binds to an address the machine
gains later, so a laptop that joins a public network starts answering on it. And a wildcard
listener cannot say which address a query arrived on, which is what `05-client-identity.md` needs
for its `arrived_on` selector.

Port 53 needs a privilege the service account does not have. `13-packaging-basics.md` owns that: the
platform grants `CAP_NET_BIND_SERVICE`, and this server never runs as root or drops privileges of its
own.

### Who gets recursion

```toml
# node.toml, because a listening machine's own clients are node-local.
allow_recursion = [
  "127.0.0.0/8", "::1/128",
  "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
  "169.254.0.0/16", "fe80::/10", "fc00::/7",
]
```

Those are the defaults. A query from anywhere else is answered REFUSED.

What the list guards is work this server does on somebody's behalf. Three kinds of query, and they
are not the same:

| Query                                     | Needs the list  |
| ----------------------------------------- | --------------- |
| A name in a local zone                     | No              |
| A name this server has to ask upstream     | Yes             |
| A name already in the cache                | Yes             |

A cached answer needs the list as much as an upstream one does. It is the same work with
the cost already paid. Answering it for a stranger answers a question they had no right to
ask. Review found the first draft leaving that boundary unclear.

Local zone data is different. This server holds it, and refusing it protects nothing.

The RA bit is clear in a refusal, because recursion is exactly what this client is not
offered. A refusal with RA set says "recursion available" and then declines to do it. That
is a mixed message a client's own diagnostics repeat back to its user.

REFUSED rather than silence. A refusal is smaller than the query that caused it, so it is not
amplification. It also tells a misconfigured client on the operator's own network the truth. Silence
is indistinguishable from a broken server, and an operator debugging one loses an evening to it.

The defaults are not every address a home network uses, and review was right to say so. A
house with a routed IPv6 prefix from its provider has global addresses on the inside, and
no default list can guess which prefix. An operator with IPv6 from an internet provider
adds their `/56` or `/64`. The manual page says so beside the setting, rather than leaving
them to find out from a REFUSED.

Rate limiting is phase 05. This list is the part that cannot wait, because it is what stops the
abuse rather than slowing it down.

### Answers that point inside

```toml
# server.toml, because it is about answers rather than about this machine.
rebind_protection = true              # the default
rebind_allow = ["nas.example.com"]    # names whose private answers are expected
```

An answer from outside this server's own zones is refused where a record the question reaches holds
an address in one of these ranges:

| Range                                             | What it is                    |
| ------------------------------------------------- | ----------------------------- |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`   | Private IPv4                  |
| `127.0.0.0/8`, `::1/128`                          | This host                     |
| `169.254.0.0/16`, `fe80::/10`                     | Link-local                    |
| `fc00::/7`                                        | Unique local IPv6             |
| `::ffff:0:0/96` holding any of the above           | An IPv4 address in IPv6 clothing |

`0.0.0.0` and `::` are **not** in that list, and review found the first draft refusing
them. A filtering upstream answers `0.0.0.0` for a name it blocks, which is what this
server's own `zero` mode does (`04-blocking-responses.md`). Refusing it turns every
blocked answer from an upstream into SERVFAIL.

Only the records the question reaches are inspected: the addresses at the end of the chain
the question follows, found the way `08-cname-cloaking.md` follows it. An answer can carry
a record about an unrelated name. Refusing a whole answer for one of those is the defect
review found in that file.

The check runs before the answer reaches the cache. A refused answer is never stored,
which is what "the next query tries again" needs. The pipeline's own fetch path admits
records to the cache today. Review found that ordering. It is the difference between the
rule working and the rule looking as if it works.

Refused means the answer is dropped and the query is answered SERVFAIL, with the name and the address
in the log.

Three things are deliberately outside this rule. A local zone answers whatever an operator wrote,
because a private address is the whole point of `nas.home.arpa`. A name in `rebind_allow` is an
operator saying they know. And a reverse zone answer is a name rather than an address, so nothing
here applies to it.

### The zones this server answers itself

[RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) lists the zones a resolver
answers locally rather than sending to the root. This server holds each one as an empty
zone. That is a zone with a SOA and an NS record at the apex and nothing else.

| Zone                                                | Covers                          |
| --------------------------------------------------- | ------------------------------- |
| `10.in-addr.arpa`                                   | Private IPv4                    |
| `16.172.in-addr.arpa` to `31.172.in-addr.arpa`      | Private IPv4                    |
| `168.192.in-addr.arpa`                              | Private IPv4                    |
| `0.in-addr.arpa`, `127.in-addr.arpa`                | This host and the zero network  |
| `254.169.in-addr.arpa`                              | Link-local IPv4                 |
| `2.0.192.in-addr.arpa`, `100.51.198.in-addr.arpa`, `113.0.203.in-addr.arpa` | The documentation networks |
| `255.255.255.255.in-addr.arpa`                      | Broadcast                       |
| `0.0.0.0.in-addr.arpa`                              | The unspecified address         |
| `d.f.ip6.arpa`                                      | Unique local IPv6               |
| `8.e.f.ip6.arpa` to `b.e.f.ip6.arpa`                | Link-local IPv6                 |
| `0.ip6.arpa` for `::` and `::1`                     | The unspecified and loopback addresses |
| `8.b.d.0.1.0.0.2.ip6.arpa`                          | The IPv6 documentation prefix   |

Review found the first draft missing seven of those, and it also found the answer wrong.
An empty zone is a zone, so a query inside it answers the way `10-local-zone-lite.md`
says: A name that is not there answers NXDOMAIN with the SOA. The apex asked for a type it
does not hold answers NODATA with the SOA. The apex asked for its SOA or its NS answers
that record. "NXDOMAIN for everything" refuses the apex's own SOA, and the apex is a name
that exists.

The names of [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) are answered as well:

| Name                        | Answer                                                    |
| --------------------------- | --------------------------------------------------------- |
| `localhost` and any name under it | `127.0.0.1` and `::1` for the address types, NODATA for others |
| `test` and any name under it | NXDOMAIN                                                  |
| `invalid` and any name under it | NXDOMAIN                                                 |

Names **under** `localhost` matter: `db.localhost` is a loopback name too, and section 6.3 of that
document says a resolver answers it the same way. Review found the first draft covering only the
apex.

`localhost` is the one name an operator's own zone cannot take over. A zone answering it
with anything but a loopback address breaks what every program assumes. A revision holding
one is refused. Everything else in both tables is an operator's to override, and
`12-reverse-forwarding.md` is how the reverse zones go to a router instead.

`local_zones = true` in `server.toml` is the default. Turning it off sends these queries upstream,
which is a choice an operator makes with a reason and not by accident.

### What this cannot do

The firewall is not here. A client with its own resolver ignores every rule in this file, and the
answer is a rule on the router (`09-bypass-prevention.md`).

Neither is the privilege drop, the systemd unit or the container, which are
`13-packaging-basics.md`. This file is about what the server answers, and that file is about how
it starts.

## Design

Crates `config` for the settings and `pipeline` for the three tests.

```rust
/// Who may ask this server to resolve something for them.
pub struct Recursion {
    allowed: Vec<IpNet>,
}

impl Recursion {
    /// Whether this client gets recursion. A local zone answer does not ask.
    pub fn allows(&self, client: &IpAddr) -> bool;
}

/// The ranges an answer from outside must not point into.
pub struct Rebinding {
    on: bool,
    allowed: Names,
}

impl Rebinding {
    /// Whether this answer is one to refuse, and which record made it so.
    pub fn refuses<'a>(&self, answer: &'a Answer<'a>) -> Option<&'a Record>;
}
```

`Recursion::allows` is one pass over a handful of prefixes, which is the same shape
`05-client-identity.md` uses for its subnet selectors. The two lists are separate values with
separate meanings, so nothing has to guess whether a client is known or trusted.

The locally served zones are compiled `Zone` values from `10-local-zone-lite.md`, built once at
start with a synthetic SOA. So there is one lookup path for a name this server answers itself,
whether an operator wrote the zone or this list did.

`Rebinding::refuses` returns the offending record, so the log line names the address rather than
saying an answer was refused.

## Tasks

- [ ] `allow_recursion` in `node.toml` with the loopback and private defaults, and its row in
      `manual/configuration.md`. The manual says an operator with global IPv6 adds their prefix.
- [ ] A query needing recursion, cached or not, refused for a client outside the list, with RA
      clear. Local zone data answered anyway.
- [ ] `rebind_protection` and `rebind_allow` in `server.toml`, with the range table above and the
      IPv4-in-IPv6 form.
- [ ] The rebinding check running before the answer reaches the cache, over the records the question
      reaches rather than every record in the answer.
- [ ] A refused answer dropped rather than cached, and the query answered SERVFAIL with the name and
      the address in the log.
- [ ] The RFC 6303 zones as empty zones with an apex SOA and NS, and the RFC 6761 names including
      those under `localhost`, behind `local_zones`.
- [ ] An operator's own zone taking precedence, except for a zone that answers `localhost` as
      anything other than loopback, which is refused.
- [ ] `ariadne_refused_total{reason}` as a counter, so an operator sees a scan rather than guessing.
- [ ] `manual/install.md` gains the safety paragraph: the defaults, what opening the LAN address
      means, the IPv6 prefix an operator adds, and the firewall rule this does not replace.
- [ ] `manual/troubleshooting.md` gains the two refusals an operator meets: REFUSED for a client
      outside the list, and SERVFAIL for a rebinding answer.

## Testing

- **A first start answers loopback only.** The default configuration binds `127.0.0.1:5300` and
  nothing else.
- **A wildcard listen address is a refused revision**, which the configuration reader already does,
  and this test holds it.
- **A client inside the list gets recursion**, and one outside gets REFUSED with RA clear.
- **A cached answer needs the list too.** Warm the cache from an allowed client, then ask as a client
  outside the list, and assert REFUSED rather than the cached answer.
- **A local zone answers a client outside the list**, because that answer needs no recursion.
- **A refusal is not larger than the query.** Measure both, which is the property that makes REFUSED
  safe.
- **A private address in an answer for a public name is refused**, with SERVFAIL and a log line
  naming the record.
- **A refused answer never reaches the cache.** Ask twice and assert the upstream was asked twice,
  and assert the cache holds nothing for that name.
- **An unrelated private record in an answer is not refused.** An answer whose chain ends at a public
  address is served, even where another record in it holds a private one.
- **An upstream answering `0.0.0.0` is not refused**, which is what a filtering upstream does for a
  name it blocks.
- **An IPv4 address inside an IPv6 answer is caught**, in the `::ffff:` form.
- **`rebind_allow` lets a named exception through**, and only that name.
- **A local zone's private addresses are never refused**, whatever the rebinding setting says.
- **Each empty zone answers as a zone.** Its apex answers a SOA, a name inside it answers NXDOMAIN
  with the SOA, and the apex asked for A answers NODATA.
- **`localhost` and `db.localhost` both answer loopback**, and `something.test` answers NXDOMAIN.
- **A zone that answers `localhost` as a non-loopback address is refused.**
- **An operator's own reverse zone wins** over the built-in one for the same name.
- **`local_zones = false` sends a private reverse query upstream**, which is the escape hatch.
- **The counter counts.** A scan from outside the list moves `ariadne_refused_total`.
- **`dig` against a running server:**

```bash
# From an address outside the list, refused.
dig @192.0.2.1 example.com A          # REFUSED, RA clear

# A private reverse name, answered here rather than at the root.
dig @127.0.0.1 -x 10.0.0.5            # NXDOMAIN with a SOA

# The empty zone's own apex.
dig @127.0.0.1 10.in-addr.arpa SOA +short

# localhost, and a name under it.
dig @127.0.0.1 localhost A +short     # 127.0.0.1
dig @127.0.0.1 db.localhost A +short  # 127.0.0.1
```

## References

- `09-bypass-prevention.md` - the firewall rule this file cannot replace.
- `10-local-zone-lite.md` - the zone type the locally served zones are built from.
- `12-reverse-forwarding.md` - sending the private reverse zones to a router instead.
- `13-packaging-basics.md` - binding port 53 and dropping privileges.
- `03-config-store-and-api/02-config-files.md` - `node.toml`, its defaults, and the refused
  wildcard.
- `05-client-identity.md` - the other list of prefixes, and why the two are separate.
- [RFC 5358](https://datatracker.ietf.org/doc/html/rfc5358) - not being an amplifier.
- [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) - the locally served zones.
- [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) - `localhost` and the other special
  names.
