# Reverse and Suffix Forwarding

## What

Sending some names to a resolver of the operator's choosing rather than out to the internet.

Two cases, and both are about the router. A forward suffix, so `home.lan` goes to the box that
knows the DHCP names. And the private reverse zones, so `dig -x 192.168.1.42` gets the router's
answer rather than the NXDOMAIN `11-first-deploy-safety.md` gives.

This is the stretch feature of phase 04. It can slip to phase 05 with the resolver, and
the last section says what that costs.

## Why

Until phase 13 this server does not run DHCP, so it does not know that `192.168.1.42` is the
kitchen tablet. The router does. Forwarding the names the router owns is the difference between a
house whose devices have names and a house where they have addresses.

The reverse direction is the one people notice. Every tool that prints a name for an
address asks a PTR question. A network where those all fail is harder to read than it was
before Ariadne arrived.

## Spec

The relevant document is
[RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303), which is what
`11-first-deploy-safety.md` implements and what this feature overrides on purpose.

### A forwarder is a suffix and a destination

```toml
# blocking.toml holds the policy, and this is resolution, so it is server.toml.
[[forward]]
suffix = "home.lan"
to = ["192.168.1.1"]

[[forward]]
suffix = "1.168.192.in-addr.arpa"
to = ["192.168.1.1"]
```

A query whose name is inside a suffix goes to the addresses in `to` and nowhere else. The answer
is used as it comes back, cached like any other answer, and returned with the AA bit clear.

The longest matching suffix wins, so a forwarder for `1.168.192.in-addr.arpa` and one for
`in-addr.arpa` can both exist and the specific one decides.

`to` takes more than one address, and they are tried in the order the resolver's own policy tries
upstreams (`02-forwarder-and-cache/01-upstream-client.md`). A router that does not answer means
SERVFAIL for that suffix, and the log line names the forwarder rather than saying an upstream
failed.

### Four classes, in one order

A name is answered by the first class that covers it:

1. An operator's own zone (`10-local-zone-lite.md`).
2. A forwarder.
3. A built-in empty zone (`11-first-deploy-safety.md`).
4. The ordinary upstream list.

Review found the first draft using one zone lookup for classes 1 and 3, which cannot express that
order: a forwarder has to beat the built-in reverse zones and lose to an operator's own. So the two
kinds of zone are separate classes, and the lookup asks them in turn.

An operator's zone and a forwarder for the **same apex** is a refused revision, and the message names
both. Two answers for one name is a mistake somebody makes once.

A forwarder for a name **inside** an operator's zone is refused as well, and for a different reason.
A zone holds every name below its apex until something delegates part of it away, and this build has
no delegations (`10-local-zone-lite.md`). So a forwarder for `iot.home.arpa` under a zone for
`home.arpa` is asking for a delegation this phase cannot express. Phase 09 is where that becomes a
zone with an NS record in it.

A forwarded query keeps the rules an ordinary one keeps. The recursion list of
`11-first-deploy-safety.md` applies, because asking a router on somebody's behalf is still work done
for them. A query with RD clear is not forwarded, because that client asked for no recursion at all.
Review found both missing.

### A forwarder that points at this server is refused

A destination that is one of this machine's own listening endpoints is refused. The comparison is the
whole endpoint, address and port, because `127.0.0.1:5300` and `127.0.0.1:53` are different servers
on one machine.

Where that check runs matters, and review found the first draft putting it in the wrong
place. `server.toml` is a shared file and the listeners are node-local
(`00-project/05-storage-layout.md`). A generation cannot be refused for naming an address
that is this node's own. The check therefore belongs in the preflight that runs before a
generation becomes current on **this** node. That is where
`03-config-store-and-api/04-command-write-path.md` already binds what a new generation
needs.

What no check catches is a loop with one end elsewhere: a router that forwards `home.lan` back to
Ariadne, or a NAT rule that sends this server's own query back to it. The log says a forwarder timed
out, and the manual page says to look at the router.

### DNSSEC, and what phase 07 has to know

A forwarded private zone is unsigned data from a zone that does not exist in the public tree. A
validating resolver that treats it as bogus answers SERVFAIL for every name in it.

So a forwarder carries its own DNSSEC policy:

```toml
[[forward]]
suffix = "home.lan"
to = ["192.168.1.1"]
dnssec = "insecure"     # or "validate", which is the default
```

`insecure` means this suffix is not validated, because the operator says it is a local zone with no
chain to the root. `validate` is the default, so a forwarder to a resolver that serves public names
keeps its guarantees.

That is a setting rather than an automatic rule, and review was right to insist. Treating
every forwarded suffix as insecure turns off validation for a public signed suffix
somebody forwards for a different reason. A negative trust anchor ([RFC
7646](https://datatracker.ietf.org/doc/html/rfc7646)) is also a different mechanism. It is
a temporary answer to a broken chain rather than a permanent statement about a private
zone.

Phase 07 reads this setting rather than inventing a rule of its own.

### The cache and the generation

Answers from a forwarder go in the cache like any other answer. The cache key already
moves with the upstream list. Two upstreams can answer one name differently, so an answer
from the old list is not an answer under the new one
(`03-config-store-and-api/07-hot-reload.md`).

The whole map from suffix to destination is part of that identity, not only the ordinary list. A
change to one forwarder therefore moves the generation, and the answers cached under the old map stop
being found. Nothing has to purge the cache, which is the property ADR-004 buys.

The map of queries in flight moves with it, for the reason the pipeline already gives about the
ordinary list: a waiter must not receive an answer that a different destination produced. Review
found the first draft leaving the in-flight map behind and the identity naming only the upstream
list.

### The stretch, and what slipping costs

Phase 04's scope control names this feature as the first thing to drop
(`00-phase.md`). What a house loses without it is one thing: names for the machines the router
knows about, until phase 13 makes this server the one that knows.

What it does not lose is safety. The private reverse zones still answer NXDOMAIN here rather than
leaking to the root, because that is `11-first-deploy-safety.md` and it does not depend on this.

So the honest order is: safety first, forwarding second, and a deploy with the second missing is a
deploy that works with addresses instead of names.

## Design

Crate `pipeline`, in the routing step, and crate `config` for the settings.

```rust
/// Where a name goes, once the zones have had their turn.
pub struct Forwarders {
    /// Suffixes with their own forwarder, longest first.
    by_suffix: Vec<(Name, Arc<Forwarder>)>,
    /// The DNSSEC policy per suffix, read by phase 07.
    dnssec: Vec<Dnssec>,
}

impl Forwarders {
    /// The forwarder for this name, or `None` for the ordinary list.
    pub fn for_name(&self, name: &Name) -> Option<&Arc<Forwarder>>;
}
```

The revision sorts `by_suffix` by label count as it is built. The first suffix that matches is
therefore the longest one. A homelab has one or two forwarders, so the scan is two comparisons.

`Forwarder` is the type the pipeline already builds for the ordinary upstream list, and it is private
to that crate today. Review found the first draft naming an `Upstreams` type that does not exist. So
this feature makes one `Forwarder` per suffix, built where the policy is built, and the type stays
inside `pipeline`.

One per suffix rather than one shared, because a `Forwarder` holds the health and the
latency of its own destinations. A router that is slow must not make a public upstream
look slow, and a shared value averages the two.

The routing step asks four questions in the order above. That is two added branches in the step that
already chooses between a zone and the resolver.

## Tasks

- [ ] `[[forward]]` in `server.toml` with `suffix`, `to` and `dnssec`, with rows in
      `manual/configuration.md`.
- [ ] `Forwarders` and `for_name`, sorted by label count, with the longest suffix winning.
- [ ] One `Forwarder` per suffix, with its own health and latency state, inside `pipeline`.
- [ ] The four classes in order: an operator's zone, a forwarder, a built-in empty zone, the ordinary
      list.
- [ ] The two refusals: a forwarder for an apex a zone already holds, and a forwarder for a name
      inside a zone.
- [ ] The recursion list and the RD bit honored for a forwarded query.
- [ ] The self-loop check, comparing whole endpoints, in the node-local preflight rather than in
      shared validation.
- [ ] The suffix-to-destination map in the cache identity, with the in-flight map moving with it.
- [ ] `dnssec` per forwarder, defaulting to `validate`, for phase 07 to read.
- [ ] SERVFAIL for a suffix whose destinations do not answer, with the forwarder named in the log.
- [ ] `manual/configuration.md` gains the forwarder settings. `manual/troubleshooting.md` gains the
      timeout an operator meets where the router is the problem.

## Testing

- **A name in a forwarded suffix goes to its forwarder** and nowhere else. Point the ordinary upstream
  at a server that fails the test on any question at all.
- **The longest suffix wins**, with two forwarders that both match.
- **The four classes hold their order.** An operator's zone beats a forwarder, a forwarder beats the
  built-in reverse zone, and the ordinary list answers what nothing else covers.
- **Both refusals refuse.** A forwarder for a zone's own apex, and one for a name inside a zone, each
  naming both sides.
- **A client outside the recursion list is refused for a forwarded name**, and a query with RD clear
  is not forwarded.
- **A forwarder pointing at this server is refused**, comparing address and port. The refusal comes
  from the preflight on this node rather than from shared validation.
- **A slow router does not slow a public upstream.** Two suffixes, one slow destination, and the
  latency of the other is unchanged.
- **A forwarder that does not answer is SERVFAIL**, and the log names it.
- **Changing a forwarder moves the cache generation**, and a query in flight under the old map is not
  answered from the new one.
- **An answer from a forwarder has the AA bit clear**, because this server is not authoritative for
  it.
- **`dnssec = "insecure"` is carried through to the resolver's policy**, which phase 07 reads. This
  phase asserts the value reaches it rather than what validation does with it.
- **`dig` against a running server:**

```bash
# A name the router owns.
dig @127.0.0.1 tablet.home.lan A +short

# The reverse, from the router rather than from the built-in zone.
dig @127.0.0.1 -x 192.168.1.42 +short
```

## References

- `11-first-deploy-safety.md` - the locally served zones this overrides.
- `10-local-zone-lite.md` - the zones that beat a forwarder.
- `02-forwarder-and-cache/01-upstream-client.md` - the client a forwarded query uses.
- `03-config-store-and-api/07-hot-reload.md` - the cache generation a forwarder takes part in.
- `00-phase.md` - the scope control that names this feature as the first to drop.
- [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) - the locally served zones, and what
  overriding them means.
