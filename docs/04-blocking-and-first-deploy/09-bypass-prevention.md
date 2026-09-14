# Bypass Prevention

## What

Three small answers that keep a client asking this server rather than somebody else's.

The first is the Mozilla canary domain. Firefox asks for `use-application-dns.net`, and an
NXDOMAIN answer tells it the network filters DNS, so it keeps using the resolver it was given.

The second is optional: refusing the names Apple's Private Relay uses to start up, which turns
Private Relay off for this network.

The third is a paragraph rather than a feature. A client with a resolver written into it
walks past all of this. The answer to that is a firewall rule rather than a DNS record.

## Why

Blocking that a browser can switch off is blocking that stops working after an update. Firefox
turns on DNS over HTTPS by itself in some countries, and a phone with Private Relay sends its
lookups to Apple. In both cases the house policy applies to a resolver nobody in the house runs.

Mozilla published the canary domain for exactly this ([their
documentation](https://support.mozilla.org/en-US/kb/canary-domain-use-application-dnsnet)).
A filtering resolver answers NXDOMAIN, and Firefox then leaves its own resolver off. It is
one name and one answer, and it is the difference between blocking that holds and blocking
that a browser update ends.

## Spec

No RFC for the canary. The relevant standards work is
[RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462), Discovery of Designated Resolvers,
which phase 08 uses to advertise this server's own encrypted endpoints.

### The Mozilla canary domain

`use-application-dns.net` is answered NXDOMAIN for every type, and it is answered before any
group's policy.

NXDOMAIN because that is the answer Mozilla documents and the answer other filtering
resolvers send. What Firefox reads is a negative answer, so a NODATA answer with no
address carries the same information. Review was right that the first draft claimed NODATA
carries no signal. NXDOMAIN is still the choice. It is the shape every write-up about this
feature names, and the one somebody comparing two resolvers expects.

The answer carries no SOA, so nothing negative about it is cached, and it has no lifetime to
report. The first draft claimed a two second lifetime, which a negative answer with no SOA cannot
carry (`04-blocking-responses.md`). A client asks again, and this answer costs a map lookup.

`canary = true` in `blocking.toml`, on by default, and a group can set `canary = false` for itself.
An operator running Ariadne without blocking turns it off globally, because a resolver that filters
nothing has no business claiming otherwise.

The switch is the only way to turn it off. An allow entry does not, and neither does a
bypassed client, a group with `blocking = false`, or the global disable timer. Review
found that hole. This answer is not about one name being blocked. It is about which
resolver a browser uses, and a broad allow rule written for something else must not switch
it off.

That is a deliberate exception to the order in `06-client-groups.md`, and it is the only
one. The log row says `block_origin = "canary"` with no list and no rule. So "why did
Firefox stop using DNS over HTTPS" has an answer in the log.

### Apple Private Relay

Off by default, and one setting turns it on:

```toml
private_relay = "block"     # or "allow", which is the default
```

`block` answers NXDOMAIN for `mask.icloud.com` and `mask-h2.icloud.com`. That is what
Apple documents for a network that does not want Private Relay ([their
documentation](https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/)).
A device then falls back to ordinary DNS, and this server's policy applies.

Off by default for a reason worth writing down. Private Relay is a feature people pay for, and a
server that quietly breaks it is a server somebody debugs for an afternoon. So the operator turns
it on. The log row then says `block_origin = "private-relay"` for every answer it gives.

It follows the canary's precedence rather than the group order: on means on, and an allow entry
does not undo it. A group turns it off for itself with `private_relay = "allow"`, which is the same
shape the canary uses.

### What is deliberately not here

**`_esni` names.** Encrypted Server Name Indication was replaced by Encrypted Client Hello, and
the `_esni` TXT lookup no longer happens. Blocking a name nothing asks for is a rule that only
costs somebody a puzzle later. Nothing here touches it.

**`resolver.arpa` and Discovery of Designated Resolvers.** RFC 9462 is how a client finds the
encrypted endpoints of the resolver it is already using. Blocking it stops a client from
upgrading to **this** server's encrypted endpoints, which is the opposite of the point. Phase 08
answers it with this server's own endpoints, and this phase leaves it alone.

**Chrome's automatic upgrade.** Chrome upgrades to encrypted DNS only where the resolver it was
given appears in its own provider list. A homelab address never does, so nothing is needed here.

### The bypass this cannot answer

A television with `8.8.8.8` compiled into it never asks this server anything. Neither does a
phone using a resolver its owner typed in, or an application shipping its own.

The answer is a firewall rule on the router: redirect or refuse outbound port 53, 853 and the
known DNS over HTTPS endpoints. That is the router's job and not this server's, and this file
says so plainly rather than pretending a DNS server can enforce it.

`11-first-deploy-safety.md` is where the listening and access rules of a first deploy
live. The manual page for this phase names the firewall rule as a step an operator takes
outside Ariadne.

### One place, one table

The three built-in answers are one small table in the code rather than entries in a
blocklist. They are not a list an operator curates, and they carry their own origin in the
log. A list entry for them is one an update removes.

The table is read before the group's policy, and only its own settings turn it off. That is the
reverse of the first draft, which let an allow entry win. Review was right: these three answers are
about which resolver a client uses, and a rule written about advertising must not decide that.

An operator who really wants the canary answered normally for one group writes `canary = false` on
that group. One switch, in the place where somebody looking for it will read it.

## Design

Crate `pipeline`, beside the blocking test.

```rust
/// The names this server answers about itself rather than from a list.
enum BuiltIn {
    /// Mozilla's canary domain, answered NXDOMAIN so Firefox keeps the resolver it was given.
    Canary,
    /// Apple Private Relay's start-up names, answered NXDOMAIN where an operator asked.
    PrivateRelay,
}

/// Which built-in rule covers this name, if any.
fn built_in(name: &Key, settings: &Blocking) -> Option<BuiltIn>;
```

The names are compiled in as reversed, length-prefixed keys, the same shape
`01-blocklist-engine.md` compiles a list into. So the comparison is the comparison every other
rule uses, and adding a fourth name later is one line rather than a new mechanism.

`BuiltIn` answers NXDOMAIN whatever the group's mode says. The mode is about how to answer for a
blocked name, and these three are about a signal a client reads. An address answer for the canary
carries no signal, so it is not a choice this offers.

## Tasks

- [ ] `use-application-dns.net` answered NXDOMAIN for every type, with no SOA, with `canary` in
      `blocking.toml` defaulting to true and a per-group `canary`.
- [ ] `mask.icloud.com` and `mask-h2.icloud.com` answered NXDOMAIN where `private_relay =
      "block"`, defaulting to `allow`.
- [ ] `block_origin` values `canary` and `private-relay`, and no list or rule beside them.
- [ ] Both settings with their rows in `manual/configuration.md`.
- [ ] The built-in table read before the group's policy, so no allow entry, bypass, group switch
      or disable timer turns it off. Only `canary` and `private_relay` do.
- [ ] `manual/blocking.md` explains the canary, Private Relay, and the firewall rule this cannot
      replace. It also says that `_esni` and `resolver.arpa` are deliberately untouched.

## Testing

- **The canary answers NXDOMAIN** for A, AAAA and TXT, with no SOA and no lifetime, whatever the
  blocklists hold.
- **`canary = false` sends it upstream**, and the answer is whatever the upstream says.
- **The canary is not a blocklist entry.** With every source disabled, it still answers NXDOMAIN.
- **An allow entry does not beat the canary**, and neither does a bypassed client, a group with
  `blocking = false`, or the disable timer. Each is a test of its own.
- **A per-group `canary = false` does turn it off**, for that group and no other.
- **Private Relay is allowed by default.** Both names resolve normally with no setting.
- **`private_relay = "block"` answers NXDOMAIN** for both names and for every type.
- **The log names the origin.** A canary row says `canary`, a Private Relay row says
  `private-relay`, and neither carries a list.
- **`resolver.arpa` is untouched.** A query for it is forwarded like any other name, which is
  what phase 08 needs.
- **`_esni` is untouched**, which is a test that nobody added a rule for it later.
- **A `dig` against a running server:**

```bash
# The canary, which Firefox reads as "this network filters DNS".
dig @127.0.0.1 use-application-dns.net A

# Private Relay, refused only where the operator asked for that.
dig @127.0.0.1 mask.icloud.com A +short
```

## References

- `04-blocking-responses.md` - the shape of a synthesized answer, and why it carries no SOA.
- `06-client-groups.md` - the allow entries that beat a built-in rule.
- `11-first-deploy-safety.md` - the listening and access rules of a first deploy.
- [Mozilla's canary domain](https://support.mozilla.org/en-US/kb/canary-domain-use-application-dnsnet) -
  what the NXDOMAIN answer means to Firefox.
- [Apple's Private Relay network guidance](https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/) -
  the two names, and what refusing them does.
- [RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462) - Discovery of Designated Resolvers,
  which phase 08 answers rather than blocks.
