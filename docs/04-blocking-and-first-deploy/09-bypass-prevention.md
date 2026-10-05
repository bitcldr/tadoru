# Bypass Prevention

Tracked in [#40](https://github.com/bitcldr/tadoru/issues/40).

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
An operator running Tadoru without blocking turns it off globally, because a resolver that filters
nothing has no business claiming otherwise.

No allow entry turns it off. Review found that hole in the first draft. This answer is not about one
name being blocked. It is about which resolver a browser uses, and a broad allow rule written for
advertising must not decide that.

Three things do turn it off, because each of them is the operator saying "stop filtering": the
global disable switch, a bypass subnet that holds the client, and a group with `blocking = false`.
A server that filters nothing must not tell Firefox that it filters. The kill switch is the case
that matters. An operator runs `tadoru blocking disable` to find out whether this server broke something. An
answer that survives the switch leaves that question unanswerable. ADR-032 says the switch is the
narrow form of `bypass = ["0.0.0.0/0", "::/0"]`, so the two have to mean the same thing here.

The first draft ran the table ahead of all four, and Codex review took it apart. The four are not
one kind of thing. An allow entry is content policy. The other three are the operator withdrawing
the policy. The log row proves the difference: with the table ahead of the switch, a query wrote
`policy = "applied"` while blocking was off.

So this is a step inside the order of `06-client-groups.md` rather than an exception to it: after
the switch, the bypass and the group's own flag, and before the lists and the entries. The log row
says `block_origin = "canary"` with no list and no rule. So "why did Firefox stop using DNS over
HTTPS" has an answer in the log.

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

It sits in the same place in the order as the canary: an allow entry does not undo it, and the
disable switch, a bypass subnet and `blocking = false` all do. A group turns it off for itself with
`private_relay = "allow"`, which is the same shape the canary uses.

`allow` means "treat these two names like any other name" rather than "let them resolve". So a
list that holds `mask.icloud.com` still blocks it under `private_relay = "allow"`, under the
origin of whatever list holds it. Codex review read the first draft of the Testing list as a
promise that the names resolve, and they do not. The setting decides the built-in answer and
nothing else. `canary = false` reads the same way.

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
outside Tadoru.

### One place, one table

The two built-in answers are one small table in the code rather than entries in a
blocklist. They are not a list an operator curates, and they carry their own origin in the
log. A list entry for them is one an update removes.

The table is read before the lists and the entries, and after the three checks that withdraw the
policy. The first draft let an allow entry win, and review was right to reject that: these two
answers are about which resolver a client uses, and a rule written about advertising must not
decide that. The second draft went too far the other way and put the table ahead of the switch
as well.

An operator who wants the canary answered normally for one group writes `canary = false` on that
group. One switch, in the place where somebody looking for it will read it.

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
fn built_in(name: &Name<'_>, group: &Group) -> Option<BuiltIn>;
```

The names are compiled in as wire bytes and parsed where they are compared. `Name` compares
case-insensitively, and `Name::parse` borrows the slice it reads, so the comparison allocates
nothing. The plan said to build a reversed, length-prefixed key for each, the shape
`01-blocklist-engine.md` compiles a list into. A key exists to binary-search a compiled set, and
there is no set here. So three name comparisons are the cheaper shape, and the local zone already
uses that shape.

The parameter is the group rather than the `blocking.toml` settings, for the same reason. Both
settings resolve per group. The binary builds the groups once and resolves both there. A function
that read the file settings has to resolve them again per query.

`BuiltIn` answers NXDOMAIN whatever the group's mode says. The mode is about how to answer for a
blocked name, and these two are about a signal a client reads. An address answer for the canary
carries no signal, so it is not a choice this offers.

A built-in answer is not a `Hit`, and it does not take the `blocked_answer` path. Every method of
`Hit` answers "none" for it: no list holds the name, no operator wrote the rule, and the group's
mode says nothing about it. A third variant of `Hit` carries three fields that are always empty,
plus a fourth answer path inside `Answer::blocked`. So `built_in_answer` is its own short function.

The counter is the one part the two answers share, so it is one function, `count_blocked`, that
both call. Codex review found the copy: the group label follows `store_clients`, and a privacy rule
written twice is a privacy rule that a later change fixes once. The label itself differs, and it is
bracketed so no source id can spell it: `(canary)` and `(private-relay)`.

`block_origin` is where this feature bends a promise, and it is worth naming rather than hiding.
`12-privacy-levels.md` keeps that column through `store_names` off, because its words name a kind of
rule rather than a name. These two words name a name, because each built-in rule has one. Found by
Codex review. The column keeps them anyway, for three reasons. Every Firefox and every Apple device
asks these two names on every network it joins. So the row says which device features are on rather
than what somebody read. The counter already separates the two in aggregate. And the alternative is
a third word meaning "a built-in rule, and which one is not stored". That takes the log's answer to
"why did Firefox stop using DNS over HTTPS" away from the operator most likely to need it.

`private_relay` is a word in the file and a bool in the code. `private_relay = true` reads as
"Private Relay is on", which is the reverse of what the setting does. So the checked field is
`private_relay_blocked`. Two words rather than an enum, because the pair is already the shape a bool
has, and a third answer has nothing to add.

## Tasks

- [x] `use-application-dns.net` answered NXDOMAIN for every type, with no SOA, with `canary` in
      `blocking.toml` defaulting to true and a per-group `canary`.
- [x] `mask.icloud.com` and `mask-h2.icloud.com` answered NXDOMAIN where `private_relay =
      "block"`, defaulting to `allow`.
- [x] `block_origin` values `canary` and `private-relay`, and no list or rule beside them.
- [x] Both settings with their rows in `manual/configuration.md`.
- [x] The built-in table read before the lists and the entries, so no allow entry turns it off, and
      after the switch, the bypass list and the group's flag, which each do.
- [x] The two settings resolved per group where `clients.toml` meets `blocking.toml`, with a test
      on that bridge rather than on either side of it.
- [x] `manual/blocking.md` explains the canary, Private Relay, and the firewall rule this cannot
      replace. It also says that `_esni` and `resolver.arpa` are deliberately untouched.
- [x] Both settings in the `blocking.toml` the installer writes, commented out at their defaults.
- [x] `canary` and `private_relay` in the group of `GET /api/clients`, absent where the group names
      neither, and the word rather than the bool for `private_relay`.

## Testing

Every test below tells a built-in answer from an ordinary name by the upstream. A test service holds
an upstream that reads every query and answers none, and 300 milliseconds to wait for it. A built-in
answer is NXDOMAIN at once, and a name that goes upstream is SERVFAIL after the deadline. Without
that, every test passes on the NXDOMAIN a server with no forwarder gives every name it does not
hold.

A task owns that socket for the life of the test. Codex review found the first version binding a
port and dropping it. Some systems then refuse the packet at once, and the deadline never elapses.
One test asserts the two timings, so the control in every other test means something.

- **An ordinary name spends the deadline and the canary does not.** The one test that proves the
  upstream above is reached, by the clock rather than by the answer code.
- **The canary answers NXDOMAIN** for A, AAAA and TXT, with no SOA and no lifetime, whatever the
  blocklists hold.
- **The canary in capitals is the canary.** `Name` folds ASCII case, and this holds it to that.
- **Every built-in name parses to the name it says.** A wrong length byte in a compiled-in name
  matches nothing and fails nowhere, which happened once while this was written.
- **`canary = false` stops the built-in answer.** The name then takes ordinary policy, which with
  no list that holds it means the upstream.
- **The canary is not a blocklist entry.** With every source disabled, it still answers NXDOMAIN.
- **An allow entry does not beat the canary.** That is the hole review found in the first draft.
- **What stops filtering stops the canary.** The disable switch, a bypass subnet and a group with
  `blocking = false`, each its own case, with a client outside the bypass list as the control.
- **The switch writes `disabled` for the canary too.** The half of that order a response code
  cannot show.
- **A per-group `canary = false` does turn it off**, for that group and no other. A client in no
  group takes the default group's answer, which is on.
- **A group inherits or overrides both settings.** On the bridge from two files to a resolved
  group, with `blocking.toml` writing the reverse of both defaults so no assertion passes on a
  fallback.
- **Private Relay is allowed by default.** Both names resolve normally with no setting.
- **`private_relay = "block"` answers NXDOMAIN** for both names and for every type.
- **The log names the origin.** The row is found by the name asked for, then its origin is checked,
  so a row carrying the other origin fails. Neither carries a list, a rule or a chain.
- **`resolver.arpa` is untouched.** No rule of the built-in table blocks it. It is a local zone
  of its own, and a name under it answers NODATA, `_dns.resolver.arpa` included
  (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
- **`_esni` is untouched**, which is a test that nobody added a rule for it later.
- **Neither counter label is a source id**, and no two labels of the four are the same string.
- **A bad `private_relay` word is refused**, in `blocking.toml` and in a group. The group's refusal
  names the group, because one group's setting is a different setting from another's.
- **A `dig` against a running server:**

```bash
# The canary, which Firefox reads as "this network filters DNS".
dig @127.0.0.1 use-application-dns.net A

# Private Relay, refused only where the operator asked for that.
dig @127.0.0.1 mask.icloud.com A +short
```

## References

- `04-blocking-responses.md` - the shape of a synthesized answer, and why it carries no SOA.
- `06-client-groups.md` - the order the group's own rules run in, which the two answers here sit
  ahead of.
- `11-first-deploy-safety.md` - the listening and access rules of a first deploy.
- [Mozilla's canary domain](https://support.mozilla.org/en-US/kb/canary-domain-use-application-dnsnet) -
  what the NXDOMAIN answer means to Firefox.
- [Apple's Private Relay network guidance](https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/) -
  the two names, and what refusing them does.
- [RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462) - Discovery of Designated Resolvers,
  which phase 08 answers rather than blocks.
