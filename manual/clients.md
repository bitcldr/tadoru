# Clients

Give a client a name in `clients.toml`, save the file, and the query log says that name beside
the address. Nothing is named until you do, and every query is the client `default`.

```toml
# ./data/config/clients.toml
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]
```

The watcher notices the save, and a query a moment later carries the name. There is no restart.
[configuration.md](configuration.md) has every key this file takes, with its range.

A name changes no answer yet. It is a label on a row today, and a policy per client is what a
later release adds.

## The three ways to recognize a client

A source address, a subnet, or the address of this server the query arrived on.

```toml
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24", "2001:db8:20::/64"]

[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]
```

One client takes entries of all three kinds, up to 64 of them. `addresses` is one machine each.
`subnets` is a range, and every machine inside it reads as that client unless another entry
claims it. Write a range as an address, a `/`, and the bits that decide it. A range starts at its
own first address, so `192.168.1.42/24` is refused rather than read as `192.168.1.0/24`. A bare
address under `subnets` is a range of one. `arrived_on` is the door rather than the room, and it names
a query by the address of this server that took it.

The name is yours to choose. Lower case letters, digits and hyphens, 40 bytes at most. One
file names 256 clients at most.

## Which entry wins

A query can match more than one client, and the order is fixed. Where the entries sit in the
file changes nothing.

1. An `addresses` entry that is the address that asked.
2. The narrowest `subnets` entry that holds that address.
3. An `arrived_on` entry that is the address of this server the query arrived on.
4. Otherwise `default`.

So `192.168.20.32/27` wins over `192.168.20.0/24`, and either one wins over every `arrived_on`
entry. Give one machine inside the guest network its own `addresses` entry, and that machine
stops reading as `guest-network`.

`default` is the client of every query the file does not name, and no entry declares it. A
server with no `clients.toml` names every query `default`, and so does a file with no
`[[client]]` in it.

## Reading the name back

The name goes in the query log, in a column beside the address.

```bash
S=./data/run/api.sock
A="authorization: Bearer $TOK"

curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?limit=20" \
  | jq '.rows[] | {client, client_name}'
```

The row carries the name and not a number, so it reads the same after you rewrite the file. A
row written before this column existed carries no name at all, because nothing recorded one.
[query-log.md](query-log.md) has the rest of a row and how to narrow the range.

The `client` parameter of that route takes an address and not a name. So you narrow by name in
whatever reads the rows, the way `jq` does above.

`store_clients = false` in `server.toml` leaves out the name with the address. A row saying
`kids-tablet` still says which machine asked, so that setting takes both columns or neither.
It changes new rows only, and [query-log.md](query-log.md) has how to clear the rows already
written.

## An `arrived_on` entry names a listen address

`arrived_on` matches the address of this server that received the query, and those addresses
are `listen` in `node.toml`. This is how you name a whole link without knowing the addresses on
it. Give the guest network its own listen address, and put that address in `arrived_on`. Every
query through that address is that client, unless an `addresses` or `subnets` entry claims the
machine that asked.

Nothing compares an `arrived_on` entry against `listen`. An address you never listen on is
accepted and matches no query, so a typo here is quiet. The port is left out of the comparison
too, so two listeners on one address are one door whatever ports they use.

`listen` refuses `0.0.0.0` and `::`, so every listener you configure has one address of its own
to report. A server answering from an address the query did not arrive on makes the client
discard the reply.

A listening address belongs to one machine, and `clients.toml` is the same file on every node
of a cluster. So an entry naming `10.0.5.53` applies on whichever node holds that address.

## An IPv6 device needs a stable address

A phone with IPv6 privacy addresses changes its address every day and keeps its prefix. An
`addresses` entry for that phone stops matching tomorrow, and a `/64` keeps matching.

What a `/64` names is the link and not the phone. Every device on that link is the same client
under it, unless it has an entry of its own. So the entry answers "the guest network" rather
than "the tablet". For one device over IPv6, give it a stable address. Set that address on the
device, or reserve it on whatever hands out IPv6 addresses for that link.

A link-local IPv6 address is refused in every selector. `fe80::1` names a different machine on
every link, so no rule is about one. An IPv4 link-local address such as `169.254.1.5` is taken,
because it carries no zone anywhere.

## What is refused

A file this server cannot use is refused whole, and the last good configuration keeps serving.
The message names the file, the key, and both clients where two of them collide.

Two clients cannot name one selector. That covers one address, one subnet, and one
`arrived_on` address. It also covers one address written once bare and once as a whole subnet,
such as `10.0.0.1` and `10.0.0.1/32`. A name is one client too, so one name twice is refused,
and so is a client called `default`.

A selector that cannot mean what it says is refused as well. A `/0` subnet is one, because
that is what `default` already means. A link-local IPv6 address is another, and so is a subnet
that holds the whole of `fe80::/10`, such as `fe00::/8`. A client with no selector at all is
refused, because no query can ever be it.

Read the file before the server does:

```bash
ariadne config validate clients.toml
```

[configuration.md](configuration.md) has each key with its bounds, and
[troubleshooting.md](troubleshooting.md) has the refusals you meet most, with what to do about
them.
