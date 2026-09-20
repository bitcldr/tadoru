# Install and run

Build it with `cargo`, run the binary, and it writes its own configuration on the first
start. There is no release binary and no package yet, so a build from source is the only
way in.

## What you need

Ariadne needs a recent stable Rust. The workspace uses edition 2024, which needs 1.85 or
newer. Nothing else: the binary is static apart from the system C library, and SQLite is
built in.

```bash
git clone https://github.com/bitcldr/ariadne.git
cd ariadne
cargo build --release
```

The binary lands in `target/release/ariadne`. This manual calls it `ariadne`. From a
checkout that is `./target/release/ariadne`, or put it on your path once:

```bash
export PATH="$PWD/target/release:$PATH"
```

## The first start

```bash
ariadne --data-dir ./data --runtime-dir ./data/run
```

The server runs in the foreground and holds the terminal. Open a second terminal for the
commands below. To stop the server, press Ctrl-C in its own terminal.

The first start writes the configuration files, adopts them as revision 1, and serves. A
start after that reads them and changes nothing. Every setting is in the files, commented
out at its default, with prose above it saying what it does and which values it takes.

Out of the box the server answers on `127.0.0.1:5300` and forwards nothing, so every name
it does not hold itself gets NXDOMAIN. Port 5300 rather than 53, because 53 needs a
privilege a development run does not have. Name `127.0.0.1:53` in `node.toml` and the server
binds it wherever the operating system allows that, which means as root or with
`CAP_NET_BIND_SERVICE`. The packaging that grants it is not built yet.

The first start also writes a one-time setup token, because nobody can use the management
API yet. It goes to a file at mode 0600 in the state root, and the server prints it to a
terminal only. A secret printed to a log lives in `journalctl` and in `docker logs` for as
long as those are kept. [accounts.md](accounts.md) says what to do with it.

```bash
cat ./data/state/setup-token
```

## Who the server resolves for

The server resolves names for the machine it runs on and for the private ranges. Every other
client gets REFUSED. The list is `allow_recursion` in `node.toml`, and
[configuration.md](configuration.md) holds it.

Where it listens is the other half, and it is a separate setting. A new install listens on
`127.0.0.1:5300`, which no other machine can reach. To answer the rest of your network, add this
machine's own address to `listen` in `node.toml`. Name each address you mean. A wildcard such as
`0.0.0.0` is refused, because an answer can then leave from an address the client never asked.

Open the range your own network uses, and open nothing else. A server that resolves for the
whole internet is found within hours. An attacker then sends a query with a forged source
address, and this server sends the answer to the victim.

If your internet provider gives you IPv6, add your own prefix. The default list holds the
private IPv6 ranges, and a provider gives you global addresses that no default can guess.

A name in a zone of your own is answered for any client, because that answer needs no
recursion.

This list is not a firewall rule. A client that asks another resolver never reaches this
server, and the rule that stops that client belongs on your router.

## Ask it something

A new install holds no name and forwards to nobody, so every name answers NXDOMAIN. Give it
one name of its own. Write two files under the config root, and the running server picks them
up:

```bash
mkdir -p ./data/config/zones/home-arpa
printf 'name = "home.arpa"\nkind = "primary"\n' > ./data/config/zones/home-arpa/zone.toml
cat > ./data/config/zones/home-arpa/records.zone <<'EOF'
$TTL 300
@   IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )
@   IN NS  ns.home.arpa.
ns  IN A   127.0.0.1
nas IN A   192.168.1.10
EOF
chmod 750 ./data/config/zones/home-arpa
chmod 640 ./data/config/zones/home-arpa/*
```

The two `chmod` commands give the files the modes the rest of the config root has. Your shell
makes a new file readable by everybody. The server narrows a config file's mode only where it
rewrites that file.

Between each write and its `chmod` the file is readable by everybody, and a broad mode is not a
refusal. To close that window, run `umask 027` in the shell before the block above. Then the
shell creates the directory 750 and each file 640, and the two `chmod` commands change nothing.

```bash
# The name the zone holds, answered by this server.
dig @127.0.0.1 -p 5300 nas.home.arpa A

# The same over TCP.
dig +tcp @127.0.0.1 -p 5300 nas.home.arpa A

# A name the zone does not hold: NXDOMAIN, with the zone's SOA.
dig @127.0.0.1 -p 5300 nothing.home.arpa A
```

Both writes together are one change. A zone needs both files, so the server can see the
directory between the two commands and refuse that revision. The second write fixes it, and
the log line from the first one is not a fault in your zone.

[zones.md](zones.md) has the record format and what a refusal means. Every other name stays
NXDOMAIN until you name an upstream, because the forwarder list starts empty.
[configuration.md](configuration.md) shows how, and then
`dig @127.0.0.1 -p 5300 example.com A` reaches that upstream.

## Where every file lands

| Directory    | Holds                                 | Flag            |
| ------------ | ------------------------------------- | --------------- |
| Config root  | The TOML files you edit               | `--config-dir`  |
| State root   | Revisions, the databases, the secrets | `--state-dir`   |
| Runtime root | The API socket                        | `--runtime-dir` |

`--data-dir DIR` sets the config root to `DIR/config` and the state root to `DIR/state`,
which is what a container uses: one volume, two subdirectories. It leaves the runtime root
alone, because a socket does not belong in a data volume.

With no flag at all, the three roots on Linux are `/etc/ariadne`, `/var/lib/ariadne` and
`/run/ariadne`. On macOS they are `./data/config`, `./data/state` and `./data/run`.

`bootstrap.toml` in the config root can name the state root and the runtime root. The
server reads it before anything else runs, it holds nothing but those two paths, and no
revision carries it. It cannot name the config root, because it lives in the config root.
Only a flag moves that root, because a flag is read before the file is looked for.

The API socket is `RUNTIME/api.sock` at mode 0660, owned by the user and the group the
server runs as. That user and that group reach it, and nobody else does. Reaching it also
needs a runtime root the group can enter, which is how the server makes that directory. A
directory that was there already keeps its own owner, group and mode. The socket is not on
a port, and a network address is refused until the encrypted transports arrive.

## Logging and stopping

Set `RUST_LOG` to change what is logged. The default is `info`.

`SIGTERM` and `SIGINT` both stop the server through the same path, which flushes the query
log. A stop waits up to five seconds for the queries in flight, and then abandons them. A
stop that never finishes is worse than one that loses the last answer.

## Metrics

Prometheus metrics are served at `http://127.0.0.1:9153/metrics`. The default is the
loopback address, because these numbers describe the inside of the server.

```bash
curl -s http://127.0.0.1:9153/metrics | grep dns_
```

Set `metrics_listen` to move the endpoint, or set it to an empty string to turn it off.
Both take effect at the next start, because the exporter takes one address for the life of
the process. The log records the change.

`dns_blocklist_` and `dns_blocked_total` are the blocking half, and [blocking.md](blocking.md) says
which of those to alert on.

The metrics report what is happening now. The hourly aggregates in
[query-log.md](query-log.md) report what happened, on disk, by range. Neither replaces the
other: the metrics have no history, and the aggregates have no immediacy.
