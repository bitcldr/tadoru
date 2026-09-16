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

## Ask it something

```bash
# A name Ariadne holds itself, with no upstream needed.
dig @127.0.0.1 -p 5300 example.test A

# The same over TCP.
dig +tcp @127.0.0.1 -p 5300 example.test A

# An answer too large for a datagram: the reply sets TC and dig asks again over TCP.
dig @127.0.0.1 -p 5300 big.example.test A
```

`example.test` and `big.example.test` are compiled in, so the transports have something to
prove themselves against. They are all this build answers for itself: local zones are
designed and not written yet, so nothing here replaces them.

Any other name answers NXDOMAIN until you name an upstream, because the forwarder list
starts empty. [configuration.md](configuration.md) shows how, and then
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
