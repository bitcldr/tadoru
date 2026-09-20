# Packaging Basics

## What

Four things turn a binary into something an operator installs. A container image for amd64
and arm64, a systemd unit, a way to bind port 53 without running as root, and a health
check a supervisor can read.

Plus a draft install script, and a paragraph about why it is a draft.

## Why

Phase 04 is the first deployment, and ADR-010 put packaging before it for this reason. A server
that only runs from a shell in a checkout is a server nobody keeps running: it dies with the
terminal, it comes back with the wrong current directory, and nothing restarts it after a power
cut.

The privilege question is the sharp one. Port 53 is privileged, and a DNS server that runs as root
to reach it is a DNS server whose bugs are root bugs. Every serious server answers this, and the
answers differ. This file picks one and says why.

## Spec

No RFC. The reference platforms are Linux with systemd and Linux in a container, on amd64 and
arm64.

### Port 53 without root, and no privilege dropping code

The binary never runs as root and never drops privileges. It gets one capability instead:
`CAP_NET_BIND_SERVICE`, whose whole meaning is the right to bind a privileged port.

```ini
# ariadne.service
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
User=ariadne
```

That reverses the wording of the phase's exit criterion, which said the binary drops privileges
after binding port 53. The criterion is amended in `00-phase.md`, and the reason is worth the
paragraph.

Dropping privileges correctly is a list of steps in a strict order: set the supplementary
groups, then the group, then the user, then check that none of it can be undone. Getting
the order wrong leaves a process that can return to root. Doing it after a tokio runtime
starts its threads adds a second problem. On some systems a thread created before the
change keeps the old credentials. So the code that does it well is code that has to be
right in a place where being wrong is invisible.

The platform already solved it. systemd grants an ambient capability to a process that starts
unprivileged. A container gets the same with `--cap-add=NET_BIND_SERVICE`. A manual run uses the
default unprivileged port, or `setcap` on the binary, and the manual page says both.

So there is no privilege dropping code, and this file says that plainly so nobody adds it later as
a favor. An ADR records the decision, because it is a reversal of something the phase plan
promised.

### The systemd unit

```ini
[Unit]
Description=Ariadne DNS and DHCP server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ariadne
Group=ariadne
ExecStart=/usr/bin/ariadne
Restart=on-failure
RestartSec=2s

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
ReadWritePaths=/etc/ariadne /var/lib/ariadne
RuntimeDirectory=ariadne
RuntimeDirectoryMode=0750

[Install]
WantedBy=multi-user.target
```

`ExecStart` names no roots, because the platform defaults are already the right ones:
`/etc/ariadne` and `/var/lib/ariadne` (`00-project/05-storage-layout.md`). The first draft passed
`--data-dir /var/lib/ariadne`, which puts the state root at `/var/lib/ariadne/state` and the config
root at `/var/lib/ariadne/config`. Review found that, and the answer is to pass nothing.

`ReadWritePaths` holds **both** roots. `ProtectSystem=strict` makes the whole filesystem read-only,
and the config manager writes the config root: it projects the running generation into it, and a
hand edit is picked up from it (ADR-013, ADR-014). A unit that leaves `/etc/ariadne` read-only breaks
the write path on the first change. Review found that too, and the first draft's test asserted the
broken behavior.

`RuntimeDirectory` creates `/run/ariadne` with the mode the management socket needs, which
`03-config-store-and-api/01-storage-roots.md` sets. systemd removes it when the service
stops.

`Type=simple` rather than `notify`. A notify unit needs the binary to speak the systemd protocol,
which is a dependency and a message to get right. What it buys is systemd knowing the moment the
listeners are up.

What this unit therefore does not do is worth saying plainly. It restarts a process that exits, and
it does not restart one that is running and unhealthy. `Restart=on-failure` cannot see health, and
`ariadne health` is a command an operator or a container runs rather than something systemd watches.
A watchdog that restarts on an unhealthy answer is phase 16's, with the notify protocol. Review found
the first draft implying otherwise.

`After=network-online.target` because a listener on a fixed address needs that address to exist. A
wildcard listener needs no address to exist, and this server refuses wildcards
(`11-first-deploy-safety.md`).

### The container image

Multi-stage, and the final stage holds the binary and nothing else.

```dockerfile
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12
COPY --from=build /src/target/release/ariadne /usr/bin/ariadne
COPY packaging/container-node.toml /seed/node.toml
USER 65532:65532
VOLUME ["/data"]
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/usr/bin/ariadne"]
CMD ["--data-dir", "/data", "--runtime-dir", "/data/run"]
HEALTHCHECK --interval=30s --timeout=3s CMD ["/usr/bin/ariadne", "health", "--runtime-dir", "/data/run"]
```

One volume, and two directories inside it. `--data-dir /data` is the shorthand the storage layout
already defines for exactly this: `/data/config` and `/data/state`
(`00-project/05-storage-layout.md`). The first draft mounted two native Linux paths into a container,
which is not the contract phase 03 wrote.

`--runtime-dir /data/run` because uid 65532 cannot create a directory under `/run`, and the
management socket needs somewhere it can write. Review found that, and it also found the reason it
matters: the socket is what `ariadne health` reads, so the health check depends on this line rather
than on anything distroless does or does not hold.

The image ships no seed `node.toml`, because there is no address to put in one. That is the open
question of this file, and it is written here rather than left as a surprise.

The default is `127.0.0.1:5300`, and a published port cannot reach loopback inside the container. A
container gets its address from the runtime, so a fixed address in a seed file is wrong. And a
wildcard is refused twice: once by the configuration reader (`11-first-deploy-safety.md`) and once by
`server::udp::bind_all`. ADR-035 first added a setting to lift the configuration half, and review
found the second half. That refusal is not policy. Without `IP_PKTINFO` the kernel picks the source
address of a reply by route. A reply can then leave from an address the client did not ask, and the
client drops it.

Three ways out, and the task below names them. Read the container's own address at start, which is
the safe shape because it names a real address. Land `IP_PKTINFO`, which makes a wildcard answer
correctly and lifts both refusals together. Or run the container with host networking, which works
today and gives up the network namespace.

The capability is a separate question from this one, and review found the first draft tying them
together. A container needs no capability where the host publishes `53:5300` and the container
listens on an unprivileged port.

`distroless/cc` rather than `scratch`, because the binary links against the system C library for name
resolution and time. A static musl build fits `scratch` and it changes how the allocator behaves.
That is a measurement for `14-benchmark-harness.md` rather than a default.

A numbered user rather than a name, because the image holds no `/etc/passwd` worth reading. The image
runs unprivileged, and a compose file adds `cap_add: [NET_BIND_SERVICE]` where port 53 is wanted.

Both architectures come from one `docker buildx build --platform linux/amd64,linux/arm64`. The arm64
image is the one that matters most, because the machine this runs on at home is often a Raspberry Pi.

### `ariadne health`

A new command, and the smallest one in the tool:

```bash
$ ariadne health
ok, revision 12, 3 of 3 blocklists serving
$ ariadne health --json
{"live":true,"revision":12,"listen":["127.0.0.1:5300"],"upstreams":2,...}
```

The line is built from what the endpoint holds. An earlier draft of this file showed an oldest
fetch time, which the answer does not carry. So the line says the counts it does carry. A refusal
in the past and the disable switch each add a clause, because both are things to read and neither
changes the exit code.

It reads `GET /api/health` over the management socket and exits zero where the answer says the server
is serving. So a container health check is a command in the image rather than a shell pipeline with
`curl`, which distroless does not have.

What counts as healthy is narrower than the endpoint's whole answer. The endpoint carries
`last_failure`, which is the last revision that was refused, and that stays there after
the server recovers (`03-config-store-and-api/09-http-api.md`). A health command that
failed on it reports a server as unhealthy for ever, because of one bad edit last week.
Review found that.

So the exit code is liveness and nothing else: the socket answered. Review of the
implementation showed the second half of the first draft was already implied. The socket is
bound after the first generation is current. So a server that answers this at all is serving one,
and a revision of zero is a guard on an answer no build produces.

Readiness is a different question and the endpoint answers it. `blocking.ok` is false while a
source is serving no rules, and that is a thing to read rather than a reason to restart. The
list comes back from a fetch, so a supervisor that restarts on it restarts for ever. The
command puts both that and a past refusal in its line, where the exit code stays zero.

What neither answers is whether a client can reach the DNS port. A wrong published port and a
listener nobody routes to both leave this answering zero. `dig` against the address a client uses
is the test for that. Review found the first draft implying the command proved more.

It is also the answer for a systemd `ExecStartPost` check and for an operator who wants one line
rather than JSON. `--json` prints what the endpoint said, for a script.

### The install script is a draft, and stays one

```bash
# What the manual will say, and what this file will not tell anybody to pipe.
curl -fsSLO https://.../ariadne-linux-amd64.tar.gz
curl -fsSLO https://.../ariadne-linux-amd64.tar.gz.sha256
sha256sum -c ariadne-linux-amd64.tar.gz.sha256
tar xzf ariadne-linux-amd64.tar.gz
sudo ./install.sh
```

The one-line form, `curl | sh`, is what people ask for and it is not what this project publishes.
A script piped from a URL runs whatever answers that URL at that moment, with no checksum and no
chance to read it. Four steps with a checksum is the same install and a different promise.

The script itself creates the `ariadne` user, makes `/etc/ariadne` and `/var/lib/ariadne` with the
modes `00-project/05-storage-layout.md` names, installs the unit, and stops before starting the
service. It prints the setup token path (`03-config-store-and-api/10-auth-tokens.md`), because the
first thing an operator does after installing is make an administrator.

A draft rather than a product, because there is no release yet and a script that installs from
nowhere is a script nobody can test. Phase 16 owns the release process.

### What is not here

No package for a distribution, no Homebrew formula, and no Kubernetes manifest. Each needs a
release to point at and a maintainer who cares about that platform, and phase 16 is where they
belong.

## Design

Nothing in the crates changes for the unit or the image, which is the point of both. Two small
pieces of work land in the binary crate.

`ariadne health` is one more subcommand beside the ones `06-config-cli.md` defines. It reads the
health endpoint through the socket client that `ariadne config` already uses (ADR-025), and it
needs no credential, because `/api/health` needs none.

The exit code is the interface. Zero where the server answers and says it is serving.
Non-zero where it does not answer, where the socket is missing, or where the answer says a
revision failed. A supervisor reads the code and an operator reads the line.

The files themselves live in the repository:

| File                        | Holds                                          |
| --------------------------- | ---------------------------------------------- |
| `packaging/ariadne.service` | The unit above                                 |
| `packaging/Dockerfile`      | The image above                                |
| `packaging/install.sh`      | The draft script                               |
| `packaging/compose.yaml`    | An example with the capability and the volumes |

They are tested rather than only written. A test builds the image and runs `ariadne
health` inside it. That is the smallest thing that proves the image holds a working binary
and the command that reads it.

## Tasks

- [x] An ADR: the binary never runs as root and never drops privileges, and the platform grants
      `CAP_NET_BIND_SERVICE`. The same ADR settles how a container names its listener. ADR-035 is
      that record, and it chose a setting over reading the container's own address. Both the exit
      criterion in `00-phase.md` and the sentence in `11-first-deploy-safety.md` already said the
      right thing, because the design was written before the ADR.
- [x] `ariadne health`, with `--json`, its exit codes, and its row in `manual/cli.md`. A refused
      revision in the past does not make it fail, and neither does a blocklist serving no rules.
      Both add a clause to the line instead.
- [ ] `packaging/ariadne.service`, with both roots in `ReadWritePaths`, the platform defaults on the
      command line, and `RuntimeDirectory`.
- [ ] `packaging/Dockerfile`, multi-stage, distroless, numbered user, one `/data` volume, a runtime
      directory inside it, and the health check.
- [ ] The container's listener. ADR-035 tried a `listen_wildcard` setting and review took it apart:
      `server::udp::bind_all` refuses a wildcard too, for a correctness reason rather than a policy
      one. So the setting cannot work. Three ways out, and the first is the one to build. Read the
      container's own address at start, which needs a dependency and a rule for two addresses. Or
      land `IP_PKTINFO` (`01-wire-format-and-transports/05-udp-transport.md`), which makes a wildcard
      answer correctly and lifts both refusals at once. Or document host networking, which works
      today and gives up the network namespace.
- [ ] A multi-architecture build for amd64 and arm64, wired into `.github/workflows/`.
- [ ] `packaging/compose.yaml` with the capability, the one volume and the ports.
- [ ] `packaging/install.sh` as a draft: the user, the two roots and their modes, the unit, and the
      setup token path. It does not start the service.
- [ ] A test that builds the image and runs `ariadne health` inside it.
- [ ] `manual/install.md` gains the three ways to install: the container, the unit, and the checkout.
      It also gains the checksum steps and the reason there is no one-line form.

## Testing

- **The image builds for both architectures**, in the workflow rather than only on somebody's
  machine.
- **The image runs unprivileged.** The container answers on its configured port with no added
  capability, and on port 53 with `NET_BIND_SERVICE`.
- **One volume holds both roots.** After a first start, `/data/config` and `/data/state` exist and
  hold what the storage layout says they hold.
- **The socket lives where the container can write it.** `ariadne health` inside the container reads
  `/data/run`, which is the test that the runtime directory is right.
- **`ariadne health` exits zero against a running server** and non-zero with no server and with a
  missing socket.
- **A refused revision in the past does not fail the health check.** Refuse a revision, apply a good
  one, and assert the command exits zero.
- **The unit starts, serves, and restarts.** Install it in a container with systemd, kill the
  process, and assert it comes back.
- **The unit can write both roots.** A configuration change through the API lands with
  `ProtectSystem=strict` in force, which is what `ReadWritePaths` is for.
- **The unit cannot write anywhere else.** A write to `/usr` or `/home` from the service fails.
- **The socket is created with the right mode** under `RuntimeDirectory`, which phase 03's
  peer-credential check depends on (ADR-025).
- **The draft script creates what it says**, in a container, and leaves the service stopped.
- **A checksum mismatch stops the install**, which is the step the one-line form skips.

## References

- `11-first-deploy-safety.md` - what the server answers, which this file starts.
- `14-benchmark-harness.md` - the measurement that decides between the C library and a static
  build.
- `03-config-store-and-api/01-storage-roots.md` - the roots the unit and the image mount.
- `03-config-store-and-api/06-config-cli.md` - the command set `health` joins.
- `03-config-store-and-api/10-auth-tokens.md` - the setup token the installer points at.
- `00-project/05-storage-layout.md` - the owners and modes the installer creates.
- `00-project/02-decisions.md` - ADR-010 (packaging before the first deploy), ADR-025 (the socket
  the health command reads).
