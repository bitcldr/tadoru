# Packaging Basics

Tracked in [#44](https://github.com/bitcldr/tadoru/issues/44).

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
# tadoru.service
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
User=tadoru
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

The container sentence was wrong, and the packaging workflow showed it. Docker gives an added
capability to root alone and never as an ambient one, so uid 65532 never had it. On host
networking the host's limit of port 1024 applies, and the bind of port 53 failed with
`Permission denied`. The image now carries the capability on the binary itself, with `setcap` in
the build stage. Docker's default bounding set holds it, so the process raises it at exec and stays
uid 65532. A container started with `--cap-drop ALL` must add `NET_BIND_SERVICE` back, or the
binary does not start. ADR-062 records this.

So there is no privilege dropping code, and this file says that plainly so nobody adds it later as
a favor. An ADR records the decision, because it is a reversal of something the phase plan
promised.

### The systemd unit

```ini
[Unit]
Description=Tadoru DNS and DHCP server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tadoru
Group=tadoru
ExecStart=/usr/bin/tadoru
Restart=on-failure
RestartSec=2s
LimitNOFILE=16384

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
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
ReadWritePaths=/etc/tadoru /var/lib/tadoru
RuntimeDirectory=tadoru
RuntimeDirectoryMode=0750

[Install]
WantedBy=multi-user.target
```

`ExecStart` names no roots, because the platform defaults are already the right ones:
`/etc/tadoru` and `/var/lib/tadoru` (`00-project/05-storage-layout.md`). The first draft passed
`--data-dir /var/lib/tadoru`, which puts the state root at `/var/lib/tadoru/state` and the config
root at `/var/lib/tadoru/config`. Review found that, and the answer is to pass nothing.

`ReadWritePaths` holds **both** roots. `ProtectSystem=strict` makes the whole filesystem read-only,
and the config manager writes the config root: it projects the running generation into it, and a
hand edit is picked up from it (ADR-013, ADR-014). A unit that leaves `/etc/tadoru` read-only breaks
the write path on the first change. Review found that too, and the first draft's test asserted the
broken behavior.

`ReadWritePaths` rather than `ConfigurationDirectory` and `StateDirectory`. That pair looks like the
tidier way to say the same thing. systemd mounts a `ConfigurationDirectory` read-only for the
service, so it breaks the write path the paragraph above is about. The unit says that in a comment,
and a test refuses the directive. A comment alone is a thing somebody deletes with the line.

`RuntimeDirectory` creates `/run/tadoru` with the mode the management socket needs, which
`03-config-store-and-api/01-storage-roots.md` sets. systemd removed it when the service stopped,
until task 19f of `11-console-parity/04-logs-and-stats.md` added `RuntimeDirectoryPreserve=yes`:
the directory now stays from a stop to the next start, and a reboot empties it.

`LimitNOFILE=16384`, because this server's own budgets pass systemd's default of 1024. It holds
up to 1000 TCP connections per listening address, at one descriptor each (`server/src/tcp.rs`).
It holds up to 1024 outbound sockets for the process (`resolver/src/client.rs`). A server that reaches
the default fails every accept, and review found that the listener then ended the process. The
listener survives it now, and this line is what keeps the condition rare.

The budget is per listener rather than per process, which review found as well. So the limit covers
four listening addresses, and a node that listens on more needs the number raised. A listening
address costs more than its connections: one socket for TCP, and one per UDP worker up to the 256
that `udp_workers` allows. A test reads every one of those numbers from the code and refuses a unit
that allows fewer (`tadoru/tests/packaging.rs`). An address of `tls_listen`
(`08-encrypted-transports/01-dot.md`) is one of the four, and so are an address of `https_listen`
or `http_listen` and `doh.sock` (`08-encrypted-transports/02-doh.md`). Each has the same
connection budget and no UDP worker, so each costs less than a plain address, and the number
stays. An address of `quic_listen` or `http3_listen` is not one of the four. A QUIC endpoint
serves every connection on its one UDP socket, so it costs one descriptor
(`08-encrypted-transports/03-doq.md`). The test counts four of them on top. Since 11.06 task 11,
each socket of a DNS listener also has a handle, one descriptor more, which the test counts
(`11-console-parity/06-transport-settings.md`). The test then counts a revision that replaces
every listener at once, because its preflight binds the new sockets before the commit closes the
old ones, the connections of the old and the new listeners together for a moment after the
commit, and the other files of the process. The limit was 8192 until then, and is 16384 since
(decision 424).

`AF_NETLINK` joins the address families, and it is the one nothing obvious asks for. A blocklist
fetch resolves the name of a list server through the system C library. That library reads the local
addresses over a netlink socket, to sort the answer it gives back. Blocking the family leaves it
guessing at a step nothing in this server can see. The capability set above leaves the process
unable to change anything it reads there, so allowing it costs little.

Review was right that this was an argument rather than a measurement. A family allowed for nothing
is a sandbox made wider for nothing. So the workflow asks the platform. It resolves a name twice
under `systemd-run`, with the family and without it. The job fails where the restricted one
works. A red build there is the instruction to take the line out, and to take its
test out with it. The question belongs to glibc rather than to this code, so glibc is what gets
asked.

The first run that reached the step, on 2026-10-02, answered "not needed". Resolution worked with
the family and without it. glibc asks for a netlink socket to sort its answer, and it falls back
when the socket is refused. So the family left the unit and its test. The step now fails the other
way: where resolution works only with the family, the unit breaks the fetch, and the family comes
back.

`Type=simple` rather than `notify`. A notify unit needs the binary to speak the systemd protocol,
which is a dependency and a message to get right. What it buys is systemd knowing the moment the
listeners are up.

What this unit therefore does not do is worth saying plainly. It restarts a process that exits, and
it does not restart one that is running and unhealthy. `Restart=on-failure` cannot see health, and
`tadoru health` is a command an operator or a container runs rather than something systemd watches.
A watchdog that restarts on an unhealthy answer is phase 18's, with the notify protocol. Review found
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
RUN cargo build --release --locked --bin tadoru
RUN mkdir -p /seed/data /seed/run/tadoru

FROM gcr.io/distroless/cc-debian12
COPY --from=build /src/target/release/tadoru /usr/bin/tadoru
COPY --from=build --chown=65532:65532 /seed/data /data
VOLUME ["/data"]
COPY --from=build --chown=65532:65532 /seed/run/tadoru /run/tadoru
USER 65532:65532
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/usr/bin/tadoru"]
CMD ["--data-dir", "/data"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD ["/usr/bin/tadoru", "health"]
```

One volume. `--data-dir /data` is the shorthand the storage layout already defines for exactly
this: `/data/config` and `/data/state` (`00-project/05-storage-layout.md`). The first draft mounted
two native Linux paths into a container, which is not the contract phase 03 wrote.

Two of the lines above are not the lines this file first wrote, and both changed because the image
was run rather than only written.

The two `mkdir` and `--chown` pairs are the first. Docker makes a mount point root-owned, so a
`VOLUME` this file declares and nothing creates belongs to root. Uid 65532 cannot write in it, and
the first start stops at `/data/config/bootstrap.toml: Permission denied (os error 13)`. Distroless
holds no shell, so the final stage cannot run `mkdir` itself. The build stage makes both
directories, and the `COPY` carries them across with their owner. A named volume then takes that owner from the
image. A bind mount does not, so the manual tells an operator to `chown -R 65532:65532` the host
directory first.

The runtime directory is the second, and it moved out of the volume. The first draft passed
`--runtime-dir /data/run` because uid 65532 cannot create a directory under `/run`. Shipping
`/run/tadoru` in the image owned by 65532 answers that without moving the socket. The server only
creates a runtime directory that is not there. It is the compiled-in Linux default
(`crates/config/src/roots.rs`), so no flag names it and the image matches the unit.

Two reasons make that the better place. A socket is not data, so it has no business surviving the
container that made it. In the volume it outlives every container, and the next start then reasons
about a file from the last one. And a bind mount is often a filesystem that cannot hold a
socket at all. A mount from macOS answers `the management API failed: Invalid argument (os error
22)`. That is a server which serves DNS and refuses every management command. On the container's own
layer a socket works anywhere.

What review got right stays right. The socket is what `tadoru health` reads, so the health check
depends on where it lands rather than on what distroless holds.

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
runs unprivileged, and the binary carries `cap_net_bind_service` as a file capability (ADR-062). A
compose file keeps `cap_add: [NET_BIND_SERVICE]`, which holds the capability in the bounding set
where the rest are dropped.

Both architectures come from one `docker buildx build --platform linux/amd64,linux/arm64`. The arm64
image is the one that matters most, because the machine this runs on at home is often a Raspberry Pi.

### `tadoru health`

A new command, and the smallest one in the tool:

```bash
$ tadoru health
ok, revision 12, 3 of 3 blocklists serving
$ tadoru health --json
{"live":true,"revision":12,"listen":["127.0.0.1:5300"],"upstreams":2,...}
```

The line is built from what the endpoint holds. An earlier draft of this file showed an oldest
fetch time, which the answer does not carry. So the line says the counts it does carry. A refusal
in the past and the disable switch each add a clause, because both are things to read and neither
changes the exit code.

It reads `GET /api/health` over the management socket and exits zero where the answer says the server
is serving. So a container health check is a command in the image rather than a shell pipeline with
`curl`, which distroless does not have.

A damaged `bootstrap.toml` does not stop it, and it used to. That file names the runtime root, so the
command reads it to find the socket. A refusal there restarts a server that was answering, and the
restart reads the same file. So a typo became an outage. The command now writes a line about the
file and looks under the flags and the compiled-in defaults. That is where a container's socket is.
`config validate` made the same mistake once. Found by review.

The fallback names the socket it asks, and review is the reason. A machine running two servers, one
of them configured by that file alone, has a default socket that belongs to the other one. The
command answers about whichever server holds the socket it found, so the path is in the line. An
exit code carries one bit and cannot say that much.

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
curl -fsSLO https://.../tadoru-linux-amd64.tar.gz
curl -fsSLO https://.../tadoru-linux-amd64.tar.gz.sha256
sha256sum -c tadoru-linux-amd64.tar.gz.sha256
tar xzf tadoru-linux-amd64.tar.gz
sudo ./install.sh
```

The one-line form, `curl | sh`, is what people ask for and it is not what this project publishes.
A script piped from a URL runs whatever answers that URL at that moment, with no checksum and no
chance to read it. Four steps with a checksum is the same install and a different promise.

The script itself creates the `tadoru` user, makes `/etc/tadoru` and `/var/lib/tadoru` with the
modes `00-project/05-storage-layout.md` names, installs the unit, and stops before starting the
service. It prints the setup token path (`03-config-store-and-api/10-auth-tokens.md`), because the
first thing an operator does after installing is make an administrator.

A draft rather than a product, because there is no release yet and a script that installs from
nowhere is a script nobody can test. Phase 18 owns the release process.

### What is not here

No package for a distribution, no Homebrew formula, and no Kubernetes manifest. Each needs a
release to point at and a maintainer who cares about that platform, and phase 18 is where they
belong.

## Design

Nothing in the crates changes for the unit or the image, which is the point of both. Two small
pieces of work land in the binary crate.

`tadoru health` is one more subcommand beside the ones `06-config-cli.md` defines. It reads the
health endpoint through the socket client that `tadoru config` already uses (ADR-025), and it
needs no credential, because `/api/health` needs none.

The exit code is the interface. Zero where the server answers, and non-zero where it does not
answer or the socket is missing. A refused revision in the past is a clause in the line and not a
failure, for the reason the Spec section gives. A supervisor reads the code and an operator reads
the line.

The files themselves live in the repository:

| File                                     | Holds                                          |
| ---------------------------------------- | ---------------------------------------------- |
| `packaging/tadoru.service`              | The unit above                                 |
| `packaging/Dockerfile`                   | The image above                                |
| `.dockerignore`                          | What the build context leaves out              |
| `packaging/install.sh`                   | The draft script                               |
| `packaging/compose.yaml`                 | An example with the capability and the volume  |
| `tadoru/tests/packaging.rs`             | What the four files must be true of            |
| `.github/workflows/ci.yml`, `release.yml` | Running them, on a real systemd and a real Docker |

They are tested rather than only written, and the testing splits in two, because the two halves
cost different amounts.

`tadoru/tests/packaging.rs` reads the four files as text. It runs in a second on any platform, and
it holds each file to the decisions above:

- Both roots writable, and no `ConfigurationDirectory`.
- One capability, a bounding set holding that one alone, and a user who is not root.
- No root on `ExecStart`, and the address families the server uses.
- One volume, the numbered user, and both shipped directories owned by it.
- A health check in the exec form, because distroless has no shell.
- An installer that prints how to start the service and does not start it.

The test that earns its place is the last one. The unit and the installer name two roots as text,
and the code compiles the same two in. A change to `Roots::platform_defaults` cannot fail a file
that only mentions them. So that test reads the paths out of `crates/config/src/roots.rs` and holds
all three to one set.

The job `image-source` of `.github/workflows/ci.yml` builds the image from source where a change touches
its files. It starts the image, and runs `tadoru health` inside the container. That is the smallest thing that proves the image holds a working
binary and the command that reads it. It also asserts the declared `HEALTHCHECK` reports healthy,
which is a different code path. Docker runs that one, so a typo there shows up nowhere else.

`.github/workflows/release.yml` runs the full tests on the payload of each release, before it
publishes anything (ADR-372). Its job `image` loads the image of the payload and runs every check of
the image on it. Its job `unit` installs the unit of the archive on the runner's own systemd. Then
it starts the service, changes a setting through the socket under `ProtectSystem=strict`, kills the
process, and asserts it comes back. `systemd-analyze verify` runs first, because an unknown
directive name is a typo systemd only warns about. The tests run on amd64, and the arm64 payload runs
under emulation (ADR-373).

## Tasks

- [x] An ADR: the binary never runs as root and never drops privileges, and the platform grants
      `CAP_NET_BIND_SERVICE`. ADR-035 is that record. It does not settle how a container names its
      listener, which part 5 of it leaves open: the draft chose a setting, review showed the setting
      cannot work, and the revised decision refuses a wildcard with nothing to turn it on. Both the
      exit criterion in `00-phase.md` and the sentence in `11-first-deploy-safety.md` already said
      the right thing, because the design was written before the ADR. ADR-036 is the second record
      this feature needed, for the container's runtime directory.
- [x] `tadoru health`, with `--json`, its exit codes, and its row in `manual/cli.md`. A refused
      revision in the past does not make it fail, and neither does a blocklist serving no rules.
      Both add a clause to the line instead.
- [x] `packaging/tadoru.service`, with both roots in `ReadWritePaths`, the platform defaults on the
      command line, and `RuntimeDirectory`. It allowed `AF_NETLINK` for the name resolution of a
      blocklist fetch, until the workflow showed that resolution works without it.
- [x] `packaging/Dockerfile`, multi-stage, distroless, numbered user, one `/data` volume, and the
      health check. The runtime directory moved out of the volume, and the Spec section above says
      why. `.dockerignore` lands with it. Each `fuzz/` directory is its own cargo workspace, so the
      build context was 361 MB of build output the image threw away.
- [ ] The container's listener. ADR-035 tried a `listen_wildcard` setting and review took it apart:
      `server::udp::bind_all` refuses a wildcard too, for a correctness reason rather than a policy
      one. So the setting cannot work. The third way out is taken and the first is still the one to
      build. `manual/install.md` now documents host networking, which answers a query today and gives
      up the network namespace, and the job `image` of `.github/workflows/release.yml` asserts that it answers one. What is
      left is reading the container's own address at start, which needs a dependency and a rule for
      two addresses. Or landing `IP_PKTINFO` (`01-wire-format-and-transports/05-udp-transport.md`),
      which makes a wildcard answer correctly and lifts both refusals at once. Either one is a phase
      17 piece of work, because each changes what `listen` means rather than how the server is
      packaged.
- [x] A multi-architecture build for amd64 and arm64, wired into `packaging.yml`.
      It runs by hand with `multiarch` on, because arm64 compiles the workspace under emulation.
- [x] `packaging/compose.yaml` with the capability, the one volume and the ports. Host networking
      publishes no port, so the two ports are a commented block with the reason beside them.
- [x] `packaging/install.sh` as a draft: the user, the two roots and their modes, the unit, and the
      setup token path. It does not start the service.
- [x] A test that builds the image and runs `tadoru health` inside it. It is a workflow job rather
      than a `cargo test`. An image build inside one puts five minutes on every test run.
- [x] `manual/install.md` gains the three ways to install: the container, the unit, and the checkout.
      It also gains the checksum steps and the reason there is no one-line form.

## Testing

- **The image builds for both architectures**, in the workflow rather than only on somebody's
  machine.
- **The image runs unprivileged.** The container answers on port 5300 with no added capability, and
  on port 53 with `NET_BIND_SERVICE`. On port 53 the process is still uid 65532, which is read out
  of `/proc/PID/status` rather than assumed.
- **One volume holds both roots.** After a first start, `/data/config` and `/data/state` exist and
  hold what the storage layout says they hold.
- **The socket lives where the container can write it.** `tadoru health` inside the container reads
  `/run/tadoru`, which is the test that the runtime directory is right. A restart reuses the
  container layer, so the socket from the last run is still there and the server has to take the
  name back.
- **`tadoru health` exits zero against a running server** and non-zero with no server and with a
  missing socket.
- **A refused revision in the past does not fail the health check.** Refuse a revision, apply a good
  one, and assert the command exits zero.
- **The unit starts, serves, and restarts.** Install it on a real systemd, kill the process with
  `SIGKILL`, and assert a new main pid answers. A clean stop is not a failure, and `Restart=on-failure`
  leaves one alone.
- **The unit can write both roots.** A configuration change through the socket lands in the config
  root with `ProtectSystem=strict` in force. That is what `ReadWritePaths` is for. The edit happens
  outside that root, so the file watcher cannot do the work first.
- **The unit cannot write anywhere else.** This is the one the workflow does not prove by a refused
  write. A sandbox applies to the service's own processes, and nothing here injects one into them. What it asserts instead is the hardening systemd applied: `ProtectSystem`, `ReadWritePaths`
  and `ReadOnlyPaths` as `systemctl show` reports them, plus the ambient capability mask in
  `/proc/PID/status`. A value systemd cannot parse leaves the property at its default, and the
  service starts anyway. So reading the file is not enough.
- **The socket is created with the right mode** under `RuntimeDirectory`, which phase 03's
  peer-credential check depends on (ADR-025). A stop takes the directory with it.
- **The draft script creates what it says** and leaves the service stopped and disabled. It runs on
  the workflow runner rather than in a container with systemd, because the runner already is one.
- **A checksum mismatch stops the install** (needs the release that `install.sh` has no fetch step
  for, and phase 18 owns that). There is nothing to check a checksum against yet, so this is the one
  test in the list with nothing to run.

## References

- `11-first-deploy-safety.md` - what the server answers, which this file starts.
- `14-benchmark-harness.md` - the measurement that decides between the C library and a static
  build.
- `03-config-store-and-api/01-storage-roots.md` - the roots the unit and the image mount.
- `03-config-store-and-api/06-config-cli.md` - the command set `health` joins.
- `03-config-store-and-api/10-auth-tokens.md` - the setup token the installer points at.
- `00-project/05-storage-layout.md` - the owners and modes the installer creates.
- `00-project/02-decisions.md` - ADR-010 (packaging before the first deploy) and ADR-025 (the socket
  the health command reads). Also ADR-035 (never root, and the container listener left open) and
  ADR-036 (the container's runtime directory is on the image).
