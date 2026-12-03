# The container image, built in three stages so the final one holds the binary and nothing else.
#
# Read what manual/server/install.md says about the listener before you run this. The default is
# 127.0.0.1:5300, and a published port on a bridge network cannot reach loopback inside the
# container. Host networking is the deployment that works today, and manual/server/install.md says
# what it costs.

# The web console, built from console/ and its lock file. The image never takes the console/out/ of
# a checkout: .dockerignore keeps it out of the context, so the image embeds the build of this stage
# alone. Each base names its tag and the digest of its index of platforms. The tag of Node is the
# exact version of mise.toml at the root, and the tag of Rust is the channel of rust-toolchain.toml.
# A move of a pin moves the tag and the digest together. pnpm is the version that `packageManager` of
# console/package.json names, through corepack. Node stopped shipping corepack in Node 25, so the
# stage installs a pinned corepack with npm, and the pin moves by hand. tadoru/tests/packaging.rs
# holds both to mise.toml. The stage runs on the platform of the build, so a build for amd64 and
# arm64 builds the console once: its files are the same for both.
FROM --platform=$BUILDPLATFORM node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS console
WORKDIR /src/console
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN npm install --global corepack@0.36.0
RUN corepack enable
# The manifests first, so a change of the source keeps the layer of the install.
COPY console/package.json console/pnpm-lock.yaml console/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY console/ ./
RUN pnpm build

FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /src
COPY . .
# The console of the stage above, where build.rs of console-files reads it. .dockerignore keeps the
# console/out/ of a checkout out of the context; the `rm` holds that even where a rule lets it in,
# so no file of a local build can mix with the build of the stage.
RUN rm -rf console/out
COPY --from=console /src/console/out console/out
# The time of the commit this image builds, which the build script reads for the clock floor. The
# context holds no `.git`, so the workflow passes it: `--build-arg SOURCE_DATE_EPOCH=$(git log -1
# --format=%ct)`. Without it the floor comes from the clock of this build alone. Both are safe. The
# commit time gives every build of one commit the same floor.
ARG SOURCE_DATE_EPOCH
# The commit this image builds, which `tadoru --version` and `GET /api/info` show. The workflow
# passes it the same way: `--build-arg TADORU_COMMIT=$(git rev-parse --short HEAD)`. Without it the
# binary names no commit. The build script refuses any text but 7 to 40 lower-case hexadecimal
# digits.
ARG TADORU_COMMIT
# `--locked` so the image builds the dependency versions this repository tested, rather than
# whatever is newest on the day somebody builds it. The feature `console` embeds console/out/, so
# `console_listen` can serve the console (manual/server/install.md).
RUN cargo build --release --locked -p tadoru --bin tadoru --features console
# The right to bind port 53, carried by the binary itself. Docker gives a capability to root alone
# and never as an ambient one, so `--cap-add NET_BIND_SERVICE` does not reach uid 65532, and on host
# networking the host's limit of port 1024 applies. A file capability is raised at exec while the
# container's bounding set holds it, and Docker's default set does. A container started with
# `--cap-drop ALL` must add NET_BIND_SERVICE back, or the binary does not start. Found by the
# packaging workflow, which had never passed its port 53 step.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin \
 && setcap cap_net_bind_service=+ep target/release/tadoru \
 && getcap target/release/tadoru
# Two directories, made here because the final stage has no shell to make them with. The `COPY`
# lines below carry them across with their owner.
#
# Without the first one the volume belongs to root, uid 65532 cannot write in it, and the first
# start stops at `/data/config/bootstrap.toml: Permission denied (os error 13)`. Found by running
# the image.
RUN mkdir -p /seed/data /seed/run/tadoru

FROM gcr.io/distroless/cc-debian12@sha256:e5d81ddde149641e2a9ba55be4545bc125c67de07508b03ba4c22e6eb0ded5aa
# `cc` rather than `scratch`, because the binary links the system C library for name resolution and
# time. A static musl build fits `scratch` and changes how the allocator behaves, which is a
# measurement for the benchmark harness rather than a default.
COPY --from=build /src/target/release/tadoru /usr/bin/tadoru

# One volume, holding the config root and the state root. `--data-dir /data` is the shorthand for
# exactly this: /data/config and /data/state.
#
# A bind mount from the host replaces this ownership with the host directory's own. Run
# `chown -R 65532:65532` on that directory first, or the start fails the same way.
COPY --from=build --chown=65532:65532 /seed/data /data
VOLUME ["/data"]

# The runtime directory, which holds the management socket that `tadoru health` reads. It is the
# Linux default, so no flag names it, and shipping it owned by 65532 is what lets an unprivileged
# user have it. The server creates a runtime directory that is not there, and uid 65532 cannot
# create one under /run.
#
# It stays out of the volume for two reasons. A socket is not data, so it has no business surviving
# the container that made it. And a bind mount is often a filesystem that cannot hold a socket at
# all: a mount from macOS answers `the management API failed: Invalid argument (os error 22)`. The
# container's own layer holds one anywhere. Found by running the image.
COPY --from=build --chown=65532:65532 /seed/run/tadoru /run/tadoru

# A number rather than a name, because this image holds no /etc/passwd worth reading. 65532 is the
# `nonroot` user of the distroless images.
USER 65532:65532

# No EXPOSE. The default listener is 127.0.0.1:5300, so `EXPOSE 53` would make `docker run -P`
# publish a port with nothing behind it. Host networking ignores EXPOSE either way. A line here
# belongs with a listener that a container can name, which is not built.

ENTRYPOINT ["/usr/bin/tadoru"]
CMD ["--data-dir", "/data"]

# The command is in the image, so this needs no shell and no curl. Distroless has neither. It reads
# the default runtime directory, which is the one the server binds above.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD ["/usr/bin/tadoru", "health"]
