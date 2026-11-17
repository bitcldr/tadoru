# The image of a release (ADR-359). It compiles nothing: it copies the two binaries of the release
# build into the runtime layout of packaging/Dockerfile, so the image runs the very binary of each
# archive. See "The build", step 5, in docs/18-ops-polish/01-packaging-final.md.
#
# The context is a directory that holds `tadoru-amd64` and `tadoru-arm64`, each taken from its
# release archive. `release.yml` builds it with `--provenance=false --sbom=false`, one image name,
# and `--output type=oci`, and `cargo xtask release check-payload` reads the export.
# tadoru/tests/packaging.rs holds this file to the rules that both Dockerfiles share.
#
# Each base is named by its tag and the digest of its index of platforms, so two builds of one
# commit start from the same bytes. Only a commit moves a digest: read the new one with
# `docker buildx imagetools inspect <tag>`.

# The file capability and the seed directories. This stage runs on the platform of the build, so
# no stage of the target platform runs a command, and no build runs under emulation. The package
# comes first, before the argument of the platform, so both platforms share that layer.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS caps
RUN apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /seed/data /seed/run/tadoru
ARG TARGETARCH
COPY tadoru-${TARGETARCH} /tadoru
# The right to bind port 53, carried by the binary itself (ADR-062). packaging/Dockerfile says why
# a capability of the container does not reach uid 65532.
RUN setcap cap_net_bind_service=+ep /tadoru \
 && getcap /tadoru

FROM gcr.io/distroless/cc-debian12@sha256:e5d81ddde149641e2a9ba55be4545bc125c67de07508b03ba4c22e6eb0ded5aa

# One volume, holding the config root and the state root, owned by the user that runs the server.
# packaging/Dockerfile says why each directory is made here.
COPY --from=caps --chown=65532:65532 /seed/data /data
VOLUME ["/data"]

# The runtime directory, which holds the management socket that `tadoru health` reads.
COPY --from=caps --chown=65532:65532 /seed/run/tadoru /run/tadoru

# The binary last, and alone in its layer, so check-payload finds it as the whole top layer of
# each image: `usr/`, `usr/bin/` and `usr/bin/tadoru`, owned by root at 0755, with the capability.
COPY --from=caps --chown=0:0 --chmod=0755 /tadoru /usr/bin/tadoru

# A number rather than a name, because this image holds no /etc/passwd worth reading.
USER 65532:65532

ENTRYPOINT ["/usr/bin/tadoru"]
CMD ["--data-dir", "/data"]

# The command is in the image, so this needs no shell. Distroless has none.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD ["/usr/bin/tadoru", "health"]
