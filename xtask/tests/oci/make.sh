#!/bin/sh
# Makes the OCI archives of xtask/src/image.rs again: tiny images that BuildKit exports with
# `--output type=oci`, as the release build exports its image. Each holds one file,
# /usr/bin/tadoru, whose bytes are a line that names its architecture. `setcap` runs in a stage
# of the build platform, as in step 5 of "The build" in docs/18-ops-polish/01-packaging-final.md,
# and the stage of the target platform runs no command.
#
#   good.tar    linux/amd64 and linux/arm64
#   one.tar     linux/amd64 alone
#   three.tar   linux/amd64, linux/arm64 and linux/riscv64
#   attest.tar  the two platforms, with the provenance attestation of BuildKit
#   nocap.tar   the two platforms, and no capability on the arm64 binary
#   differ.tar  the two platforms, and the amd64 binary in the arm64 image
#
# Run it from anywhere, with Docker and buildx: sh xtask/tests/oci/make.sh. The exporter of OCI
# archives needs a builder of the driver docker-container, so the script makes one, tadoru-oci,
# on the pinned BuildKit, where none is there yet. The fixtures in the repository came from
# BuildKit v0.34.0, through buildx v0.38.1 of Docker Desktop.
set -eu
docker buildx inspect tadoru-oci > /dev/null 2>&1 \
  || docker buildx create --name tadoru-oci --driver docker-container \
    --driver-opt image=moby/buildkit:v0.34.0 > /dev/null
here=$(cd "$(dirname "$0")" && pwd)
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
for arch in amd64 arm64 riscv64; do
  printf 'fake tadoru of %s\n' "$arch" > "$context/tadoru-$arch"
done
mkdir -p "$context/base/etc" "$context/base/usr/bin"
printf 'ID=fixture\n' > "$context/base/etc/os-release"
printf 'not a shell\n' > "$context/base/usr/bin/sh"
cat > "$context/Dockerfile" <<'EOF'
FROM --platform=$BUILDPLATFORM public.ecr.aws/docker/library/alpine:3.20 AS caps
ARG TARGETARCH
ARG BINARY_OF=
ARG NO_CAP_ON=
COPY tadoru-* /in/
RUN apk add --no-cache libcap \
 && install -m 755 "/in/tadoru-${BINARY_OF:-$TARGETARCH}" /tadoru \
 && if [ "$TARGETARCH" != "$NO_CAP_ON" ]; then setcap cap_net_bind_service=+ep /tadoru; fi \
 && mkdir -p /seed/data /seed/run/tadoru
FROM scratch
COPY base/ /
COPY --from=caps --chown=65532:65532 /seed/data /data
COPY --from=caps --chown=65532:65532 /seed/run/tadoru /run/tadoru
COPY --from=caps --chown=0:0 --chmod=0755 /tadoru /usr/bin/tadoru
EOF
build() {
  name=$1 platforms=$2
  shift 2
  docker buildx build --builder tadoru-oci --platform "$platforms" --provenance=false --sbom=false \
    --build-arg SOURCE_DATE_EPOCH=1750000000 "$@" \
    --output "type=oci,dest=$here/$name.tar,rewrite-timestamp=true" "$context"
}
two=linux/amd64,linux/arm64
build good "$two"
build one linux/amd64
build three "$two,linux/riscv64"
build attest "$two" --provenance=mode=min
build nocap "$two" --build-arg NO_CAP_ON=arm64
# `--build-arg` reaches every platform, so the build of each platform names the binary it takes.
build differ "$two" --build-arg BINARY_OF=amd64
