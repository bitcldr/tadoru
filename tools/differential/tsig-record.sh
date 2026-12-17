#!/usr/bin/env bash
# Record signed exchanges of BIND 9.20, dig, nsupdate and dnspython, as the TSIG fixtures of
# tadoru-core.
#
# BIND, the tools and the relay that keeps each message run in one container with no network, so
# nothing listens beyond the loopback of the container, and no port of the machine is published.
# tsig-record/record.py says what each fixture holds. The container is removed at the end, and the
# fixtures replace those of the output directory whole. tools/differential/README.md says how the tests
# of tadoru-core read them.
#
#   ./tools/differential/tsig-record.sh
#
# Options:
#   --out DIR       where the fixtures go. Default crates/core/tests/fixtures/tsig
#   --base IMAGE    the image BIND is installed on. Default the Debian of bind/Dockerfile
#
# A record makes new secrets and new times, so every fixture changes. Record again only where a
# case is added or a tool must change, and commit the fixtures with the change.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
OUT="$repo/crates/core/tests/fixtures/tsig"
BASE=""
IMAGE="tadoru-differential-bind"
TOOLS="tadoru-differential-tsig"
CONTAINER="tadoru-differential-tsig-$$"
# One fixture per algorithm of this server, and the one whose key name is a pointer.
FIXTURES=(hmac-sha1 hmac-sha1-96 hmac-sha224 hmac-sha256 hmac-sha256-128 hmac-sha384
	hmac-sha384-192 hmac-sha512 hmac-sha512-256 pointer)

die() {
	echo "tsig-record.sh: $*" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--out) OUT="$2"; shift 2 ;;
	--base) BASE="$2"; shift 2 ;;
	*) die "unknown option $1" ;;
	esac
done

command -v docker >/dev/null || die "docker is needed to run BIND"

SCRATCH=$(mktemp -d)

stop() {
	docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
	rm -rf "${SCRATCH:?}"
}
trap stop EXIT
trap 'stop; exit 130' INT TERM

build=(docker build -q -t "$IMAGE")
[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
docker build -q -t "$TOOLS" --build-arg "IMAGE=$IMAGE" "$here/tsig-record" >/dev/null ||
	die "the image of the tools did not build"

# No network: the container has its loopback alone, where named, the relay and the tools meet.
docker run --name "$CONTAINER" --network none "$TOOLS" /out ||
	{ docker logs "$CONTAINER" 2>&1 | tail -n 40 >&2; die "the record failed"; }
docker cp "$CONTAINER:/out/." "$SCRATCH/out" >/dev/null ||
	die "the fixtures did not come out of the container"

for name in "${FIXTURES[@]}"; do
	[ -s "$SCRATCH/out/$name.json" ] || die "the record made no $name.json"
done
count=$(find "$SCRATCH/out" -name '*.json' | wc -l)
[ "$count" -eq "${#FIXTURES[@]}" ] || die "the record made $count fixtures, not ${#FIXTURES[@]}"

# The fixtures go whole, so that one the record no longer makes does not stay behind.
mkdir -p "$OUT"
rm -f "$OUT"/*.json
for name in "${FIXTURES[@]}"; do
	cp "$SCRATCH/out/$name.json" "$OUT/$name.json"
done
echo "tsig-record.sh: ${#FIXTURES[@]} fixtures in $OUT"
