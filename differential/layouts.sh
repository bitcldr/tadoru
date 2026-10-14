#!/usr/bin/env bash
# Read each case of a `(` that opens an entry with this server and with BIND, and print a table of
# where each reading puts the record (docs/09-authoritative-zones/04-zone-files.md).
#
# Writes the cases of layouts/cases.py, reads each one with the example `master_dump` of the zone
# crate and with `named-checkzone -D` in the image of bind/Dockerfile, and prints the table of
# layouts/compare.py. The probe decides nothing: the exit status is 0 where both readers ran on
# every case, each with the status 0 for a reading or 1 for a refusal.
#
#   ./differential/layouts.sh
#
# Options:
#   --base IMAGE    the image BIND is installed on. Default the Debian of bind/Dockerfile
#   --keep          leaves the cases and the readings in the scratch directory, and names it

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
BASE=""
KEEP=""
IMAGE="tadoru-differential-bind"

die() {
	echo "layouts.sh: $*" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--base) BASE="$2"; shift 2 ;;
	--keep) KEEP=1; shift ;;
	*) die "unknown option $1" ;;
	esac
done

command -v docker >/dev/null || die "docker is needed to run BIND"
command -v python3 >/dev/null || die "python3 is needed to write and compare the cases"
command -v cargo >/dev/null || die "cargo is needed to build master_dump"

SCRATCH=$(mktemp -d)
cleanup() {
	if [ -n "$KEEP" ]; then
		echo "layouts.sh: the cases and the readings are in $SCRATCH" >&2
	else
		rm -rf "$SCRATCH"
	fi
}
trap cleanup EXIT

python3 "$here/layouts/cases.py" "$SCRATCH/cases" || die "the cases were not written"
# The container reads the cases as another user.
chmod -R a+rX "$SCRATCH/cases"

cargo build --quiet --manifest-path "$repo/Cargo.toml" -p zone --example master_dump ||
	die "master_dump did not build"
# The target directory can sit anywhere, so cargo says where.
target=$(cargo metadata --format-version 1 --no-deps --manifest-path "$repo/Cargo.toml" |
	python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])') ||
	die "cargo metadata named no target directory"
DUMP="$target/debug/examples/master_dump"
[ -x "$DUMP" ] || die "$DUMP is not there after the build"

build=(docker build -q -t "$IMAGE")
[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
echo "BIND: $(docker run --rm --network none --entrypoint named "$IMAGE" -v)"

mkdir -p "$SCRATCH/cases/results"
for file in "$SCRATCH"/cases/*.zone; do
	name=$(basename "$file" .zone)
	out="$SCRATCH/cases/results/$name"
	mkdir -p "$out"
	status=0
	"$DUMP" home.arpa "$file" >"$out/ours" 2>&1 || status=$?
	echo "$status" >"$out/ours.status"
	status=0
	docker run --rm --network none --entrypoint named-checkzone \
		-v "$SCRATCH/cases:/cases:ro" "$IMAGE" \
		-D -o - home.arpa "/cases/$name.zone" >"$out/theirs" 2>&1 || status=$?
	echo "$status" >"$out/theirs.status"
done

python3 "$here/layouts/compare.py" "$SCRATCH/cases"
