#!/usr/bin/env bash
# Compare the answers of this server with those of BIND on the same zone files.
#
# Starts this server on the fixture, starts BIND in a container on the same zone files, asks both
# every question of questions.txt, and prints where they differ. The exit status is that of
# compare.py: 0 where every answer agrees. differential/README.md says what each file is for.
#
#   cargo build --release --bin tadoru
#   ./differential/run.sh
#
# Options:
#   --binary PATH   the tadoru to run. Default target/release/tadoru
#   --ours PORT     where this server answers on 127.0.0.1. Default 5300
#   --theirs PORT   where BIND answers on 127.0.0.1. Default 5301
#   --base IMAGE    the image BIND is installed on. Default the Debian of bind/Dockerfile
#   --exports       BIND serves what `tadoru zone export` prints for each zone, rather than the
#                   files. named-checkzone reads each export, and it must warn about nothing that
#                   it does not warn about in the file itself. The answers must still agree.
#
# A zone whose records hold an ANAME is never served by BIND: BIND reads no ANAME in a file, and no
# transfer carries one (ADR-068). BIND leaves it out of named.conf, and compare.py leaves its names
# out of the comparison.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
BINARY="$repo/target/release/tadoru"
OURS=5300
THEIRS=5301
BASE=""
EXPORTS=""
IMAGE="tadoru-differential-bind"
CONTAINER="tadoru-differential-bind-$$"

die() {
	echo "run.sh: $*" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--binary) BINARY="$2"; shift 2 ;;
	--ours) OURS="$2"; shift 2 ;;
	--theirs) THEIRS="$2"; shift 2 ;;
	--base) BASE="$2"; shift 2 ;;
	--exports) EXPORTS=1; shift ;;
	*) die "unknown option $1" ;;
	esac
done

[ -x "$BINARY" ] || die "$BINARY is not there. Run cargo build --release --bin tadoru first"
[ "$OURS" != "$THEIRS" ] || die "--ours and --theirs are one port, so one server would answer both"
command -v dig >/dev/null || die "dig is needed to ask both servers"
command -v docker >/dev/null || die "docker is needed to run BIND"
command -v python3 >/dev/null || die "python3 is needed to compare the answers"

# Whether a records file holds an ANAME, on a line that is not a comment.
holds_aname() {
	grep -Eiq '^[^;]*[[:space:]]ANAME[[:space:]]' "$1"
}

# The zones of the fixture: the directory and the name of each one BIND can serve, and the names of
# those that hold an ANAME, which BIND cannot.
ids=()
names=()
anames=()
for meta in "$here"/zones/*/zone.toml; do
	id=$(basename "$(dirname "$meta")")
	name=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$meta")
	[ -n "$name" ] || die "$meta declares no name"
	if holds_aname "$here/zones/$id/records.zone"; then
		anames+=("$name")
	else
		ids+=("$id")
		names+=("$name")
	fi
done
[ "${#ids[@]}" -gt 0 ] || die "the fixture holds no zone that BIND can serve"
leave=()
for name in ${anames[@]+"${anames[@]}"}; do
	leave+=(--leave-out "$name")
done

# Whether a server on 127.0.0.1:PORT answers the SOA of the parent zone. `dig +short` prints a
# timeout on standard output, so the test is a line that is not a comment of dig.
answers() {
	dig +short +norec +timeout=1 +tries=1 @127.0.0.1 -p "$1" example.test SOA 2>/dev/null |
		grep -qv '^;'
}

# Nothing may answer on either port before the two start. A server left from another run would
# otherwise answer in the place of one of them, and the test would compare it with itself.
for port in "$OURS" "$THEIRS"; do
	if answers "$port"; then
		die "something already answers on 127.0.0.1:$port. Stop it, or move the port"
	fi
done

SCRATCH=$(mktemp -d)
PID=""

stop() {
	if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
		kill "$PID" 2>/dev/null || true
		wait "$PID" 2>/dev/null || true
	fi
	docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
	rm -rf "${SCRATCH:?}"
}
trap stop EXIT
trap 'stop; exit 130' INT TERM

# This server: the fixture configuration, and the zones beside it as a config root holds them.
mkdir -p "$SCRATCH/config" "$SCRATCH/state" "$SCRATCH/run"
cp -R "$here/config/." "$SCRATCH/config/"
cp -R "$here/zones" "$SCRATCH/config/zones"
sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
rm -f "$SCRATCH/config/node.toml.orig"
grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
	die "the listen line of config/node.toml did not take the port"

# BIND: one zone statement per zone it can serve, with the name its zone.toml declares.
{
	echo 'options {'
	echo '    directory "/var/cache/bind";'
	echo '    listen-on port 53 { any; };'
	echo '    listen-on-v6 { none; };'
	echo '    recursion no;'
	echo '    minimal-responses no-auth;'
	echo '    dnssec-validation no;'
	echo '    allow-query { any; };'
	echo '};'
	for at in "${!ids[@]}"; do
		echo "zone \"${names[$at]}\" { type primary; file \"/zones/${ids[$at]}/records.zone\"; };"
	done
} >"$SCRATCH/named.conf"
chmod 644 "$SCRATCH/named.conf"

build=(docker build -q -t "$IMAGE")
[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
	--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
PID=$!

# Each server answers the SOA of the parent zone once it has read its zones.
ready() {
	for _ in $(seq 1 40); do
		answers "$1" && return 0
		sleep 0.5
	done
	return 1
}
ready "$OURS" || { cat "$SCRATCH/tadoru.log" >&2; die "this server did not answer"; }

# The files BIND serves: the fixture, or with --exports what this server prints for each zone. This
# server adopted the fixture when it started, so the export is of the zones it answers from.
zones="$here/zones"
if [ -n "$EXPORTS" ]; then
	zones="$SCRATCH/exports"
	for id in "${ids[@]}"; do
		mkdir -p "$zones/$id"
		"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
			--runtime-dir "$SCRATCH/run" zone export "$id" >"$zones/$id/records.zone" ||
			die "this server did not export the zone $id"
	done
	chmod -R a+rX "$zones"
fi

docker run -d --name "$CONTAINER" \
	-p "127.0.0.1:$THEIRS:53/udp" -p "127.0.0.1:$THEIRS:53/tcp" \
	-v "$zones:/zones:ro" \
	-v "$here/zones:/fixture:ro" \
	-v "$SCRATCH/named.conf:/etc/bind/named.conf:ro" \
	"$IMAGE" >/dev/null || die "BIND did not start"

ready "$THEIRS" || { docker logs "$CONTAINER" >&2; die "BIND did not answer"; }

# Each export reads in BIND, and adds no warning to those of the file it came from. The fixture
# has delegations with no glue on purpose, and named-checkzone warns about those in both.
if [ -n "$EXPORTS" ]; then
	for at in "${!ids[@]}"; do
		id=${ids[$at]}
		name=${names[$at]}
		written=$(docker exec "$CONTAINER" named-checkzone "$name" "/fixture/$id/records.zone" 2>&1) ||
			{ echo "$written" >&2; die "named-checkzone refuses the fixture of $id"; }
		exported=$(docker exec "$CONTAINER" named-checkzone "$name" "/zones/$id/records.zone" 2>&1) ||
			{ echo "$exported" >&2; die "named-checkzone refuses the export of $id"; }
		# Sorted into files, so a failed sort stops the run rather than feed comm nothing.
		printf '%s\n' "$written" | sort >"$SCRATCH/written.txt" || die "sort failed"
		printf '%s\n' "$exported" | sort >"$SCRATCH/exported.txt" || die "sort failed"
		added=$(comm -13 "$SCRATCH/written.txt" "$SCRATCH/exported.txt")
		[ -z "$added" ] || { echo "$added" >&2; die "named-checkzone warns about the export of $id"; }
	done
	echo "named-checkzone reads the export of each zone, with no warning the fixture does not have"
fi
# Both are still the two that were started: this server's process, and BIND's container.
kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/tadoru.log" >&2; die "this server stopped"; }
[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = "true" ] ||
	{ docker logs "$CONTAINER" >&2; die "BIND stopped"; }

echo "BIND: $(docker exec "$CONTAINER" named -v)"
echo "this server: $("$BINARY" --version 2>/dev/null || echo "$BINARY")"
echo
python3 "$here/compare.py" --ours "127.0.0.1:$OURS" --theirs "127.0.0.1:$THEIRS" \
	--questions "$here/questions.txt" ${leave[@]+"${leave[@]}"}
