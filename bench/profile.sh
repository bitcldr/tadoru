#!/bin/bash
#
# Take a flame graph of the server while a load runs. See
# docs/04-blocking-and-first-deploy/14-benchmark-harness.md.
#
# A profile of an idle server shows an idle server, so this starts the load itself and profiles for
# exactly the window the load covers.
#
#   ./run.sh serve &                      # one terminal, or another machine
#   ./profile.sh --server 127.0.0.1:5300  # this one
#
# The output is a flame graph, and nothing from it goes in the record except a sentence about what it
# showed. A repository is not the place for a hundred images.

set -euo pipefail

SERVER="127.0.0.1:5300"
LOAD="hot"
DURATION=60
RATE=120000
CLIENTS=8
THREADS=8
OUTSTANDING=512
SCRATCH="${TMPDIR:-/tmp}/ariadne-bench"
OUT="$SCRATCH/flamegraph.svg"
PID=""

usage() {
	cat <<'EOF'
Usage: profile.sh [options]

  --server ADDR:PORT  The server to load. Default 127.0.0.1:5300
  --pid N             The server process to profile. Default: found by name
  --load NAME         hot, mixed or blocked. Default hot
  --duration N        Seconds to profile, which is also the load length. Default 60
  --rate N            Queries a second to offer. Default 120000
  --scratch DIR       Where the query files are. Default $TMPDIR/ariadne-bench
  --out PATH          Where the flame graph goes. Default $SCRATCH/flamegraph.svg
EOF
}

say() { printf '%s\n' "$*" >&2; }
die() {
	say "profile.sh: $*"
	exit 1
}

while [ $# -gt 0 ]; do
	case "$1" in
	--server)
		SERVER="$2"
		shift 2
		;;
	--pid)
		PID="$2"
		shift 2
		;;
	--load)
		LOAD="$2"
		shift 2
		;;
	--duration)
		DURATION="$2"
		shift 2
		;;
	--rate)
		RATE="$2"
		shift 2
		;;
	--scratch)
		SCRATCH="$2"
		shift 2
		;;
	--out)
		OUT="$2"
		shift 2
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument: $1" ;;
	esac
done

command -v dnsperf >/dev/null || die "dnsperf is not installed, and a profile needs the load"
# `flamegraph`, not `cargo flamegraph`. The cargo front end builds and runs a target of its own and
# takes no `--pid`, and neither of the two takes a `--duration`. Attaching is the standalone
# command, and the window comes from a signal below.
command -v flamegraph >/dev/null || die "flamegraph is not installed: cargo install flamegraph"

file="$SCRATCH/$LOAD.txt"
[ -f "$file" ] || die "$file is not there. Run run.sh serve, or queries.py, first"

if [ -z "$PID" ]; then
	# The server under test, not the fixture upstream. `run.sh serve` writes the pid down, which is
	# the only way to tell the two apart by more than luck.
	if [ -f "$SCRATCH/under-test.pid" ]; then
		PID=$(cat "$SCRATCH/under-test.pid")
	else
		PID=$(pgrep -f 'ariadne' | head -1) || true
	fi
fi
[ -n "$PID" ] || die "no server process found. Pass --pid"
kill -0 "$PID" 2>/dev/null || die "process $PID is not running"

if [ "$(uname)" != "Linux" ]; then
	say "profile.sh: this is $(uname), where the tool behind the same front end is dtrace and it"
	say "profile.sh: needs root. It gives a different picture of the same code, so name the"
	say "profile.sh: platform in the record beside whatever the profile showed."
fi

host=${SERVER%:*}
port=${SERVER##*:}

say "profiling pid $PID for $DURATION seconds, under the $LOAD load"

# The load first, in the background, so the profiler starts on a busy server rather than an idle
# one. Both windows are the same length.
dnsperf -s "$host" -p "$port" -d "$file" -c "$CLIENTS" -T "$THREADS" \
	-Q "$RATE" -q "$OUTSTANDING" -l "$DURATION" -e >/dev/null 2>&1 &
load_pid=$!

# Attached to a running process, `flamegraph` records until it is interrupted. So the window is a
# sleep and a signal rather than a flag: `perf` writes its data out on SIGINT, and `flamegraph` then
# renders it.
flamegraph --pid "$PID" --output "$OUT" &
graph_pid=$!

sleep "$DURATION"
kill -INT "$graph_pid" 2>/dev/null || true

# It renders after the signal, which takes longer than the recording on a big capture.
wait "$graph_pid" || die "flamegraph failed. On Linux it needs perf and kernel.perf_event_paranoid below 2"
wait "$load_pid" 2>/dev/null || true
say "wrote $OUT"
