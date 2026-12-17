#!/bin/bash
#
# Run a benchmark, or serve one. See manual/server/benchmarks.md for what each load measures and
# what the two targets are.
#
# A real run is two machines, so this has two sides:
#
#   On the server machine:     ./run.sh serve --listen 192.168.1.2:5300
#   On the generator machine:  ./run.sh load --server 192.168.1.2:5300 --generator 192.168.1.3
#
# One machine works too, and says so in the record:
#
#   ./run.sh load --local
#
# A comparison runs the fixture upstream on the generator, apart from the server under test:
#
#   On the generator machine:  ./run.sh upstream --upstream 192.168.1.3:5301
#   On the server machine:     ./run.sh serve --no-upstream --upstream 192.168.1.3:5301 ...
#
# A number from one machine is not the target. The target names a second machine, because loopback
# skips the driver path and flatters the result. `load --local` marks every block it prints.

set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)

MODE=""
SCRATCH="${TMPDIR:-/tmp}/tadoru-bench"
LISTEN="127.0.0.1:5300"
UPSTREAM="127.0.0.1:5301"
SERVER=""
GENERATOR="127.0.0.1"
LISTS="$repo/crates/blocklist/tests/lists"
BINARY="$repo/target/release/tadoru"
GROUP="one"
RATE=120000
LENGTH=60
WARMUP=30
CLIENTS=8
THREADS=8
OUTSTANDING=512
HOT=1000
MIXED=100000
BLOCKED=10000
HIT_RATIO=0.95
RESPONSE_BYTES=512
LOCAL=0
NO_BLOCKING=0
LOADS="hot mixed blocked"
METRICS=""
NO_UPSTREAM=0
ASSEMBLE_ONLY=0
UPSTREAM_METRICS="127.0.0.1:9154"
# Which of the two instances this run holds. The mode and --no-upstream settle it below.
HAS_UNDER=1
HAS_UP=1
# The repository samples, which are the only lists that get their comment lines dropped.
SAMPLES="$repo/crates/blocklist/tests/lists"

usage() {
	cat <<'EOF'
Usage: run.sh serve    [options]
       run.sh upstream [options]
       run.sh load     [options]

  serve     Assemble the two config roots, start both instances, and wait.
  upstream  Assemble the root of the fixture upstream alone, start it, and wait. For a run where
            the upstream is on the generator and the server under test is on another machine.
  load      Prefill, warm up, measure, and print a record block per load.

Options, and which mode reads each:

  --listen ADDR:PORT    serve  Where the server under test answers. Default 127.0.0.1:5300
  --upstream ADDR:PORT  serve, upstream
                               Where the fixture upstream answers. Default 127.0.0.1:5301. With
                               --no-upstream it is where the forward of the server under test points
  --no-upstream         serve  Start the server under test alone. The upstream runs elsewhere, as
                               `run.sh upstream`
  --upstream-metrics ADDR:PORT
                        upstream
                               Where the upstream serves its metrics, on the host that runs it.
                               Default 127.0.0.1:9154
  --assemble-only       serve, upstream
                               Write the config roots and stop, which starts no server
  --generator ADDR      both   The generator's address. `serve` puts it in a client entry, and
                               `load` binds it and names it in the record. Both sides need the same
                               value, or the generator lands in the wrong group
  --group NAME          serve  Which client group the generator is in: one, five or none
  --no-blocking         serve  Load no blocklist source, for the cost-of-blocking comparison
  --lists DIR           serve  Where the blocklist files are. Default the repository samples
  --binary PATH         serve  The tadoru to run. Default target/release/tadoru

  --server ADDR:PORT    load   The server to measure. Required unless --local
  --metrics URL         load   The server's Prometheus endpoint. Default: the server host at 9153
  --local               load   Start the servers here too, and mark the record same-machine
  --loads "a b"         load   Which of hot, mixed, blocked and cold to run. Default the first three
  --rate N              load   Queries a second to offer. Default 120000
  --length N            load   The measured window in seconds. Default 60
  --warmup N            load   Seconds to discard first. Default 30
  --clients N           load   dnsperf clients. Default 8
  --threads N           load   dnsperf threads. Default 8
  --outstanding N       load   Queries in flight at once. Default 512

  --scratch DIR         both   Where the roots and query files go
  --hot N               both   Names in hot.txt. Default 1000
  --mixed N             both   Queries in mixed.txt. Default 100000
  --blocked N           both   Queries in blocked.txt. Default 10000
  --hit-ratio N         both   The share of mixed.txt the cache answers. Default 0.95
  --response-bytes N    both   The answer size to aim at. Default 512
EOF
}

say() { printf '%s\n' "$*" >&2; }
die() {
	say "run.sh: $*"
	exit 1
}

case "${1:-}" in
serve | load | upstream)
	MODE="$1"
	shift
	;;
-h | --help)
	usage
	exit 0
	;;
*)
	usage >&2
	exit 2
	;;
esac

while [ $# -gt 0 ]; do
	case "$1" in
	--listen)
		LISTEN="$2"
		shift 2
		;;
	--upstream)
		UPSTREAM="$2"
		shift 2
		;;
	--server)
		SERVER="$2"
		shift 2
		;;
	--metrics)
		METRICS="$2"
		shift 2
		;;
	--generator)
		GENERATOR="$2"
		shift 2
		;;
	--group)
		GROUP="$2"
		shift 2
		;;
	--lists)
		LISTS="$2"
		shift 2
		;;
	--binary)
		BINARY="$2"
		shift 2
		;;
	--scratch)
		SCRATCH="$2"
		shift 2
		;;
	--loads)
		LOADS="$2"
		shift 2
		;;
	--rate)
		RATE="$2"
		shift 2
		;;
	--length)
		LENGTH="$2"
		shift 2
		;;
	--warmup)
		WARMUP="$2"
		shift 2
		;;
	--clients)
		CLIENTS="$2"
		shift 2
		;;
	--threads)
		THREADS="$2"
		shift 2
		;;
	--outstanding)
		OUTSTANDING="$2"
		shift 2
		;;
	--hot)
		HOT="$2"
		shift 2
		;;
	--mixed)
		MIXED="$2"
		shift 2
		;;
	--blocked)
		BLOCKED="$2"
		shift 2
		;;
	--hit-ratio)
		HIT_RATIO="$2"
		shift 2
		;;
	--response-bytes)
		RESPONSE_BYTES="$2"
		shift 2
		;;
	--local)
		LOCAL=1
		shift
		;;
	--no-blocking)
		NO_BLOCKING=1
		shift
		;;
	--no-upstream)
		NO_UPSTREAM=1
		shift
		;;
	--upstream-metrics)
		UPSTREAM_METRICS="$2"
		shift 2
		;;
	--assemble-only)
		ASSEMBLE_ONLY=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument: $1" ;;
	esac
done

# The instances this run holds. `upstream` is the fixture upstream alone, and `--no-upstream` is the
# server under test alone. A run that measures here starts both, because it needs both.
case "$MODE" in
upstream)
	HAS_UNDER=0
	[ "$NO_UPSTREAM" -eq 0 ] || die "--no-upstream and the mode upstream contradict each other"
	;;
serve) [ "$NO_UPSTREAM" -eq 0 ] || HAS_UP=0 ;;
load)
	[ "$NO_UPSTREAM" -eq 0 ] || die "--no-upstream is for serve, because load --local needs the upstream"
	[ "$ASSEMBLE_ONLY" -eq 0 ] || die "--assemble-only is for serve and upstream"
	;;
esac

# The query files and the fixture zone. Both sides build them, because both sides need them: the
# server serves the zone and the generator reads the query files. The seed is fixed, so the two
# sides build the same files without copying anything between the machines.
build_queries() {
	mkdir -p "$SCRATCH"
	python3 "$here/queries.py" \
		--out "$SCRATCH" \
		--hot "$HOT" --mixed "$MIXED" --blocked "$BLOCKED" \
		--hit-ratio "$HIT_RATIO" --response-bytes "$RESPONSE_BYTES" \
		--blocklist "$LISTS/hagezi-pro.txt" \
		--self-test >&2
}

# One setting in a copied file, replaced and then read back.
#
# It insists on exactly one matching line. A TOML file where two tables both hold the key would
# otherwise get both rewritten, and the reader would refuse a revision at a benchmark run rather
# than here.
rewrite() {
	local file="$1" pattern="$2" line="$3" found
	found=$(grep -c "$pattern" "$file" || true)
	[ "$found" = "1" ] ||
		die "$file has $found lines matching '$pattern', and this rewrites exactly one"
	sed -i.bak "s|$pattern.*|$line|" "$file"
	rm -f "$file.bak"
	grep -qF "$line" "$file" || die "$file did not take '$line'"
}

# The config roots of this run, from the templates in tools/bench/config/. A copy rather than the template
# itself, because the server writes the config root: it projects the running generation into it.
#
# The roots are the instances that the run holds (`HAS_UNDER`, `HAS_UP`). A run of one instance
# writes nothing for the other, so the other side's own roots, which may be running, stay alone.
assemble() {
	local under="$SCRATCH/under-test/config" up="$SCRATCH/upstream/config"
	if [ "$HAS_UNDER" -eq 1 ]; then
		assemble_under "$under"
	fi
	if [ "$HAS_UP" -eq 1 ]; then
		assemble_upstream "$up"
	fi
}

# The root of the server under test. Its forward points at `--upstream`, wherever that runs.
assemble_under() {
	local under="$1"
	rm -rf "$SCRATCH/under-test"
	mkdir -p "$under/blocklists"
	cp -R "$here/config/under-test/." "$under/"

	# The address of each side, written into the copy. Each rewrite is checked, because a `sed` that
	# matched nothing leaves the template's own value and the run then measures the wrong thing
	# quietly. The template is held to this shape by `tadoru/tests/bench.rs`, and these lines are
	# what catch a template that drifted anyway.
	rewrite "$under/node.toml" "^listen = " "listen = [\"$LISTEN\"]"
	rewrite "$under/server.toml" "^to = " "to = [\"$UPSTREAM\"]"
	rewrite "$under/clients.toml" "^addresses = " "addresses = [\"$GENERATOR\"]"
	# The generator is exempt from the rate limits, which would otherwise drop the whole run.
	rewrite "$under/node.toml" "^rate_bypass = " "rate_bypass = [\"$GENERATOR\"]"
	rewrite "$under/clients.toml" "^group = " "group = \"$GROUP\""

	# The group has to be one the file declares, or the configuration reader refuses the revision.
	grep -q "^name = \"$GROUP\"$" "$under/clients.toml" ||
		die "clients.toml declares no [[group]] named $GROUP"

	# The generator has to be allowed to ask, or every query answers REFUSED. `check_answers` says so
	# per run, because a range check here would have to understand CIDR in shell.
	grep -q "^allow_recursion = " "$under/node.toml" ||
		die "$under/node.toml has no allow_recursion, so the generator cannot ask"

	# The three lists. The repository samples are truncated to about a thousand rules and keep the
	# header of their publisher, which declares the count of the whole list. The count check then
	# refuses the source for being 99 percent short, so the comment lines of a sample are dropped,
	# and the declared count goes with them. Any other directory holds lists as they were
	# downloaded, and they are copied as they are, so a run reads the bytes that a server of
	# another make reads. Point --lists at full lists to measure a real list size.
	if [ "$NO_BLOCKING" -eq 1 ]; then
		: >"$under/blocking.toml"
		printf '# No source, for the cost-of-blocking comparison.\nmode = "zero"\n' \
			>"$under/blocking.toml"
	else
		local rules=0 count name strip=0
		if [ "$(CDPATH='' cd -- "$LISTS" && pwd -P)" = "$(CDPATH='' cd -- "$SAMPLES" && pwd -P)" ]; then
			strip=1
		fi
		for name in hagezi-pro oisd-domainswild2 adguard-dns; do
			[ -f "$LISTS/$name.txt" ] || die "$LISTS/$name.txt is not there"
			if [ "$strip" -eq 1 ]; then
				grep -vE '^[[:space:]]*([#!]|$)' "$LISTS/$name.txt" >"$under/blocklists/$name.txt"
			else
				cp "$LISTS/$name.txt" "$under/blocklists/$name.txt"
			fi
			count=$(wc -l <"$under/blocklists/$name.txt")
			rules=$((rules + count))
		done
		if [ "$strip" -eq 1 ]; then
			say "blocklists: $rules lines across three sources, comment lines dropped from the samples"
		else
			say "blocklists: $rules lines across three sources, copied as they are"
		fi
	fi
	chmod -R go-rwx "$SCRATCH/under-test"
}

# The root of the fixture upstream. It listens on `--upstream`. Run alone as `upstream`, it serves
# its metrics on `--upstream-metrics`, because its host is the generator, and the generator reads
# the count of the queries that the upstream saw.
assemble_upstream() {
	local up="$1"
	rm -rf "$SCRATCH/upstream"
	mkdir -p "$up"
	cp -R "$here/config/upstream/." "$up/"
	rewrite "$up/node.toml" "^listen = " "listen = [\"$UPSTREAM\"]"
	if [ "$MODE" = "upstream" ]; then
		rewrite "$up/node.toml" "^metrics_listen = " "metrics_listen = \"$UPSTREAM_METRICS\""
	fi
	cp "$SCRATCH/records.zone" "$up/zones/bench-example/records.zone"
	chmod -R go-rwx "$SCRATCH/upstream"
}

# The instances of this run, in the order they start. The server under test stops first, so it never
# asks an upstream that is gone.
sides_to_start() {
	[ "$HAS_UP" -eq 0 ] || echo upstream
	[ "$HAS_UNDER" -eq 0 ] || echo under-test
}

sides_to_stop() {
	[ "$HAS_UNDER" -eq 0 ] || echo under-test
	[ "$HAS_UP" -eq 0 ] || echo upstream
}

# Nothing else is already running here. Two runs sharing one scratch directory delete each other's
# roots and read each other's pid files, and the second one then measures the first one's server.
claim_scratch() {
	local side pid
	for side in $(sides_to_stop); do
		[ -f "$SCRATCH/$side.pid" ] || continue
		pid=$(cat "$SCRATCH/$side.pid")
		if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
			die "$SCRATCH already has a running $side at pid $pid. Stop it, or pass --scratch"
		fi
		rm -f "$SCRATCH/$side.pid"
	done
}

start_servers() {
	local side
	for side in $(sides_to_start); do
		"$BINARY" \
			--config-dir "$SCRATCH/$side/config" \
			--state-dir "$SCRATCH/$side/state" \
			--runtime-dir "$SCRATCH/$side/run" \
			>"$SCRATCH/$side.log" 2>&1 &
		echo $! >"$SCRATCH/$side.pid"
	done
	# The upstream has to answer before the other one asks it anything.
	if [ "$HAS_UP" -eq 1 ]; then
		wait_for "$UPSTREAM" "h00000.bench.example" ||
			die "the upstream did not answer, see $SCRATCH/upstream.log"
	fi
	if [ "$HAS_UP" -eq 0 ] && [ "$HAS_UNDER" -eq 1 ]; then
		wait_for "$UPSTREAM" "h00000.bench.example" ||
			die "the upstream at $UPSTREAM, which runs elsewhere, does not answer"
	fi
	if [ "$HAS_UNDER" -eq 1 ]; then
		wait_for "$LISTEN" "h00000.bench.example" ||
			die "the server under test did not answer, see $SCRATCH/under-test.log"
	fi
}

# Stop both, and say so where one refuses to go. A pid file removed while its process lives leaves a
# server nobody can find, which is worse than a message.
stop_servers() {
	local side pid waited
	for side in $(sides_to_stop); do
		[ -f "$SCRATCH/$side.pid" ] || continue
		pid=$(cat "$SCRATCH/$side.pid")
		if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
			rm -f "$SCRATCH/$side.pid"
			continue
		fi
		kill "$pid" 2>/dev/null || true
		waited=0
		while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt 10 ]; do
			sleep 1
			waited=$((waited + 1))
		done
		if kill -0 "$pid" 2>/dev/null; then
			kill -9 "$pid" 2>/dev/null || true
			say "the $side server ignored a stop, so it was killed"
		fi
		rm -f "$SCRATCH/$side.pid"
	done
}

# Both servers, until one of them stops. A bare `wait` returns zero after the last job, so it hangs
# with one server dead and the other serving, and nothing says which.
watch_servers() {
	local side pid
	while :; do
		for side in $(sides_to_stop); do
			pid=$(cat "$SCRATCH/$side.pid" 2>/dev/null || echo "")
			if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
				say ""
				say "the $side server stopped. Its log is $SCRATCH/$side.log:"
				tail -5 "$SCRATCH/$side.log" >&2 || true
				return 1
			fi
		done
		sleep 2
	done
}

# Whether a server answers a name yet, within 40 seconds. A first start writes its files and reads
# three blocklists before it serves.
wait_for() {
	local where="$1" name="$2" host port out
	host=${where%:*}
	port=${where##*:}
	for _ in $(seq 1 "${BENCH_WAIT_TRIES:-40}"); do
		# Only a TXT value counts. dig prints its error text on standard output too, such as
		# ";; connection timed out", and that is no answer.
		out=$(dig +short +timeout=1 "@$host" -p "$port" "$name" TXT 2>/dev/null || true)
		if printf '%s\n' "$out" | grep -q '^"'; then
			return 0
		fi
		sleep 1
	done
	return 1
}

# The answers are right, before any rate is measured. A server that reaches the rate while answering
# the wrong records has reached nothing.
check_answers() {
	local host=${SERVER%:*} port=${SERVER##*:} name whole answer status size
	name="h00000.bench.example"
	whole=$(dig "@$host" -p "$port" "$name" TXT)

	# The status first, because REFUSED has one cause worth naming: the generator is not in
	# `allow_recursion`, so every query in the run would answer the same way.
	status=$(printf '%s\n' "$whole" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1)
	case "$status" in
	NOERROR) : ;;
	REFUSED)
		die "$name answered REFUSED. Add $GENERATOR to allow_recursion in the node file and restart"
		;;
	*) die "$name answered $status, and the fixture answers NOERROR" ;;
	esac

	answer=$(printf '%s\n' "$whole" | sed -n 's/^[^;].*IN[[:space:]]*TXT[[:space:]]*//p' |
		tr -d '"' | tr -d '\n')
	case "$answer" in
	xxxxxxxxxx*) : ;;
	*) die "$name answered '${answer:0:40}', and the fixture says a run of x" ;;
	esac

	# `;; MSG SIZE  rcvd: 512` puts the number in field five. Field four is `rcvd:`, which an
	# earlier version of this printed into the record where a size belongs.
	size=$(printf '%s\n' "$whole" | awk '/MSG SIZE/ {print $5}')
	case "$size" in
	'' | *[!0-9]*) die "could not measure a response size from dig" ;;
	esac
	echo "$size"
}

# A blocked name answers the blocked address rather than the real one, which is what says the
# blocked load is measuring the block path.
check_blocked() {
	local host=${SERVER%:*} port=${SERVER##*:} name whole answer status
	name=$(awk 'NR==1 {print $1}' "$SCRATCH/blocked.txt")
	whole=$(dig "@$host" -p "$port" "$name" A)
	status=$(printf '%s\n' "$whole" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1)
	answer=$(printf '%s\n' "$whole" | sed -n 's/^[^;].*IN[[:space:]]*A[[:space:]]*//p' | head -1)

	# The fixture blocks in `zero` mode, so a blocked name answers 0.0.0.0 and nothing else counts.
	# An empty answer used to pass here, which made NXDOMAIN, NODATA and REFUSED all read as
	# blocked, and the blocked load would have measured a server answering nothing.
	if [ "$status" = "NOERROR" ] && [ "$answer" = "0.0.0.0" ]; then
		echo "$name is blocked"
		return 0
	fi
	die "$name answered $status ${answer:-with no address}, and a blocked name answers 0.0.0.0. \
The run would measure the wrong path, so it stops here"
}

# What this machine is. On Linux it is read from /proc, and on anything else from sysctl.
#
# `model name` is an x86 field. A Raspberry Pi has `Model` and `Hardware` instead, and a Pi is the
# machine this server is aimed at, so an empty processor there would be the common case.
platform() {
	local processor cores governor
	if [ "$(uname)" = "Linux" ]; then
		processor=$(awk -F': ' '/^model name/ {print $2; exit}' /proc/cpuinfo)
		if [ -z "$processor" ]; then
			processor=$(awk -F': ' '/^Model/ {print $2; exit}' /proc/cpuinfo)
		fi
		if [ -z "$processor" ] && [ -r /proc/device-tree/model ]; then
			processor=$(tr -d '\0' </proc/device-tree/model)
		fi
		if [ -z "$processor" ]; then
			processor=$(lscpu 2>/dev/null | awk -F': *' '/^Model name/ {print $2; exit}')
		fi
		cores=$(nproc)
		governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null ||
			echo "not readable")
		echo "${processor:-unknown processor}, $cores cores, governor $governor, Linux $(uname -r)"
	else
		processor=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo "unknown processor")
		cores=$(sysctl -n hw.ncpu 2>/dev/null || echo unknown)
		echo "$processor, $cores cores, clock policy not readable, $(uname) $(uname -r)"
	fi
}

# One counter or gauge from a Prometheus endpoint, summed over its labels.
#
# The endpoint belongs to the server being measured, so on a second machine it is not on loopback.
# `--metrics` names it, and the default is derived from `--server`. The fixture sets
# `metrics_listen` to loopback, which is right for one machine and needs changing for two: the
# README says so.
metric() {
	local name="$1" response
	# `found` rather than a bare sum, because a missing metric and a metric of zero are different
	# answers and a record that calls the first one zero is a record that invents a number.
	#
	# The response is read in full before anything parses it. `curl --max-time 2` can print part of
	# a response before the timeout cuts it off, and piping that straight into awk let a timeout
	# look like a real reading. `-f` also turns an HTTP error into a failure curl reports, rather
	# than a body awk might still find a number in.
	#
	# A failed fetch returns nothing rather than reaching awk, and the caller already reads an empty
	# result as "not read from $METRICS". Without this, `set -o pipefail` carried a curl failure
	# through a pipe into awk, and `set -e` killed the whole run the moment a second machine's
	# metrics were unreachable.
	if ! response=$(curl -fsS --max-time 2 "$METRICS" 2>/dev/null); then
		return 0
	fi
	awk -v want="$name" '
		$1 == want || index($1, want "{") == 1 { sum += $NF; found = 1 }
		END { if (found) print sum }
	' <<<"$response"
}

# What one scrape says about one series: `failed` where the endpoint did not answer, `absent` where
# it answered with no such series, and the sum over its labels otherwise. The three are different
# facts, and `metric` folds the first two into an empty string.
metric_reading() {
	local name="$1" response
	if ! response=$(curl -fsS --max-time 2 "$METRICS" 2>/dev/null); then
		echo failed
		return 0
	fi
	awk -v want="$name" '
		$1 == want || index($1, want "{") == 1 { sum += $NF; found = 1 }
		END { print (found ? sum : "absent") }
	' <<<"$response"
}

# The line of a record about the query log rows that were dropped, from the reading of
# `dns_querylog_dropped_total` as the window opened and as it closed (`metric_reading`).
#
# A window delta is printed only where both readings are numbers and the counter did not go down.
# Anything else says what is known and that the delta is not. A counter that has not moved may be
# absent from the endpoint, so an absent series after the window means the log was off or dropped
# no row since the server started, and nothing more.
dropped_text() {
	local before="$1" after="$2"
	case "$after" in
	failed)
		echo "unknown, because the scrape at the end of the window failed"
		return 0
		;;
	absent)
		echo "no series reported at the end, so the log was off or has dropped no row since the server started"
		return 0
		;;
	esac
	case "$before" in
	failed | absent)
		echo "$after since the server started, and the window delta is unknown, because the counter was $before at the start of the window"
		;;
	*)
		if ! [[ "$before" =~ ^[0-9]+$ && "$after" =~ ^[0-9]+$ ]]; then
			echo "unknown, because a reading is not a whole number (from '$before' to '$after')"
		elif [ "$after" -ge "$before" ]; then
			echo "$((after - before))"
		else
			echo "$after since the last reset, and the window delta is unknown, because the window crossed a reset (the counter went from $before to $after)"
		fi
		;;
	esac
}

# The value after a label in a `dnsperf` summary, whatever is on the rest of the line.
#
# By label rather than by field number. `Queries lost: 0 (0.00%)` puts the count in field 3 and
# `Queries per second: 16666.67` puts the rate in field 4, so counting fields is how a record block
# ends up saying `(0.00%)` where a number belongs.
stat_of() {
	printf '%s\n' "$2" | sed -n "s/^[[:space:]]*$1:[[:space:]]*//p" | head -1
}

# One block per load, in the shape that the results of manual/server/benchmarks.md hold. Copying a
# run into that page is then a copy rather than a formatting job.
#
# `dnsperf` reports no percentiles. It gives an average with a minimum and a maximum, and a standard
# deviation, so those are what a block carries. An earlier version of this claimed a 50th and a 99th
# percentile that no tool here produces.
record_block() {
	local load="$1"
	local output="$2"
	local size="$3"
	local blocked="$4"
	local hits_before="$5"
	local misses_before="$6"
	local dropped_before="$7"
	local commit dirty hits misses ratio rss entries dropped

	commit=$(git -C "$repo" rev-parse --short HEAD 2>/dev/null || echo unknown)
	# `--porcelain` rather than `diff`, because an untracked file is a change too. The harness itself
	# was untracked while it was written, and a record calling that tree clean would have been wrong.
	dirty=""
	if [ -n "$(git -C "$repo" status --porcelain 2>/dev/null)" ]; then
		dirty=", with that tree dirty"
	fi

	# The ratio over the measured window, not since the process started. The prefill pass is all
	# misses, so a cumulative ratio understates what the window did.
	hits=$(metric dns_cache_hits_total)
	misses=$(metric dns_cache_misses_total)
	ratio="not read from $METRICS"
	if [ -n "$hits" ] && [ -n "$misses" ] && [ -n "$hits_before" ] && [ -n "$misses_before" ]; then
		hits=$((hits - hits_before))
		misses=$((misses - misses_before))
		if [ "$((hits + misses))" -gt 0 ]; then
			ratio=$(awk -v h="$hits" -v m="$misses" 'BEGIN {printf "%.1f%%", 100 * h / (h + m)}')
			ratio="$ratio over the window, $hits hits and $misses misses"
		elif [ "$load" = "blocked" ] && [ "$hits" -eq 0 ] && [ "$misses" -eq 0 ]; then
			# Every name in blocked.txt is drawn from the blocklist, and blocking runs before
			# the cache lookup, so zero hits and zero misses is the correct outcome here rather
			# than a sign the window counted nothing. The exact-zero check, rather than a sum
			# no greater than zero, keeps a counter that moved backward, most likely a server
			# restart, out of this branch: that is a broken reading, not an expected one.
			ratio="not applicable, blocking answers every name in this load before the cache is asked"
		else
			ratio="no queries counted, which cannot be right for a run that measured one"
		fi
	fi
	entries=$(metric dns_cache_entries)
	entries=${entries:-not read}

	# The query log rows that the log dropped over the window, which are a cost the rate hides: a
	# server that drops rows answers faster than one that keeps them.
	dropped=$(dropped_text "$dropped_before" "$(metric_reading dns_querylog_dropped_total)")

	# Memory is the one number that cannot cross the network: the metrics endpoint exposes no
	# process memory, so this reads `ps` and only a local server has a pid here.
	rss="read it on the server machine, which this is not"
	if [ -f "$SCRATCH/under-test.pid" ]; then
		rss=$(ps -o rss= -p "$(cat "$SCRATCH/under-test.pid")" 2>/dev/null |
			awk '{printf "%d MB", $1 / 1024}')
	fi

	echo
	echo "### $(date -u +%Y-%m-%d), the $load load"
	echo
	echo "Measured on work based on commit \`$commit\`$dirty. $LOADS_NOTE"
	echo
	echo "$PLATFORM_NOTE"
	echo "Generator: $GENERATOR, which is $(platform). Network: $NETWORK_NOTE."
	echo "Build: \`--release\`. Worker threads: not pinned. Offered rate: $RATE queries a second,"
	echo "$OUTSTANDING outstanding, $CLIENTS clients over $THREADS threads."
	echo "Answer size measured with \`dig\`: $size bytes. Blocked check: $blocked."
	echo "Query log rows dropped over the window (\`dns_querylog_dropped_total\`): $dropped."
	echo
	echo "| Number | Value |"
	echo "| ------ | ----- |"
	printf '| Queries per second | %s |\n' "$(stat_of "Queries per second" "$output")"
	printf '| Queries completed | %s |\n' "$(stat_of "Queries completed" "$output")"
	printf '| Queries lost | %s |\n' "$(stat_of "Queries lost" "$output")"
	printf '| Latency average, with its range | %s |\n' \
		"$(stat_of "Average Latency (s)" "$output")"
	printf '| Latency standard deviation | %s |\n' "$(stat_of "Latency StdDev (s)" "$output")"
	printf '| Response codes seen | %s |\n' "$(stat_of "Response codes" "$output")"
	printf '| Average packet size | %s |\n' "$(stat_of "Average packet size" "$output")"
	printf '| Memory at the end | %s |\n' "$rss"
	printf '| Cache entries at the end | %s |\n' "$entries"
	printf '| Cache hit ratio the server reports | %s |\n' "$ratio"
	echo
	echo "Raw output:"
	echo
	echo '```'
	printf '%s\n' "$output"
	echo '```'
}

one_load() {
	local load="$1"
	local file="$SCRATCH/$load.txt"
	local size blocked output prefill
	[ -f "$file" ] || die "$file is not there"
	local host=${SERVER%:*} port=${SERVER##*:}

	say ""
	say "== $load =="

	# Step 2, the prefill: a pass over the hot names at a low rate. The hot names are the ones
	# that have to be cached, and a measured window starting on an empty cache measures a cache
	# filling.
	#
	# It is `hot.txt` for every load rather than the file being measured. A pass over `mixed.txt`
	# would cache the names that are supposed to miss, and the mixed load would then measure 100
	# percent hits. The names that have to stay misses carry a TTL of 0 in the fixture, so nothing
	# caches them however often the load asks (`queries.py`).
	#
	# A pass can lose queries just after the start, while the server still reads its blocklists.
	# A pass only fills the cache, so the script makes up to three, and stops at the first that
	# loses nothing.
	local pass lost
	for pass in 1 2 3; do
		say "prefill: pass $pass over hot.txt at 1000 a second"
		prefill=$(dnsperf -s "$host" -p "$port" -d "$SCRATCH/hot.txt" \
			-c 1 -T 1 -Q 1000 -q 64 -n 1 -e 2>&1) ||
			die "the prefill pass failed, so the server is not answering hot.txt"
		# dnsperf exits zero with queries lost, so the count is what says the cache is filled.
		lost=$(stat_of "Queries lost" "$prefill")
		case "$lost" in
		0\ * | 0) break ;;
		esac
		say "prefill: pass $pass lost ${lost%% *} queries"
	done
	case "$lost" in
	0\ * | 0) : ;;
	*)
		say "$prefill"
		die "the prefill lost queries in three passes, so the cache does not hold every hot answer"
		;;
	esac

	size=$(check_answers)
	blocked="not checked"
	if [ "$load" = "blocked" ]; then
		blocked=$(check_blocked)
	fi

	# Step 3, the warm-up, discarded. Step 4, the measured window. Both pass `-e`, because an answer
	# without EDNS is 11 bytes smaller and the fixture is sized with it.
	say "warm up: $WARMUP seconds at $RATE a second, discarded"
	dnsperf -s "$host" -p "$port" -d "$file" -c "$CLIENTS" -T "$THREADS" \
		-Q "$RATE" -q "$OUTSTANDING" -l "$WARMUP" -e "${BIND[@]}" >/dev/null 2>&1 || true

	# The cache counters as the window opens, so the ratio in the block is the window's own.
	local hits_before misses_before dropped_before
	hits_before=$(metric dns_cache_hits_total)
	misses_before=$(metric dns_cache_misses_total)
	dropped_before=$(metric_reading dns_querylog_dropped_total)

	say "measure: $LENGTH seconds at $RATE a second"
	output=$(dnsperf -s "$host" -p "$port" -d "$file" -c "$CLIENTS" -T "$THREADS" \
		-Q "$RATE" -q "$OUTSTANDING" -l "$LENGTH" -S 1 -e "${BIND[@]}" 2>&1)

	record_block "$load" "$output" "$size" "$blocked" "$hits_before" "$misses_before" "$dropped_before"
}

case "$MODE" in
serve | upstream)
	[ "$ASSEMBLE_ONLY" -eq 1 ] || [ -x "$BINARY" ] ||
		die "$BINARY is not there. Run cargo build --release first"
	command -v dig >/dev/null || [ "$ASSEMBLE_ONLY" -eq 1 ] ||
		die "dig is needed to tell when a server is answering"
	build_queries
	claim_scratch
	assemble
	if [ "$ASSEMBLE_ONLY" -eq 1 ]; then
		say "roots written under $SCRATCH, and nothing started"
		exit 0
	fi
	trap stop_servers EXIT
	trap 'stop_servers; exit 130' INT TERM
	start_servers
	say ""
	if [ "$HAS_UNDER" -eq 1 ]; then
		say "under test: $LISTEN, group $GROUP"
	fi
	if [ "$HAS_UP" -eq 1 ]; then
		say "upstream:   $UPSTREAM"
	else
		say "upstream:   $UPSTREAM, which runs elsewhere (--no-upstream)"
	fi
	if [ "$MODE" = "upstream" ]; then
		say "metrics:    $UPSTREAM_METRICS"
	fi
	say "scratch:    $SCRATCH"
	say ""
	if [ "$HAS_UNDER" -eq 1 ]; then
		say "Copy this line into the record, because the load side cannot read it:"
		say "  Server platform: $(platform)."
		say ""
		say "Now run the load from the generator:"
		say "  ./run.sh load --server $LISTEN --generator <this generator's address>"
		say ""
	fi
	if [ "$HAS_UNDER" -eq 1 ] && [ "$HAS_UP" -eq 1 ]; then
		say "Ctrl-C stops both instances."
	else
		say "Ctrl-C stops the instance."
	fi
	watch_servers
	;;
load)
	command -v dnsperf >/dev/null || die "dnsperf is not installed. tools/bench/README.md says how"
	command -v dig >/dev/null || die "dig is needed for the correctness check"
	NETWORK_NOTE="named by whoever ran this"
	LOADS_NOTE=""
	# Always two elements. An empty array expanded under `set -u` is an error in bash 3.2, which is
	# what macOS ships, so there is no version of this that leaves it unset.
	BIND=(-a "$GENERATOR")
	if [ "$LOCAL" -eq 1 ]; then
		[ -x "$BINARY" ] || die "$BINARY is not there. Run cargo build --release first"
		SERVER="$LISTEN"
		GENERATOR="127.0.0.1"
		BIND=(-a "$GENERATOR")
		NETWORK_NOTE="loopback, one machine"
		LOADS_NOTE="**Not the target.** The generator and the server shared one machine, so \
loopback skipped the driver path and the two competed for cores."
		PLATFORM_NOTE="Server platform: $(platform), which is also the generator's."
		build_queries
		claim_scratch
		assemble
		trap stop_servers EXIT
		trap 'stop_servers; exit 130' INT TERM
		start_servers
	else
		[ -n "$SERVER" ] || die "load needs --server ADDR:PORT, or --local"
		# `platform()` reads this machine, and this machine is the generator. The server's own line
		# has to come from the serve side, which prints it.
		PLATFORM_NOTE="Server platform: copy the line \`run.sh serve\` printed on the server machine."
		# A multi-homed generator picks its source address by route, and the group a query lands in
		# is chosen by that address. `-a` makes it the one the client entry names.
		BIND=(-a "$GENERATOR")
		build_queries
	fi

	# The server's metrics endpoint, for the hit ratio. A default on the server's own host, because
	# loopback here is the generator's loopback and nothing serves metrics on it.
	if [ -z "$METRICS" ]; then
		METRICS="http://${SERVER%:*}:9153/metrics"
	fi
	if ! curl -s --max-time 2 "$METRICS" >/dev/null 2>&1; then
		say "note: $METRICS does not answer, so a record says the hit ratio was not read."
		say "note: a run from a second machine needs metrics_listen on a reachable address."
	fi

	# Split on spaces on purpose, and no further: a value with a `*` in it would otherwise expand
	# against the caller's working directory. Each name has to be one of the four.
	set -f
	for load in $LOADS; do
		case "$load" in
		hot | mixed | blocked | cold) : ;;
		*) die "--loads takes hot, mixed, blocked and cold, and not '$load'" ;;
		esac
		[ -s "$SCRATCH/$load.txt" ] ||
			die "$load.txt is empty: --mixed and --hit-ratio leave no miss names"
	done
	for load in $LOADS; do
		one_load "$load"
	done
	set +f
	;;
esac
