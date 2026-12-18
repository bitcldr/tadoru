# shellcheck shell=bash
#
# The functions that the benchmark scripts share: the wait for a server, the checks of an answer,
# the line of the platform, the readings of a metrics endpoint, and the values of a `dnsperf`
# summary. `run.sh` sources this file, so every script that sources it parses and reads the same way.
#
# It runs nothing and sets nothing when it is sourced. The caller sets the shell options, and gives
# these:
#
#   die               A function that prints its arguments and exits. `check_answers` and
#                     `check_blocked` call it on a wrong answer.
#   SERVER            ADDR:PORT of the server that `check_answers` and `check_blocked` ask.
#   GENERATOR         The address of the generator, which the message of a REFUSED answer names.
#   SCRATCH           The directory that holds `blocked.txt`, for `check_blocked`.
#   METRICS           The URL of the Prometheus endpoint, for `metric` and `metric_reading`.
#   BENCH_WAIT_TRIES  Optional. How many seconds `wait_for` waits, by default 40.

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
