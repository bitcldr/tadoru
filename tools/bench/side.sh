#!/bin/bash
#
# The server side of a comparison. It runs on the server machine, and the generator reaches it over
# SSH. Each command prints `name: value` lines, so the generator can keep them as they are.
#
#   side.sh facts [--state DIR]... [--net IF] [--binary PATH] [--reference FILE]
#   side.sh idle [--wait N] [--window N]
#   side.sh sample --label NAME [--pid N]... [--clear-refs] [--net IF] [--metrics URL]
#   side.sh throttle-check BEFORE AFTER
#   side.sh check-adapter --reference FILE
#   side.sh start NAME --scratch DIR ...
#   side.sh stop NAME --scratch DIR [--reference FILE] [--listen A:P]
#   side.sh pids NAME --scratch DIR [--reference FILE]
#   side.sh serve-lists --scratch DIR --lists DIR [--port N]
#   side.sh stop-lists --scratch DIR
#
# The readings read /proc, /sys and a few tools, and write only the `clear_refs` file of a process
# of the same user. The commands of the processes start a server, and stop one that this script
# started: see the section of the processes below for what each one guards.
#
# For a test, SIDE_ROOT is put in front of every path under /proc, /sys and /etc, so a fake tree in
# a temporary directory stands in for them. A tool is found on the PATH, so a test puts its own
# `lscpu`, `df`, `vcgencmd`, `curl` and `sleep` in front.

set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)

ROOT="${SIDE_ROOT:-}"
NOT_READABLE="not readable"

# The functions that an adapter of the reference server defines.
ADAPTER_FUNCTIONS=(reference_version reference_start reference_stop reference_pids
	reference_settings reference_rules)

say() { printf '%s\n' "$*" >&2; }
die() {
	say "side.sh: $*"
	exit 1
}

usage() {
	cat <<'EOF'
Usage: side.sh facts [--state DIR]... [--net IF] [--binary PATH] [--reference FILE]
       side.sh idle [--wait N] [--window N]
       side.sh sample --label NAME [--pid N]... [--clear-refs] [--net IF] [--metrics URL]
       side.sh throttle-check BEFORE AFTER
       side.sh check-adapter --reference FILE
       side.sh start tadoru|reference|reference-log --scratch DIR [options]
       side.sh stop tadoru|reference|reference-log --scratch DIR [--reference FILE] [--listen A:P]
       side.sh pids tadoru|reference|reference-log --scratch DIR [--reference FILE]
       side.sh serve-lists --scratch DIR --lists DIR [--port N]
       side.sh stop-lists --scratch DIR

  facts           Print the facts of this machine that a record names, one `name: value` a line.
                  A fact that cannot be read says "not readable".
  idle            Read /proc/stat over a window, and say whether the busy time is under half a
                  core. A machine that is not idle gets one more window, up to --wait seconds.
                  Exit 0 for "yes" and "skipped", and 1 for "no". --wait 0 skips the check.
  sample          Print the readings of one edge of a window: the clock, the processor counters,
                  each --pid, the interface, the throttling and the metrics. --clear-refs resets
                  the memory peak of each pid of this user first, which opens a window.
  throttle-check  Judge two readings of the throttling, each as `sample` printed it after
                  `throttle:`. Exit 0 for a pass and 1 for a fail.
  check-adapter   Load the adapter of the reference server in a subshell, and check it. It starts
                  no server.
  start           Start one server from fresh state, in a session of its own, with no terminal, and
                  wait until it answers the fixture name. Prints its pids. `tadoru` makes fresh roots
                  as `run.sh serve --no-upstream` does, and sets the metrics, the console and no
                  cache file. The two others call the adapter, with the query log off or on.
  stop            Stop a server that start started, and no other process. A process of the
                  adapter is stopped by the adapter, and checked afterwards.
  pids            Print the live pids of a server, for `sample --pid`.
  serve-lists     Serve the files of --lists over HTTP on loopback, for a server that loads its
                  lists from an address. Prints the URL.
  stop-lists      Stop that HTTP server.

Options:

  --state DIR       facts   A state directory, for the type of its file system. Repeat it
  --net IF          facts, sample   The network interface to read
  --binary PATH     facts   The tadoru to ask for its version
  --reference FILE  facts, check-adapter   The adapter file
  --wait N          idle    The most seconds to wait for an idle machine. Default 120
  --window N        idle    The seconds of one reading. Default 10
  --label NAME      sample  What the edge is, such as start or end
  --pid N           sample  A process to read. Repeat it
  --clear-refs      sample  Reset the memory peak of each pid first
  --metrics URL     sample  A Prometheus endpoint to read the worker counters from. For start tadoru
                    it is the ADDR:PORT where the server serves its metrics, default its host at 9153
  --scratch DIR     start, stop, pids, serve-lists, stop-lists   Where the roots, logs and records go
  --listen A:P      start, stop reference   Where the server answers. A stop of the reference server
                    checks this port, or the one in the record of its start
  --upstream A:P    start   The fixture upstream
  --lists DIR       start tadoru, serve-lists   The directory of the lists
  --lists-url URL   start reference   Where the reference server reads the lists
  --generator ADDR  start tadoru   The generator. Default 127.0.0.1
  --group NAME      start tadoru   The group of the generator. Default five
  --binary PATH     start tadoru   The tadoru to run. Default target/release/tadoru
  --console A:P     start tadoru   Where the console is served, with a self-signed certificate of its own.
                    Default the host of --listen at 9443. Without openssl the console stays off
  --no-console      start tadoru   Leave the console off, for a build without it
  --wait N          start   The seconds to wait for the first answer. Default 40
  --grace N         stop, stop-lists   The seconds a server has to stop before it is killed. Default 10
  --port N          serve-lists   The TCP port on loopback. Default 8099
  --prepare-only    start tadoru  Make the roots and the certificate and start nothing, for a test
EOF
}

# ---- Small readers -------------------------------------------------------------------------

# The first line of a file, or the words "not readable".
first_line() {
	local line
	if [ -r "$1" ] && line=$(head -n 1 "$1" 2>/dev/null) && [ -n "$line" ]; then
		printf '%s\n' "$line"
	else
		printf '%s\n' "$NOT_READABLE"
	fi
}

# Whether a value is a whole number.
is_number() {
	case "$1" in
	'' | *[!0-9]*) return 1 ;;
	*) return 0 ;;
	esac
}

clock_ticks() {
	local ticks
	ticks=$(getconf CLK_TCK 2>/dev/null || echo 100)
	is_number "$ticks" || ticks=100
	echo "$ticks"
}

# The user of this process.
my_uid() { id -u; }

# The seconds since boot, as /proc/uptime gives them.
uptime_seconds() {
	local value
	value=$(awk '{print $1; exit}' "$ROOT/proc/uptime" 2>/dev/null || true)
	[ -n "$value" ] || die "$ROOT/proc/uptime is not readable"
	echo "$value"
}

# The counters of the whole machine, in clock ticks: user nice system idle iowait irq softirq steal.
cpu_counters() {
	local line
	line=$(awk '$1 == "cpu" {print $2, $3, $4, $5, $6, $7, $8, $9; exit}' "$ROOT/proc/stat" 2>/dev/null || true)
	[ -n "$line" ] || die "$ROOT/proc/stat has no cpu line"
	echo "$line"
}

# utime and stime of one process, in clock ticks. The name of the process sits in brackets and can
# hold spaces, so the fields are counted from the last closing bracket.
process_ticks() {
	local file="$ROOT/proc/$1/stat" line
	line=$(cat "$file" 2>/dev/null || true)
	[ -n "$line" ] || return 1
	line=${line##*) }
	printf '%s\n' "$line" | awk '{print $12, $13}'
}

# One field of /proc/<pid>/status, in kilobytes.
status_field() {
	awk -v want="$2:" '$1 == want {print $2; exit}' "$ROOT/proc/$1/status" 2>/dev/null || true
}

# The user that owns a process, from its status file.
process_uid() {
	awk '$1 == "Uid:" {print $2; exit}' "$ROOT/proc/$1/status" 2>/dev/null || true
}

# ---- The throttling ------------------------------------------------------------------------

# A reading is `pi 0x...`, `pi not readable`, `x86 N` or `x86 not readable`.
#
# A Raspberry Pi says what it is in the device tree. Its firmware reports throttling, and `vcgencmd`
# needs the group `video`. Anything else counts the throttle events of each processor core and
# package.
throttle_reading() {
	local model="" value total=0 file seen=0 count
	if [ -r "$ROOT/proc/device-tree/model" ]; then
		model=$(tr -d '\0' <"$ROOT/proc/device-tree/model" 2>/dev/null || true)
	fi
	case "$model" in
	*"Raspberry Pi"*)
		if value=$(vcgencmd get_throttled 2>/dev/null) && value=${value#*=} &&
			[[ "$value" =~ ^0x[0-9a-fA-F]+$ ]]; then
			echo "pi $value"
		else
			echo "pi $NOT_READABLE"
		fi
		return 0
		;;
	esac
	for file in "$ROOT"/sys/devices/system/cpu/cpu*/thermal_throttle/core_throttle_count \
		"$ROOT"/sys/devices/system/cpu/cpu*/thermal_throttle/package_throttle_count; do
		[ -r "$file" ] || continue
		count=$(cat "$file" 2>/dev/null || true)
		is_number "$count" || continue
		total=$((total + count))
		seen=1
	done
	if [ "$seen" -eq 1 ]; then
		echo "x86 $total"
	else
		echo "x86 $NOT_READABLE"
	fi
}

# Whether the window was throttled, from the readings at its two edges.
#
# A Pi has two groups of bits. Bits 0 to 3 say what holds now. Bits 16 to 19 say it happened since
# boot, and stay set. So the block fails where a bit of 0 to 3 is set at either edge, or where a bit
# of 16 to 19 is set at the end and was clear at the start. A bit of 16 to 19 set at both edges is
# from before the window: it passes, and the answer names it. A Pi that cannot be read fails,
# because throttling is its risk. On x86 a change of the counts fails, and a count that is not
# there, as on some virtual machines, passes as not readable.
throttle_check() {
	local before="$1" after="$2" kind kind_after start end now since new
	kind=${before%% *}
	kind_after=${after%% *}
	[ "$kind" = "$kind_after" ] || die "the two readings are of different kinds: '$before' and '$after'"
	start=${before#* }
	end=${after#* }
	case "$kind" in
	pi)
		if [ "$start" = "$NOT_READABLE" ] || [ "$end" = "$NOT_READABLE" ]; then
			echo "throttling: fail, the throttling of the Pi is $NOT_READABLE"
			return 1
		fi
		[[ "$start" =~ ^0x[0-9a-fA-F]+$ && "$end" =~ ^0x[0-9a-fA-F]+$ ]] ||
			die "a reading of a Pi is not a hex number: '$start' and '$end'"
		now=$(((start & 0xF) | (end & 0xF)))
		if [ "$now" -ne 0 ]; then
			printf 'throttling: fail, bits 0 to 3 are set (start %s, end %s)\n' "$start" "$end"
			return 1
		fi
		since=$((start & 0xF0000))
		new=$(((end & 0xF0000) & ~since))
		if [ "$new" -ne 0 ]; then
			printf 'throttling: fail, bits 16 to 19 became set in the window (start %s, end %s)\n' \
				"$start" "$end"
			return 1
		fi
		if [ "$((end & 0xF0000))" -ne 0 ]; then
			printf 'throttling: pass, bits 16 to 19 were set before the window (%s at both edges)\n' "$end"
		else
			echo "throttling: pass"
		fi
		;;
	x86)
		if [ "$start" = "$NOT_READABLE" ] || [ "$end" = "$NOT_READABLE" ]; then
			echo "throttling: pass, the throttle counts are $NOT_READABLE"
		elif [ "$start" = "$end" ]; then
			echo "throttling: pass"
		else
			echo "throttling: fail, the throttle counts went from $start to $end"
			return 1
		fi
		;;
	*) die "the reading '$before' is of no known kind" ;;
	esac
}

# ---- facts ---------------------------------------------------------------------------------

# One value of `lscpu`, by its label.
lscpu_field() {
	lscpu 2>/dev/null | awk -F': *' -v want="$1" '$1 == want {print $2; exit}' || true
}

cmd_facts() {
	local states=() net="" binary="" reference="" value sockets cores threads dir file
	while [ $# -gt 0 ]; do
		case "$1" in
		--state) states+=("$2") && shift 2 ;;
		--net) net="$2" && shift 2 ;;
		--binary) binary="$2" && shift 2 ;;
		--reference) reference="$2" && shift 2 ;;
		*) die "facts: unknown argument: $1" ;;
		esac
	done

	value=$(lscpu_field "Model name")
	echo "processor: ${value:-$NOT_READABLE}"
	sockets=$(lscpu_field "Socket(s)")
	cores=$(lscpu_field "Core(s) per socket")
	if is_number "$sockets" && is_number "$cores"; then
		echo "cores: $((sockets * cores))"
	else
		echo "cores: $NOT_READABLE"
	fi
	threads=$(lscpu_field "CPU(s)")
	echo "threads: ${threads:-$NOT_READABLE}"
	value=$(awk '$1 == "MemTotal:" {print $2 " kB"; exit}' "$ROOT/proc/meminfo" 2>/dev/null || true)
	echo "memory: ${value:-$NOT_READABLE}"

	value=""
	if [ -r "$ROOT/etc/os-release" ]; then
		value=$(sed -n 's/^PRETTY_NAME=//p' "$ROOT/etc/os-release" | head -n 1 | tr -d '"')
	fi
	echo "system: ${value:-$NOT_READABLE}"
	echo "kernel: $(uname -r 2>/dev/null || echo "$NOT_READABLE")"

	echo "governor: $(first_line "$ROOT/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")"
	# The boost is one of two files, and the second one says the opposite: 1 in `no_turbo` is off.
	if [ -r "$ROOT/sys/devices/system/cpu/cpufreq/boost" ]; then
		echo "boost: $(first_line "$ROOT/sys/devices/system/cpu/cpufreq/boost") (cpufreq/boost, 1 is on)"
	elif [ -r "$ROOT/sys/devices/system/cpu/intel_pstate/no_turbo" ]; then
		echo "boost: $(first_line "$ROOT/sys/devices/system/cpu/intel_pstate/no_turbo") (intel_pstate/no_turbo, 1 is off)"
	else
		echo "boost: $NOT_READABLE"
	fi
	for file in rmem_max rmem_default wmem_max netdev_max_backlog; do
		echo "net.core.$file: $(first_line "$ROOT/proc/sys/net/core/$file")"
	done

	if [ -n "$net" ]; then
		echo "interface: $net"
		echo "interface speed: $(first_line "$ROOT/sys/class/net/$net/speed")"
		echo "interface mtu: $(first_line "$ROOT/sys/class/net/$net/mtu")"
	else
		echo "interface: not given"
		echo "interface speed: not given"
		echo "interface mtu: not given"
	fi
	for dir in ${states[@]+"${states[@]}"}; do
		value=$(df -T -- "$dir" 2>/dev/null | awk 'NR == 2 {print $2}' || true)
		echo "state type $dir: ${value:-$NOT_READABLE}"
	done

	value=""
	if [ -r "$ROOT/proc/device-tree/model" ]; then
		value=$(tr -d '\0' <"$ROOT/proc/device-tree/model" 2>/dev/null || true)
	fi
	case "$value" in
	*"Raspberry Pi"*)
		echo "pi model: $value"
		value=$(vcgencmd version 2>/dev/null | paste -sd ';' - | sed 's/;/; /g' || true)
		echo "pi firmware: ${value:-$NOT_READABLE}"
		;;
	*)
		echo "pi model: $NOT_READABLE"
		echo "pi firmware: $NOT_READABLE"
		;;
	esac

	value=$(git -C "$repo" rev-parse --short HEAD 2>/dev/null || true)
	echo "commit: ${value:-$NOT_READABLE}"
	if [ -n "$value" ]; then
		if [ -n "$(git -C "$repo" status --porcelain 2>/dev/null)" ]; then
			echo "tree: with changes"
		else
			echo "tree: clean"
		fi
	else
		echo "tree: $NOT_READABLE"
	fi
	if [ -n "$binary" ]; then
		value=$("$binary" --version 2>/dev/null | head -n 1 || true)
		echo "tadoru version: ${value:-$NOT_READABLE}"
	else
		echo "tadoru version: not given"
	fi
	if [ -n "$reference" ]; then
		value=$(adapter_version "$reference" 2>/dev/null || true)
		echo "reference version: ${value:-$NOT_READABLE}"
	else
		echo "reference version: not given"
	fi
}

# ---- idle ----------------------------------------------------------------------------------

# Whether the machine is idle: over one window of /proc/stat, the busy time is under half a core.
#
# Busy is user, nice, system and the two kinds of interrupt. Idle and the wait for input and output
# are not busy, and steal is time that the host of a virtual machine took, which is no work of this
# machine. The last window also gives the baseline of the interrupts and the steal.
cmd_idle() {
	local wait=120 window=10 waited=0 before after b a first uptime_before uptime_after elapsed
	local ticks busy irq softirq steal verdict
	while [ $# -gt 0 ]; do
		case "$1" in
		--wait) wait="$2" && shift 2 ;;
		--window) window="$2" && shift 2 ;;
		*) die "idle: unknown argument: $1" ;;
		esac
	done
	is_number "$wait" || die "idle: --wait takes whole seconds"
	{ is_number "$window" && [ "$window" -gt 0 ]; } || die "idle: --window takes whole seconds above 0"
	if [ "$wait" -eq 0 ]; then
		echo "idle: skipped"
		return 0
	fi
	ticks=$(clock_ticks)
	first=1
	while :; do
		before=$(cpu_counters)
		uptime_before=$(uptime_seconds)
		sleep "$window"
		after=$(cpu_counters)
		uptime_after=$(uptime_seconds)
		elapsed=$(awk -v a="$uptime_before" -v b="$uptime_after" 'BEGIN {print b - a}')
		verdict=$(awk -v e="$elapsed" 'BEGIN {print (e > 0) ? "ok" : "stopped"}')
		[ "$verdict" = "ok" ] || die "the clock did not move between two readings of /proc/uptime"
		# Fields: user nice system idle iowait irq softirq steal
		read -r -a b <<<"$before"
		read -r -a a <<<"$after"
		local i
		for i in 0 1 2 3 4 5 6 7; do
			[ "${a[$i]}" -ge "${b[$i]}" ] ||
				die "a counter of /proc/stat went down, so the machine restarted or the file is not one"
		done
		busy=$(awk -v t="$ticks" -v e="$elapsed" \
			-v u="$((a[0] - b[0]))" -v n="$((a[1] - b[1]))" -v s="$((a[2] - b[2]))" \
			-v q="$((a[5] - b[5]))" -v w="$((a[6] - b[6]))" \
			'BEGIN {printf "%.3f", (u + n + s + q + w) / t / e}')
		irq=$(awk -v t="$ticks" -v e="$elapsed" -v x="$((a[5] - b[5]))" 'BEGIN {printf "%.3f", x / t / e}')
		softirq=$(awk -v t="$ticks" -v e="$elapsed" -v x="$((a[6] - b[6]))" 'BEGIN {printf "%.3f", x / t / e}')
		steal=$(awk -v t="$ticks" -v e="$elapsed" -v x="$((a[7] - b[7]))" 'BEGIN {printf "%.3f", x / t / e}')
		first=0
		if awk -v b="$busy" 'BEGIN {exit !(b < 0.5)}'; then
			verdict=yes
			break
		fi
		verdict=no
		[ "$waited" -lt "$wait" ] || break
		waited=$((waited + window))
	done
	[ "$first" -eq 0 ] || die "idle read nothing"
	echo "idle: $verdict"
	echo "busy cores: $busy"
	echo "irq cores: $irq"
	echo "softirq cores: $softirq"
	echo "steal cores: $steal"
	echo "window seconds: $window"
	echo "waited seconds: $waited"
	[ "$verdict" = "yes" ]
}

# ---- sample --------------------------------------------------------------------------------

# The processor-wide counters and the clock, for the change between two samples.
#
# A process is read by its pid, and a pid that is gone says so, because a server that died in a
# window has to show. Only a process of this user is written to: `clear_refs` of another user is
# refused by the kernel, and the row then says "peak since start".
sample_pid() {
	local pid="$1" clear="$2" ticks rss hwm uid peak="since start"
	if ! ticks=$(process_ticks "$pid"); then
		echo "pid $pid: gone"
		return 0
	fi
	rss=$(status_field "$pid" VmRSS)
	hwm=$(status_field "$pid" VmHWM)
	uid=$(process_uid "$pid")
	if [ "$clear" -eq 1 ] && [ "$uid" = "$(my_uid)" ]; then
		if printf '5' >"$ROOT/proc/$pid/clear_refs" 2>/dev/null; then
			peak="window"
		fi
	fi
	echo "pid $pid ticks: $ticks"
	echo "pid $pid VmRSS kB: ${rss:-$NOT_READABLE}"
	echo "pid $pid VmHWM kB: ${hwm:-$NOT_READABLE}"
	echo "pid $pid peak: $peak"
}

cmd_sample() {
	local label="" pids=() clear=0 net="" metrics="" pid value counters response
	while [ $# -gt 0 ]; do
		case "$1" in
		--label) label="$2" && shift 2 ;;
		--pid) pids+=("$2") && shift 2 ;;
		--clear-refs) clear=1 && shift ;;
		--net) net="$2" && shift 2 ;;
		--metrics) metrics="$2" && shift 2 ;;
		*) die "sample: unknown argument: $1" ;;
		esac
	done
	[ -n "$label" ] || die "sample needs --label"
	for pid in ${pids[@]+"${pids[@]}"}; do
		{ is_number "$pid" && [ "$pid" -gt 0 ]; } || die "sample: '$pid' is not a pid"
	done

	echo "sample: $label"
	echo "uptime: $(uptime_seconds)"
	echo "clock ticks a second: $(clock_ticks)"
	counters=$(cpu_counters)
	echo "cpu user nice system idle iowait irq softirq steal: $counters"
	for pid in ${pids[@]+"${pids[@]}"}; do
		sample_pid "$pid" "$clear"
	done
	if [ -n "$net" ]; then
		echo "$net rx_dropped: $(first_line "$ROOT/sys/class/net/$net/statistics/rx_dropped")"
		echo "$net tx_dropped: $(first_line "$ROOT/sys/class/net/$net/statistics/tx_dropped")"
	fi
	echo "throttle: $(throttle_reading)"
	if [ -n "$metrics" ]; then
		# The workers of this server, and the rule count that says its lists are loaded. A server
		# that does not answer is a fact of the sample, not a fault of the script.
		if response=$(curl -fsS --max-time 2 "$metrics" 2>/dev/null); then
			value=$(printf '%s\n' "$response" |
				grep -E '^(dns_udp_datagrams_received_total|dns_blocklist_rules)([{ ]|$)' || true)
			if [ -n "$value" ]; then
				printf '%s\n' "$value" | sed 's/^/metric: /'
			else
				echo "metric: none of the series is there"
			fi
		else
			echo "metric: $NOT_READABLE"
		fi
	fi
}

# ---- the adapter of the reference server --------------------------------------------------

# The permission bits and the owner of a file, as `mode uid`, on Linux and on the BSD family.
file_mode_and_owner() {
	stat -c '%a %u' -- "$1" 2>/dev/null || stat -f '%Lp %u' -- "$1" 2>/dev/null
}

# The adapter is the operator's code and runs as this user, so a file that another user can write
# is a way to run code as this user. Refuse it before sourcing anything.
refuse_unsafe_adapter() {
	local file="$1" info mode owner
	[ -n "$file" ] || die "the adapter file is not named. Pass --reference FILE"
	[ -f "$file" ] || die "$file is not a file"
	[ -r "$file" ] || die "$file cannot be read"
	info=$(file_mode_and_owner "$file") || die "cannot read the mode of $file"
	mode=${info% *}
	owner=${info#* }
	# The last two digits are the group and the others. Any write bit among them is another user.
	if [ $((8#$mode & 8#022)) -ne 0 ]; then
		die "$file is writable by another user (mode $mode). chmod 700 it"
	fi
	if [ "$owner" != "$(my_uid)" ] && [ "$owner" != "0" ]; then
		die "$file belongs to user $owner, who can write it. Copy it to a file of your own"
	fi
}

# The six functions, from the adapter, in a subshell, so nothing of it leaks into this script. It
# prints the names that the adapter does not define.
adapter_missing() {
	local file="$1"
	(
		# shellcheck disable=SC1090
		. "$file" >/dev/null 2>&1 || exit 3
		local name
		for name in "${ADAPTER_FUNCTIONS[@]}"; do
			if ! declare -F "$name" >/dev/null; then
				echo "$name"
			fi
		done
	)
}

# The version that the adapter prints, one line.
adapter_version() {
	local file="$1" out
	refuse_unsafe_adapter "$file"
	out=$(
		# shellcheck disable=SC1090
		. "$file" >/dev/null 2>&1 || exit 3
		reference_version 2>/dev/null
	) || return 1
	[ -n "$out" ] || return 1
	[ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" -eq 1 ] || return 1
	printf '%s\n' "$out"
}

# The kinds of query log that the adapter can set. An adapter says so in the variable
# `reference_query_log`, as "on off" or as "off". Starting a server to find out is not what a check
# does.
adapter_log_kinds() {
	local file="$1"
	(
		# shellcheck disable=SC1090
		. "$file" >/dev/null 2>&1 || exit 3
		printf '%s\n' "${reference_query_log:-}"
	)
}

# The whole check of an adapter file: its mode and owner, that it loads, that it defines the six
# functions, that `reference_version` prints one line, and that `reference_query_log` is one of the
# two words. It dies with the reason, and prints the line of the manual test.
adapter_line() {
	local reference="$1" missing version kinds
	refuse_unsafe_adapter "$reference"
	if ! missing=$(adapter_missing "$reference"); then
		die "$reference did not load: it fails when it is sourced"
	fi
	if [ -n "$missing" ]; then
		die "$reference does not define: $(printf '%s' "$missing" | paste -sd ' ' -)"
	fi
	version=$(adapter_version "$reference") ||
		die "reference_version of $reference prints nothing, or more than one line"
	kinds=$(adapter_log_kinds "$reference")
	case "$kinds" in
	"on off" | "off on") kinds="query log on and off" ;;
	"off") kinds="query log off only" ;;
	*) die "$reference sets reference_query_log to '$kinds', and it takes \"on off\" or \"off\"" ;;
	esac
	echo "adapter: six functions, version $version, $kinds"
}

cmd_check_adapter() {
	local reference=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--reference) reference="$2" && shift 2 ;;
		*) die "check-adapter: unknown argument: $1" ;;
		esac
	done
	adapter_line "$reference"
}

# ---- the processes -------------------------------------------------------------------------
#
# A server that this script starts is recorded in a file of its own under `SCRATCH/side/`, with the
# pid, the start time of that process and its command line. `stop` kills a process only where all
# three still match, so a pid that the system gave to another process after a restart or a crash is
# never touched. The file is read as text, never sourced.
#
# SIDE_KILL names the program that sends a signal. A test points it at a logger, so a guard that
# fails shows as a logged signal and not as a dead process.

KILL_CMD="${SIDE_KILL:-kill}"
SCRATCH=""
POLL=0.2

side_dir() {
	[ -n "$SCRATCH" ] || die "this command needs --scratch DIR"
	echo "$SCRATCH/side"
}

pid_file() { echo "$(side_dir)/$1.pid"; }

# A record, or the directory that holds it, is this user's and nobody else's to write. Another user
# who can write a record can make `stop` signal a process of this user.
check_private() {
	local path="$1" info mode owner
	info=$(file_mode_and_owner "$path") || die "cannot read the mode of $path"
	mode=${info% *}
	owner=${info#* }
	[ "$owner" = "$(my_uid)" ] || die "$path belongs to user $owner, and records are read only from this user's own files"
	if [ $((8#$mode & 8#022)) -ne 0 ]; then
		die "$path is writable by another user (mode $mode), so its records are not trusted"
	fi
}

# The directory of the records, made private. Every write goes through here.
make_side_dir() {
	local dir
	dir=$(side_dir)
	mkdir -p "$dir"
	chmod 700 "$dir"
	check_private "$dir"
}

# A record that is there, read only after the directory and the file pass the check.
trusted_record() {
	local file="$1"
	check_private "$(dirname -- "$file")"
	check_private "$file"
}

# One `key=value` of a record file, read as text.
record_field() {
	sed -n "s/^$2=//p" "$1" | head -n 1
}

# The state and the fields that tell one process from another, from /proc/<pid>/stat: the state,
# the parent, the group, the session, and the start time in clock ticks since boot. The name sits in
# brackets and can hold spaces, so the fields are counted from the last closing bracket.
stat_rest() {
	local line
	line=$(cat "$ROOT/proc/$1/stat" 2>/dev/null || true)
	[ -n "$line" ] || return 1
	printf '%s\n' "${line##*) }"
}

# A process is alive where its stat file is there and it is not a zombie.
alive() {
	local rest
	rest=$(stat_rest "$1") || return 1
	[ "${rest%% *}" != "Z" ]
}

# Whether a process has ended, and its group with it where it led one.
gone() {
	! alive "$1" && { [ "$2" -eq 0 ] || ! group_alive "$1"; }
}

# `start|command line` of one process. The command line has its separators as spaces.
identity_of() {
	local rest start cmd
	rest=$(stat_rest "$1") || return 1
	start=$(printf '%s\n' "$rest" | awk '{print $20}')
	cmd=$(tr '\0' ' ' <"$ROOT/proc/$1/cmdline" 2>/dev/null || true)
	printf '%s|%s\n' "$start" "${cmd% }"
}

# Whether another process still holds the group of a leader.
group_alive() {
	ps -A -o pgid= -o stat= 2>/dev/null | awk -v g="$1" '$1 == g && $2 !~ /^Z/ {found = 1} END {exit !found}'
}

# A pid that a record may hold. Not empty, a whole number above 1, and not this script or its
# parent.
check_pid_value() {
	local pid="$1"
	[ -n "$pid" ] || die "the pid file holds no pid, so nothing is stopped"
	is_number "$pid" || die "the pid file holds '$pid', which is not a pid"
	[ "$pid" -gt 1 ] || die "the pid file holds pid $pid, and that is never stopped"
	{ [ "$pid" -ne "$$" ] && [ "$pid" -ne "$PPID" ]; } || die "the pid file holds the pid of this script"
}

# The port of an ADDR:PORT is free: no UDP socket listens on it, or no TCP socket where the second
# argument is `t`.
port_free() {
	local port="${1##*:}" proto="${2:-u}"
	command -v ss >/dev/null || die "ss is needed to check that port $port is free"
	! ss -H "-l${proto}n" 2>/dev/null | awk -v p="$port" '{n = split($4, a, ":"); if (a[n] == p) found = 1} END {exit !found}'
}

# Whether a server answers the fixture name within N seconds.
wait_for_answer() {
	local where="$1" seconds="$2" host port i out
	host=${where%:*}
	port=${where##*:}
	command -v dig >/dev/null || die "dig is needed to tell when a server answers"
	for ((i = 0; i < seconds; i++)); do
		# Only the TXT value of the fixture counts. dig prints its error text on standard output
		# too, such as ";; connection timed out", and that is no answer.
		out=$(dig +short +timeout=1 +tries=1 "@$host" -p "$port" h00000.bench.example TXT 2>/dev/null || true)
		if printf '%s\n' "$out" | grep -q '^"x'; then
			return 0
		fi
		sleep 1
	done
	return 1
}

# Starts `COMMAND ARGS...` in a session of its own, with no terminal, and records it under NAME. The
# end of the SSH command that ran this does not stop it. The shell that `setsid` runs writes its own
# pid and then becomes the program, so the pid is the pid of the server wherever `setsid` forks.
launch() {
	local name="$1" log="$2" file pidfile i identity again pid=""
	shift 2
	command -v setsid >/dev/null || die "setsid is needed to start a server in a session of its own"
	file=$(pid_file "$name")
	pidfile="$file.starting"
	make_side_dir
	: >"$pidfile"
	chmod 600 "$pidfile"
	identity=""
	# The marker is how the wait below tells the shell from the program that replaced it.
	# The single quotes are meant: the new shell expands its own $$, "$1" and "$@".
	# shellcheck disable=SC2016
	setsid sh -c 'echo $$ >"$1"; shift; exec "$@" # side-launch-marker' sh "$pidfile" "$@" \
		</dev/null >"$log" 2>&1 &
	for ((i = 0; i < 50; i++)); do
		pid=$(cat "$pidfile" 2>/dev/null || true)
		if [ -n "$pid" ] && ! alive "$pid"; then
			die "the process ended at once, see $log"
		fi
		# Two reads that agree, so a program that runs another one in its place, as a wrapper
		# script does, is recorded as the program that stays.
		if [ -n "$pid" ] && identity=$(identity_of "$pid") && [[ "$identity" != *side-launch-marker* ]]; then
			sleep "$POLL"
			if again=$(identity_of "$pid") && [ "$again" = "$identity" ]; then
				break
			fi
		fi
		identity=""
		sleep "$POLL"
	done
	[ -n "$identity" ] || die "the process did not start, see $log"
	{
		echo "kind=process"
		echo "pid=$pid"
		echo "start=${identity%%|*}"
		echo "cmd=${identity#*|}"
	} >"$file"
	chmod 600 "$file"
	rm -f "$pidfile"
	echo "$pid"
}

# How many processes of this user hold the group of a leader that has ended: they lead nothing and
# nobody waits for them, so they are orphans of the server. A group id cannot be given to a new
# process while a member lives, so these are the processes that the leader started.
group_survivors() {
	ps -A -o pgid= -o sid= -o uid= -o stat= 2>/dev/null |
		awk -v g="$1" -v u="$(my_uid)" '$1 == g && $2 == g && $3 == u && $4 !~ /^Z/ {n++} END {print n + 0}'
}

# Stops what `launch` started, and only that. Where the record, the owner, the start time or the
# command line says that the process is not the one that was started, nothing is signalled.
#
# The limit that remains: between the last look at the start time and the first signal the process
# can end and its pid can be given away. A pid file descriptor would close that gap, and the shell
# has none. The window is a few instructions, and a start time and a command line that both match
# make a new owner of the pid with the same start time impossible.
stop_recorded() {
	local name="$1" grace="$2" file kind pid start cmd identity uid rest group=0 i left_over=0
	file=$(pid_file "$name")
	if [ ! -f "$file" ]; then
		echo "$name: not started here"
		return 0
	fi
	trusted_record "$file"
	kind=$(record_field "$file" kind)
	[ "$kind" = "process" ] || die "$file is not the record of a process"
	pid=$(record_field "$file" pid)
	start=$(record_field "$file" start)
	cmd=$(record_field "$file" cmd)
	check_pid_value "$pid"
	if ! alive "$pid"; then
		if [ "$(group_survivors "$pid")" -eq 0 ]; then
			rm -f "$file"
			echo "$name: already gone"
			return 0
		fi
		# The leader has ended and its group has not: the children of the server are still running.
		group=1
		left_over=1
		say "the $name leader is gone, and its group still runs"
	else
		uid=$(process_uid "$pid")
		[ "$uid" = "$(my_uid)" ] ||
			die "pid $pid belongs to user '$uid', not to this user, and it is never stopped"
		identity=$(identity_of "$pid") || identity=""
		if [ "${identity%%|*}" != "$start" ]; then
			rm -f "$file"
			echo "$name: the recorded process is gone, and pid $pid now belongs to another process, which is left alone"
			return 0
		fi
		# The same start time and another command line is not a reused pid. It is a record that
		# says something else than the process does, so nothing is signalled and the record stays.
		[ "${identity#*|}" = "$cmd" ] ||
			die "pid $pid has the recorded start time and another command line than the record. Nothing is stopped, and $file stays"
		# A leader of its own group, as `setsid` makes it, takes its children with it. A group
		# that this process does not lead is never signalled.
		rest=$(stat_rest "$pid")
		if [ "$(printf '%s\n' "$rest" | awk '{print $3 "," $4}')" = "$pid,$pid" ]; then
			group=1
		fi
	fi
	send_signal TERM "$pid" "$group"
	for ((i = 0; i < grace * 5; i++)); do
		if gone "$pid" "$group"; then break; fi
		sleep "$POLL"
	done
	if ! gone "$pid" "$group"; then
		# Look again before the second signal: the pid may have gone and been given away.
		if alive "$pid" && [ "$(identity_of "$pid" || true)" != "$start|$cmd" ]; then
			rm -f "$file"
			echo "$name: gone after the stop, and the pid is another process now, which is left alone"
			return 0
		fi
		say "the $name server ignored a stop, so it is killed"
		send_signal KILL "$pid" "$group"
		for ((i = 0; i < 25; i++)); do
			if gone "$pid" "$group"; then break; fi
			sleep "$POLL"
		done
		gone "$pid" "$group" || die "the $name server, pid $pid, is still there after a kill"
	fi
	rm -f "$file"
	if [ "$left_over" -eq 1 ]; then
		echo "$name: stopped, and its group, which outlived the leader, with it"
	else
		echo "$name: stopped"
	fi
}

send_signal() {
	local signal="$1" pid="$2" group="$3"
	if [ "$group" -eq 1 ]; then
		"$KILL_CMD" "-$signal" -- "-$pid" 2>/dev/null || true
	else
		"$KILL_CMD" "-$signal" "$pid" 2>/dev/null || true
	fi
}

# The options that start, stop and pids share.
SERVER_ARGS_LISTEN="" SERVER_ARGS_UPSTREAM="" SERVER_ARGS_LISTS="" SERVER_ARGS_LISTS_URL=""
SERVER_ARGS_GENERATOR="127.0.0.1" SERVER_ARGS_GROUP="five" SERVER_ARGS_BINARY=""
SERVER_ARGS_METRICS="" SERVER_ARGS_CONSOLE="" SERVER_ARGS_NO_CONSOLE=0 SERVER_ARGS_REFERENCE=""
SERVER_ARGS_WAIT=40 SERVER_ARGS_GRACE=10 SERVER_ARGS_PORT=8099 SERVER_ARGS_PREPARE_ONLY=0

parse_server_args() {
	while [ $# -gt 0 ]; do
		case "$1" in
		--scratch) SCRATCH="$2" && shift 2 ;;
		--listen) SERVER_ARGS_LISTEN="$2" && shift 2 ;;
		--upstream) SERVER_ARGS_UPSTREAM="$2" && shift 2 ;;
		--lists) SERVER_ARGS_LISTS="$2" && shift 2 ;;
		--lists-url) SERVER_ARGS_LISTS_URL="$2" && shift 2 ;;
		--generator) SERVER_ARGS_GENERATOR="$2" && shift 2 ;;
		--group) SERVER_ARGS_GROUP="$2" && shift 2 ;;
		--binary) SERVER_ARGS_BINARY="$2" && shift 2 ;;
		--metrics) SERVER_ARGS_METRICS="$2" && shift 2 ;;
		--console) SERVER_ARGS_CONSOLE="$2" && shift 2 ;;
		--no-console) SERVER_ARGS_NO_CONSOLE=1 && shift ;;
		--reference) SERVER_ARGS_REFERENCE="$2" && shift 2 ;;
		--wait) SERVER_ARGS_WAIT="$2" && shift 2 ;;
		--grace) SERVER_ARGS_GRACE="$2" && shift 2 ;;
		--port) SERVER_ARGS_PORT="$2" && shift 2 ;;
		--prepare-only) SERVER_ARGS_PREPARE_ONLY=1 && shift ;;
		*) die "unknown argument: $1" ;;
		esac
	done
	is_number "$SERVER_ARGS_WAIT" || die "--wait takes whole seconds"
	is_number "$SERVER_ARGS_GRACE" || die "--grace takes whole seconds"
	is_number "$SERVER_ARGS_PORT" || die "--port takes a port number"
}

# One setting of a copied node file, replaced where it is there and added where it is not. The files
# of the fixture hold no table, so an added line is a setting of the top level.
set_setting() {
	local file="$1" key="$2" line="$3" found
	found=$(grep -c "^$key = " "$file" || true)
	case "$found" in
	0)
		! grep -q '^\[' "$file" || die "$file has a table, and $key would land inside it"
		printf '%s\n' "$line" >>"$file"
		;;
	1)
		sed -i.bak "s|^$key = .*|$line|" "$file"
		rm -f "$file.bak"
		;;
	*) die "$file has $found lines of $key" ;;
	esac
	grep -qF -- "$line" "$file" || die "$file did not take '$line'"
}

# A refusal of a start that would run beside another server of the comparison. The record of a
# server of the adapter is kept: the port check that follows decides for it.
refuse_a_second_server() {
	local name="$1" file pid
	file=$(pid_file "$name")
	[ -f "$file" ] || return 0
	trusted_record "$file"
	[ "$(record_field "$file" kind)" = "process" ] || return 0
	pid=$(record_field "$file" pid)
	if [ -n "$pid" ] && alive "$pid"; then
		die "$name already runs at pid $pid. Run 'side.sh stop $name' first"
	fi
	rm -f "$file"
}

# Whether the process of a record is still the one that was started: alive, with its start time
# and its command line.
record_matches() {
	local file identity
	file=$(pid_file "$1")
	[ -f "$file" ] || return 1
	identity=$(identity_of "$(record_field "$file" pid)") || return 1
	[ "$identity" = "$(record_field "$file" start)|$(record_field "$file" cmd)" ]
}

# A self-signed certificate for the console, which the node file refuses to serve without. It is
# made with openssl under the root of the server under test, for the host of its address, and it
# lives as long as that root does.
make_console_certificate() {
	local dir="$1" host="$2" san
	command -v openssl >/dev/null || return 1
	mkdir -p "$dir"
	chmod 700 "$dir"
	case "$host" in
	*[!0-9.]*) san="DNS:$host" ;;
	*) san="IP:$host" ;;
	esac
	openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj "/CN=bench" -addext "subjectAltName=$san" \
		-keyout "$dir/key.pem" -out "$dir/cert.pem" >/dev/null 2>&1 ||
		openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj "/CN=bench" \
			-keyout "$dir/key.pem" -out "$dir/cert.pem" >/dev/null 2>&1 || return 1
	chmod 600 "$dir/key.pem"
}

# `side.sh start tadoru` is `run.sh serve --no-upstream`: fresh roots from the fixture under the
# scratch directory, and the server started from them. The roots put the generator in group `five`,
# forward to --upstream and read the lists as they are. This adds what a comparison needs on top:
# no cache file, the metrics on the server address so that the generator reads the counters, and the
# console on the server address with a certificate of its own. Without openssl the console stays
# off, and `--console` then refuses.
start_tadoru() {
	local host metrics console binary="${SERVER_ARGS_BINARY:-$repo/target/release/tadoru}" under pid tls
	local -a extra=()
	[ -n "$SERVER_ARGS_LISTEN" ] || die "start tadoru needs --listen ADDR:PORT"
	[ -n "$SERVER_ARGS_UPSTREAM" ] || die "start tadoru needs --upstream ADDR:PORT"
	[ -n "$SERVER_ARGS_LISTS" ] || die "start tadoru needs --lists DIR"
	[ -x "$binary" ] || die "$binary is not there. Build the release first, or pass --binary"
	[ -n "$SCRATCH" ] || die "this command needs --scratch DIR"
	mkdir -p "$SCRATCH"
	SCRATCH=$(CDPATH='' cd -- "$SCRATCH" && pwd)
	refuse_a_second_server tadoru
	port_free "$SERVER_ARGS_LISTEN" || die "the port of $SERVER_ARGS_LISTEN is in use. Stop what holds it first"
	host=${SERVER_ARGS_LISTEN%:*}
	metrics=${SERVER_ARGS_METRICS:-$host:9153}
	console=${SERVER_ARGS_CONSOLE:-$host:9443}
	under="$SCRATCH/under-test/config"
	tls="$SCRATCH/under-test/tls"
	make_side_dir
	# Extra arguments for run.sh come from the environment, so a test can ask for small query files.
	# shellcheck disable=SC2206
	[ -z "${SIDE_RUN_ARGS:-}" ] || extra=($SIDE_RUN_ARGS)
	bash "$here/run.sh" serve --no-upstream --assemble-only \
		--listen "$SERVER_ARGS_LISTEN" --upstream "$SERVER_ARGS_UPSTREAM" \
		--generator "$SERVER_ARGS_GENERATOR" --group "$SERVER_ARGS_GROUP" \
		--lists "$SERVER_ARGS_LISTS" --scratch "$SCRATCH" ${extra[@]+"${extra[@]}"} \
		>"$(side_dir)/assemble.log" 2>&1 ||
		die "the roots were not made, see $(side_dir)/assemble.log"
	set_setting "$under/node.toml" metrics_listen "metrics_listen = \"$metrics\""
	set_setting "$under/node.toml" cache_snapshot_minutes "cache_snapshot_minutes = 0"
	if [ "$SERVER_ARGS_NO_CONSOLE" -eq 0 ]; then
		if make_console_certificate "$tls" "${console%:*}"; then
			set_setting "$under/node.toml" tls_certificate_file "tls_certificate_file = \"$tls/cert.pem\""
			set_setting "$under/node.toml" tls_private_key_file "tls_private_key_file = \"$tls/key.pem\""
			set_setting "$under/node.toml" console_listen "console_listen = [\"$console\"]"
		elif [ -n "$SERVER_ARGS_CONSOLE" ]; then
			die "--console needs openssl for the certificate of the console, and it did not make one"
		else
			say "note: no certificate could be made (is openssl installed?), so the console stays off"
		fi
	fi
	if [ "$SERVER_ARGS_PREPARE_ONLY" -eq 1 ]; then
		echo "prepared: $under"
		return 0
	fi
	pid=$(launch tadoru "$SCRATCH/under-test.log" "$binary" \
		--config-dir "$under" --state-dir "$SCRATCH/under-test/state" \
		--runtime-dir "$SCRATCH/under-test/run")
	if ! wait_for_answer "$SERVER_ARGS_LISTEN" "$SERVER_ARGS_WAIT"; then
		(stop_recorded tadoru "$SERVER_ARGS_GRACE") >&2 || true
		die "the server did not answer h00000.bench.example, see $SCRATCH/under-test.log"
	fi
	echo "pid: $pid"
	echo "log: $SCRATCH/under-test.log"
	echo "listen: $SERVER_ARGS_LISTEN"
	echo "metrics: $metrics"
}

# Runs a function of the adapter, in a shell of its own, detached from the terminal, with the
# options of this script (a failing command ends it). The adapter is the operator's file, so the
# whole check of it comes first.
run_adapter() {
	local function_name="$1" log="$2"
	shift 2
	command -v setsid >/dev/null || die "setsid is needed to run the adapter detached from the terminal"
	# The single quotes are meant: the new shell expands "$1" and "$@".
	# shellcheck disable=SC2016
	setsid bash -c 'set -euo pipefail; . "$1"; shift; "$@"' bash "$SERVER_ARGS_REFERENCE" "$function_name" "$@" \
		</dev/null >>"$log" 2>&1 &
	wait $! || return 1
}

# The pids that the adapter names, one in a line, that are alive. An adapter whose reference_pids
# fails is a failure here: an empty list from a failing function would read as "nothing is left".
adapter_pids() {
	local out pid
	out=$(bash -c 'set -euo pipefail; . "$1"; reference_pids' bash "$SERVER_ARGS_REFERENCE" 2>/dev/null) ||
		die "reference_pids of $SERVER_ARGS_REFERENCE fails, so what is left of the server cannot be told"
	for pid in $out; do
		{ is_number "$pid" && [ "$pid" -gt 1 ]; } || continue
		if alive "$pid"; then echo "$pid"; fi
	done
	return 0
}

start_reference() {
	local name="$1" log want="off" pids pid kinds
	[ "$name" = "reference-log" ] && want="on"
	[ -n "$SERVER_ARGS_LISTEN" ] || die "start $name needs --listen ADDR:PORT"
	[ -n "$SERVER_ARGS_UPSTREAM" ] || die "start $name needs --upstream ADDR:PORT"
	[ -n "$SERVER_ARGS_LISTS_URL" ] || die "start $name needs --lists-url URL"
	[ -n "$SERVER_ARGS_REFERENCE" ] || die "start $name needs --reference FILE"
	adapter_line "$SERVER_ARGS_REFERENCE" >/dev/null
	if [ "$want" = "on" ]; then
		kinds=$(adapter_log_kinds "$SERVER_ARGS_REFERENCE")
		case "$kinds" in
		"on off" | "off on") : ;;
		*) die "the adapter cannot turn its query log on, so $name does not run" ;;
		esac
	fi
	refuse_a_second_server "$name"
	port_free "$SERVER_ARGS_LISTEN" || die "the port of $SERVER_ARGS_LISTEN is in use. Stop what holds it first"
	make_side_dir
	log="$SCRATCH/$name.log"
	run_adapter reference_start "$log" "$SERVER_ARGS_LISTEN" "$SERVER_ARGS_UPSTREAM" \
		"$SERVER_ARGS_LISTS_URL" "$want" || {
		run_adapter reference_stop "$log" >/dev/null 2>&1 || true
		die "reference_start failed, see $log"
	}
	# The address goes into the record, so `stop` checks the port of this server without being told.
	printf 'kind=adapter\nlisten=%s\n' "$SERVER_ARGS_LISTEN" >"$(pid_file "$name")"
	chmod 600 "$(pid_file "$name")"
	if ! wait_for_answer "$SERVER_ARGS_LISTEN" "$SERVER_ARGS_WAIT"; then
		(stop_reference "$name") >&2 || true
		die "the reference server did not answer h00000.bench.example, see $log"
	fi
	pids=$(adapter_pids)
	for pid in $pids; do
		echo "pid: $pid"
	done
	echo "log: $log"
	echo "listen: $SERVER_ARGS_LISTEN"
}

# The adapter stops its own server, and this checks the work: no process of it is left, and its port
# is free. The port is the one in the record of the start, or --listen. This script kills nothing of
# the adapter.
stop_reference() {
	local name="$1" log left="" listen="$SERVER_ARGS_LISTEN" file i
	log="$SCRATCH/$name.log"
	[ -n "$SERVER_ARGS_REFERENCE" ] || die "stop $name needs --reference FILE"
	adapter_line "$SERVER_ARGS_REFERENCE" >/dev/null
	file=$(pid_file "$name")
	if [ -f "$file" ]; then
		trusted_record "$file"
		[ -n "$listen" ] || listen=$(record_field "$file" listen)
	fi
	make_side_dir
	run_adapter reference_stop "$log" || die "reference_stop failed, see $log"
	for ((i = 0; i < SERVER_ARGS_GRACE * 5; i++)); do
		left=$(adapter_pids)
		[ -n "$left" ] || break
		sleep "$POLL"
	done
	[ -z "$left" ] || die "after reference_stop these processes remain: $(printf '%s' "$left" | paste -sd ' ' -)"
	[ -n "$listen" ] || die "stop $name has no record of a start and no --listen, so its port is not checked"
	port_free "$listen" || die "after reference_stop the port of $listen is still in use"
	rm -f "$file"
	echo "$name: stopped"
}

cmd_start() {
	local name="${1:-}"
	[ $# -gt 0 ] && shift
	parse_server_args "$@"
	case "$name" in
	tadoru) start_tadoru ;;
	reference | reference-log) start_reference "$name" ;;
	*) die "start takes tadoru, reference or reference-log, and not '$name'" ;;
	esac
}

cmd_stop() {
	local name="${1:-}"
	[ $# -gt 0 ] && shift
	parse_server_args "$@"
	case "$name" in
	tadoru) stop_recorded tadoru "$SERVER_ARGS_GRACE" ;;
	reference | reference-log) stop_reference "$name" ;;
	*) die "stop takes tadoru, reference or reference-log, and not '$name'" ;;
	esac
}

# The pids of one server that are alive, for `sample --pid`.
cmd_pids() {
	local name="${1:-}" file pid
	[ $# -gt 0 ] && shift
	parse_server_args "$@"
	case "$name" in
	tadoru)
		file=$(pid_file tadoru)
		[ -f "$file" ] || return 0
		trusted_record "$file"
		pid=$(record_field "$file" pid)
		if is_number "$pid" && alive "$pid"; then echo "$pid"; fi
		;;
	reference | reference-log)
		[ -n "$SERVER_ARGS_REFERENCE" ] || die "pids $name needs --reference FILE"
		adapter_line "$SERVER_ARGS_REFERENCE" >/dev/null
		adapter_pids
		;;
	*) die "pids takes tadoru, reference or reference-log, and not '$name'" ;;
	esac
}

# The files of the lists over HTTP on loopback, for a server that needs an address. Only this host
# can ask, and `stop-lists` ends it before the memory at rest is read. The HTTP server is TCP, so the
# port is checked for TCP, and a start counts only once the server answers a request for the files
# and the process that answers is the one that was started: a server of an earlier run on the same
# port would otherwise serve the wrong directory under a new record.
cmd_serve_lists() {
	local pid url i served=1
	parse_server_args "$@"
	[ -n "$SERVER_ARGS_LISTS" ] || die "serve-lists needs --lists DIR"
	[ -d "$SERVER_ARGS_LISTS" ] || die "$SERVER_ARGS_LISTS is not a directory"
	command -v curl >/dev/null || die "curl is needed to tell that the server of the lists answers"
	refuse_a_second_server lists
	port_free "127.0.0.1:$SERVER_ARGS_PORT" t || die "the TCP port $SERVER_ARGS_PORT is in use"
	make_side_dir
	url="http://127.0.0.1:$SERVER_ARGS_PORT/"
	pid=$(launch lists "$SCRATCH/lists.log" python3 -m http.server "$SERVER_ARGS_PORT" \
		--bind 127.0.0.1 --directory "$SERVER_ARGS_LISTS")
	for ((i = 0; i < SERVER_ARGS_WAIT; i++)); do
		if record_matches lists && curl -fsS --max-time 1 -o /dev/null "$url" 2>/dev/null; then
			served=0
			break
		fi
		record_matches lists || break
		sleep 1
	done
	if [ "$served" -ne 0 ]; then
		(stop_recorded lists "$SERVER_ARGS_GRACE") >&2 || true
		die "the server of the lists did not answer at $url, see $SCRATCH/lists.log"
	fi
	echo "pid: $pid"
	echo "url: $url"
}

cmd_stop_lists() {
	parse_server_args "$@"
	stop_recorded lists "$SERVER_ARGS_GRACE"
}

# ---- the commands --------------------------------------------------------------------------

[ $# -gt 0 ] || {
	usage >&2
	exit 2
}
command="$1"
shift
case "$command" in
facts) cmd_facts "$@" ;;
idle) cmd_idle "$@" ;;
sample) cmd_sample "$@" ;;
throttle-check)
	[ $# -eq 2 ] || die "throttle-check takes the two readings"
	throttle_check "$1" "$2"
	;;
check-adapter) cmd_check_adapter "$@" ;;
start) cmd_start "$@" ;;
stop) cmd_stop "$@" ;;
pids) cmd_pids "$@" ;;
serve-lists) cmd_serve_lists "$@" ;;
stop-lists) cmd_stop_lists "$@" ;;
-h | --help) usage ;;
*)
	usage >&2
	die "unknown command: $command"
	;;
esac
