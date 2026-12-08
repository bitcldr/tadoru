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
#
# This file holds the readings. It reads /proc, /sys and a few tools, and writes only the
# `clear_refs` file of a process of the same user. The commands that start and stop a server are
# not here.
#
# For a test, SIDE_ROOT is put in front of every path under /proc, /sys and /etc, so a fake tree in
# a temporary directory stands in for them. A tool is found on the PATH, so a test puts its own
# `lscpu`, `df`, `vcgencmd`, `curl` and `sleep` in front.

set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/.." && pwd)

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
  --metrics URL     sample  A Prometheus endpoint to read the worker counters from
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
	is_number "$window" && [ "$window" -gt 0 ] || die "idle: --window takes whole seconds above 0"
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
		is_number "$pid" && [ "$pid" -gt 0 ] || die "sample: '$pid' is not a pid"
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

cmd_check_adapter() {
	local reference="" missing version kinds
	while [ $# -gt 0 ]; do
		case "$1" in
		--reference) reference="$2" && shift 2 ;;
		*) die "check-adapter: unknown argument: $1" ;;
		esac
	done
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
-h | --help) usage ;;
*)
	usage >&2
	die "unknown command: $command"
	;;
esac
