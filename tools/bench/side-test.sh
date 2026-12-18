#!/bin/bash
#
# A test of the readings of side.sh, on fake files. It needs no root, no server and no network.
#
# `SIDE_ROOT` points side.sh at a fake tree of /proc, /sys and /etc in a temporary directory, and a
# directory of stand-in tools goes in front of the PATH: `lscpu`, `df`, `vcgencmd`, `curl` and a
# `sleep` that moves the fake clock and the fake counters instead of waiting. So each reading is
# set by the test, and the test takes no time.
#
# What it does not test: a real /proc, a real Pi, and a file owned by a user other than this one and
# root. Those are read on the machines of the manual test.
#
#   bash tools/bench/side-test.sh

set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
side="$here/side.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export SIDE_ROOT="$tmp/root"
bin="$tmp/bin"
mkdir -p "$bin"
passed=0
failed=0

pass() {
	passed=$((passed + 1))
	printf 'ok   %s\n' "$1"
}
fail() {
	failed=$((failed + 1))
	printf 'FAIL %s\n' "$1"
	if [ $# -gt 1 ]; then
		printf '%s\n' "$2" | sed 's/^/     /'
	fi
}

# Runs side.sh with the stand-in tools first on the PATH. Prints its output and its exit code on
# the last line, so a test reads both and a failure of the script does not stop this one.
run() {
	local out code
	set +e
	out=$(PATH="$bin:$PATH" bash "$side" "$@" 2>&1)
	code=$?
	set -e
	printf '%s\nexit=%s\n' "$out" "$code"
}

# The output holds the text.
has() {
	local name="$1" output="$2" text="$3"
	if grep -qF -- "$text" <<<"$output"; then
		pass "$name"
	else
		fail "$name: missing '$text'" "$output"
	fi
}

# The output does not hold the text.
lacks() {
	local name="$1" output="$2" text="$3"
	if grep -qF -- "$text" <<<"$output"; then
		fail "$name: has '$text'" "$output"
	else
		pass "$name"
	fi
}

me=$(id -u)

# ---- the fake machine ----------------------------------------------------------------------

mkdir -p "$SIDE_ROOT/proc/sys/net/core" "$SIDE_ROOT/proc/42" "$SIDE_ROOT/proc/77" \
	"$SIDE_ROOT/sys/devices/system/cpu/cpu0/cpufreq" "$SIDE_ROOT/sys/devices/system/cpu/cpufreq" "$SIDE_ROOT/sys/class/net/eth0/statistics" \
	"$SIDE_ROOT/etc"
printf '1000.00 3800.00\n' >"$SIDE_ROOT/proc/uptime"
printf 'cpu  1000 0 500 8000 100 20 30 5 0 0\ncpu0 1000 0 500 8000 100 20 30 5 0 0\n' >"$SIDE_ROOT/proc/stat"
printf 'MemTotal:       16000000 kB\n' >"$SIDE_ROOT/proc/meminfo"
printf 'PRETTY_NAME="Test Linux 1"\nID=test\n' >"$SIDE_ROOT/etc/os-release"
printf 'performance\n' >"$SIDE_ROOT/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
printf '1\n' >"$SIDE_ROOT/sys/devices/system/cpu/cpufreq/boost"
for pair in rmem_max:212992 rmem_default:212992 wmem_max:212992 netdev_max_backlog:1000; do
	printf '%s\n' "${pair#*:}" >"$SIDE_ROOT/proc/sys/net/core/${pair%%:*}"
done
printf '1000\n' >"$SIDE_ROOT/sys/class/net/eth0/speed"
printf '1500\n' >"$SIDE_ROOT/sys/class/net/eth0/mtu"
printf '3\n' >"$SIDE_ROOT/sys/class/net/eth0/statistics/rx_dropped"
printf '4\n' >"$SIDE_ROOT/sys/class/net/eth0/statistics/tx_dropped"

# A process of this user, whose name holds a space and a bracket, and one of another user.
printf '42 (a name) with) S 1 42 42 0 -1 4194560 100 0 0 0 250 70 0 0 20 0 8 0 100 1000 100\n' \
	>"$SIDE_ROOT/proc/42/stat"
printf 'Name:\ta\nUid:\t%s\t%s\t%s\t%s\nVmHWM:\t2048 kB\nVmRSS:\t1024 kB\n' "$me" "$me" "$me" "$me" \
	>"$SIDE_ROOT/proc/42/status"
printf 'x' >"$SIDE_ROOT/proc/42/clear_refs"
printf '77 (other) S 1 77 77 0 -1 4194560 100 0 0 0 10 20 0 0 20 0 8 0 100 1000 100\n' \
	>"$SIDE_ROOT/proc/77/stat"
printf 'Name:\tb\nUid:\t%s\t0\t0\t0\nVmHWM:\t9000 kB\nVmRSS:\t8000 kB\n' "$((me + 12345))" \
	>"$SIDE_ROOT/proc/77/status"
printf 'x' >"$SIDE_ROOT/proc/77/clear_refs"

# ---- the stand-in tools --------------------------------------------------------------------

cat >"$bin/lscpu" <<'TOOL'
#!/bin/bash
printf 'Architecture:        x86_64\nCPU(s):              16\nModel name:          Test Processor\nCore(s) per socket:  8\nSocket(s):           1\n'
TOOL
cat >"$bin/df" <<'TOOL'
#!/bin/bash
printf 'Filesystem Type 1K-blocks Used Available Use%% Mounted on\n/dev/fake ext4 100 10 90 10%% /\n'
TOOL
cat >"$bin/curl" <<'TOOL'
#!/bin/bash
[ -f "$SIDE_ROOT/metrics.txt" ] || exit 7
cat "$SIDE_ROOT/metrics.txt"
TOOL
cat >"$bin/vcgencmd" <<'TOOL'
#!/bin/bash
[ -f "$SIDE_ROOT/vcgencmd.$1" ] || exit 1
cat "$SIDE_ROOT/vcgencmd.$1"
TOOL
# `sleep N` moves the fake clock by N seconds. The first `busy-windows` sleeps also burn two cores.
cat >"$bin/sleep" <<'TOOL'
#!/bin/bash
n="$1"
count=$(cat "$SIDE_ROOT/sleep-count" 2>/dev/null || echo 0)
busy=$(cat "$SIDE_ROOT/busy-windows" 2>/dev/null || echo 0)
echo $((count + 1)) >"$SIDE_ROOT/sleep-count"
read -r _ user nice sys idle iowait irq soft steal rest <"$SIDE_ROOT/proc/stat"
if [ "$count" -lt "$busy" ]; then
	user=$((user + 200 * n))
else
	idle=$((idle + 100 * n))
fi
irq=$((irq + 10 * n))
printf 'cpu  %s %s %s %s %s %s %s %s 0 0\n' "$user" "$nice" "$sys" "$idle" "$iowait" "$irq" "$soft" "$steal" \
	>"$SIDE_ROOT/proc/stat"
awk -v n="$n" '{printf "%.2f %.2f\n", $1 + n, $2 + n}' "$SIDE_ROOT/proc/uptime" >"$SIDE_ROOT/proc/uptime.new"
mv "$SIDE_ROOT/proc/uptime.new" "$SIDE_ROOT/proc/uptime"
TOOL
chmod +x "$bin"/*

# ---- facts ---------------------------------------------------------------------------------

out=$(run facts --net eth0 --state "$tmp")
for want in "processor: Test Processor" "cores: 8" "threads: 16" "memory: 16000000 kB" \
	"system: Test Linux 1" "governor: performance" "boost: 1 (cpufreq/boost, 1 is on)" \
	"net.core.rmem_max: 212992" "net.core.rmem_default: 212992" "net.core.wmem_max: 212992" \
	"net.core.netdev_max_backlog: 1000" "interface speed: 1000" "interface mtu: 1500" \
	"state type $tmp: ext4" "pi model: not readable" "pi firmware: not readable" \
	"tadoru version: not given" "reference version: not given" "exit=0"; do
	has "facts prints '$want'" "$out" "$want"
done
has "facts prints the kernel" "$out" "kernel: "
has "facts prints the commit" "$out" "commit: "

rm "$SIDE_ROOT/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
rm "$SIDE_ROOT/sys/devices/system/cpu/cpufreq/boost"
out=$(run facts)
has "facts: no governor file says not readable" "$out" "governor: not readable"
has "facts: no boost file says not readable" "$out" "boost: not readable"
has "facts: no interface says not given" "$out" "interface: not given"
mkdir -p "$SIDE_ROOT/sys/devices/system/cpu/intel_pstate"
printf '1\n' >"$SIDE_ROOT/sys/devices/system/cpu/intel_pstate/no_turbo"
out=$(run facts)
has "facts: no_turbo is read as off" "$out" "boost: 1 (intel_pstate/no_turbo, 1 is off)"
printf 'performance\n' >"$SIDE_ROOT/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"

# A Pi names its model and its firmware.
mkdir -p "$SIDE_ROOT/proc/device-tree"
printf 'Raspberry Pi 4 Model B\0' >"$SIDE_ROOT/proc/device-tree/model"
printf 'Jan  1 2026\nversion abc (release)\n' >"$SIDE_ROOT/vcgencmd.version"
out=$(run facts)
has "facts: a Pi names its model" "$out" "pi model: Raspberry Pi 4 Model B"
has "facts: a Pi names its firmware" "$out" "pi firmware: Jan  1 2026; version abc (release)"
rm "$SIDE_ROOT/proc/device-tree/model" "$SIDE_ROOT/vcgencmd.version"

# ---- idle ----------------------------------------------------------------------------------

echo 0 >"$SIDE_ROOT/busy-windows"
out=$(run idle --wait 30 --window 10)
has "idle: a quiet machine is idle" "$out" "idle: yes"
has "idle: it names the busy cores, which hold the interrupts" "$out" "busy cores: 0.100"
has "idle: it gives the baseline of the interrupts" "$out" "irq cores: 0.100"
has "idle: it waited nothing" "$out" "waited seconds: 0"
has "idle: a yes exits 0" "$out" "exit=0"

echo 99 >"$SIDE_ROOT/busy-windows"
echo 0 >"$SIDE_ROOT/sleep-count"
out=$(run idle --wait 30 --window 10)
has "idle: a busy machine is not idle" "$out" "idle: no"
has "idle: it names two busy cores" "$out" "busy cores: 2.100"
has "idle: it waited the time that it was given" "$out" "waited seconds: 30"
has "idle: a no exits 1" "$out" "exit=1"

echo 1 >"$SIDE_ROOT/busy-windows"
echo 0 >"$SIDE_ROOT/sleep-count"
out=$(run idle --wait 30 --window 10)
has "idle: a machine that calms down passes" "$out" "idle: yes"
has "idle: it names the wait that it took" "$out" "waited seconds: 10"

out=$(run idle --wait 0)
has "idle: --wait 0 skips the check" "$out" "idle: skipped"
lacks "idle: --wait 0 reads nothing" "$out" "busy cores"

printf '1000.00 3800.00\n' >"$SIDE_ROOT/proc/uptime"
# A counter that goes down between the two readings is refused. The stand-in sleep cannot lower one,
# so this swaps the file from inside a stand-in of its own.
cat >"$bin/sleep" <<'TOOL'
#!/bin/bash
printf 'cpu  1 0 0 1 0 0 0 0 0 0\n' >"$SIDE_ROOT/proc/stat"
printf '1010.00 3800.00\n' >"$SIDE_ROOT/proc/uptime"
TOOL
out=$(run idle --wait 10 --window 10)
has "idle: a counter that went down is refused" "$out" "went down"
printf 'cpu  1000 0 500 8000 100 20 30 5 0 0\n' >"$SIDE_ROOT/proc/stat"
cat >"$bin/sleep" <<'TOOL'
#!/bin/bash
:
TOOL
out=$(run idle --wait 10 --window 10)
has "idle: a clock that did not move is refused" "$out" "did not move"

# ---- sample --------------------------------------------------------------------------------

printf '1000.00 3800.00\n' >"$SIDE_ROOT/proc/uptime"
out=$(run sample --label start --pid 42 --pid 77 --pid 9999 --net eth0 --clear-refs)
has "sample: it names its label" "$out" "sample: start"
has "sample: it reads the clock" "$out" "uptime: 1000.00"
has "sample: it reads the processor counters" "$out" "irq softirq steal: 1000 0 500 8000 100 20 30 5"
has "sample: utime and stime are counted after the name of the process" "$out" "pid 42 ticks: 250 70"
has "sample: it reads the resident memory" "$out" "pid 42 VmRSS kB: 1024"
has "sample: it reads the peak" "$out" "pid 42 VmHWM kB: 2048"
has "sample: a pid of this user gets a window peak" "$out" "pid 42 peak: window"
has "sample: a pid of another user keeps the peak since start" "$out" "pid 77 peak: since start"
has "sample: a pid that is gone says so" "$out" "pid 9999: gone"
has "sample: it reads the drops of the interface" "$out" "eth0 rx_dropped: 3"
has "sample: it reads the drops of the interface, sending" "$out" "eth0 tx_dropped: 4"
if [ "$(cat "$SIDE_ROOT/proc/42/clear_refs")" = "5" ]; then
	pass "sample: clear_refs of this user got a 5"
else
	fail "sample: clear_refs of this user got '$(cat "$SIDE_ROOT/proc/42/clear_refs")'"
fi
if [ "$(cat "$SIDE_ROOT/proc/77/clear_refs")" = "x" ]; then
	pass "sample: clear_refs of another user was not written"
else
	fail "sample: clear_refs of another user was written"
fi

printf 'x' >"$SIDE_ROOT/proc/42/clear_refs"
out=$(run sample --label end --pid 42)
has "sample: without --clear-refs the peak stays since start" "$out" "pid 42 peak: since start"
if [ "$(cat "$SIDE_ROOT/proc/42/clear_refs")" = "x" ]; then
	pass "sample: without --clear-refs nothing is written"
else
	fail "sample: without --clear-refs the file was written"
fi

out=$(run sample --pid 42)
has "sample: it needs a label" "$out" "needs --label"
out=$(run sample --label x --pid abc)
has "sample: a pid is a number" "$out" "is not a pid"

# The metrics, and the throttling that each sample carries.
printf '# HELP x\ndns_udp_datagrams_received_total{worker="0"} 10\ndns_udp_datagrams_received_total{worker="1"} 12\ndns_blocklist_rules 3000\ndns_other 1\n' \
	>"$SIDE_ROOT/metrics.txt"
out=$(run sample --label m --metrics http://x/metrics)
has "sample: it reads the worker counters" "$out" 'metric: dns_udp_datagrams_received_total{worker="1"} 12'
has "sample: it reads the rule count" "$out" "metric: dns_blocklist_rules 3000"
lacks "sample: it leaves the other series" "$out" "dns_other"
rm "$SIDE_ROOT/metrics.txt"
out=$(run sample --label m --metrics http://x/metrics)
has "sample: a metrics endpoint that does not answer is not readable" "$out" "metric: not readable"

# ---- the throttling ------------------------------------------------------------------------

# x86 counts: no file, then the files, then a change.
out=$(run sample --label t)
has "throttle: x86 with no files is not readable" "$out" "throttle: x86 not readable"
mkdir -p "$SIDE_ROOT/sys/devices/system/cpu/cpu0/thermal_throttle" "$SIDE_ROOT/sys/devices/system/cpu/cpu1/thermal_throttle"
printf '2\n' >"$SIDE_ROOT/sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_count"
printf '3\n' >"$SIDE_ROOT/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count"
printf '4\n' >"$SIDE_ROOT/sys/devices/system/cpu/cpu1/thermal_throttle/core_throttle_count"
out=$(run sample --label t)
has "throttle: x86 sums the counts of every core and package" "$out" "throttle: x86 9"

check() {
	run throttle-check "$1" "$2"
}
out=$(check "x86 9" "x86 9")
has "throttle: x86 with no change passes" "$out" "throttling: pass"
has "throttle: x86 pass exits 0" "$out" "exit=0"
out=$(check "x86 9" "x86 10")
has "throttle: x86 with a change fails" "$out" "throttling: fail"
has "throttle: x86 fail exits 1" "$out" "exit=1"
out=$(check "x86 not readable" "x86 not readable")
has "throttle: x86 with no file passes as not readable" "$out" "throttling: pass, the throttle counts are not readable"

# A Pi.
printf 'Raspberry Pi 5 Model B\0' >"$SIDE_ROOT/proc/device-tree/model"
printf 'throttled=0x50000\n' >"$SIDE_ROOT/vcgencmd.get_throttled"
out=$(run sample --label t)
has "throttle: a Pi is read through vcgencmd" "$out" "throttle: pi 0x50000"
rm "$SIDE_ROOT/vcgencmd.get_throttled"
out=$(run sample --label t)
has "throttle: a Pi that vcgencmd cannot read says so" "$out" "throttle: pi not readable"

out=$(check "pi 0x0" "pi 0x0")
has "throttle: a Pi with 0x0 and 0x0 passes" "$out" "throttling: pass"
has "throttle: a Pi pass exits 0" "$out" "exit=0"
out=$(check "pi 0x0" "pi 0x40000")
has "throttle: a Pi that throttled in the window fails" "$out" "throttling: fail, bits 16 to 19 became set"
has "throttle: a Pi fail exits 1" "$out" "exit=1"
out=$(check "pi 0x40000" "pi 0x40000")
has "throttle: a Pi with a past event passes" "$out" "throttling: pass, bits 16 to 19 were set before the window"
has "throttle: a Pi with a past event exits 0" "$out" "exit=0"
out=$(check "pi 0x4" "pi 0x0")
has "throttle: a Pi with bit 2 at the start fails" "$out" "throttling: fail, bits 0 to 3 are set"
out=$(check "pi 0x0" "pi 0x4")
has "throttle: a Pi with bit 2 at the end fails" "$out" "throttling: fail, bits 0 to 3 are set"
out=$(check "pi 0x50005" "pi 0x50000")
has "throttle: a Pi with a low bit and a past event fails" "$out" "throttling: fail, bits 0 to 3 are set"
out=$(check "pi 0x10000" "pi 0x50000")
has "throttle: a Pi that gained a second past bit fails" "$out" "throttling: fail, bits 16 to 19 became set"
out=$(check "pi not readable" "pi 0x0")
has "throttle: a Pi that is not readable fails" "$out" "throttling: fail, the throttling of the Pi is not readable"
out=$(check "pi 0x0" "pi not readable")
has "throttle: a Pi that is not readable at the end fails" "$out" "throttling: fail, the throttling of the Pi is not readable"
out=$(check "pi 0x0" "x86 0")
has "throttle: two kinds are refused" "$out" "different kinds"
out=$(check "pi 0xzz" "pi 0x0")
has "throttle: a reading that is not hex is refused" "$out" "not a hex number"
rm "$SIDE_ROOT/proc/device-tree/model"

# ---- the adapter ---------------------------------------------------------------------------

adapter="$tmp/adapter.sh"
write_adapter() { # name of the function to leave out, or none
	local name
	{
		printf 'reference_query_log="on off"\n'
		for name in reference_version reference_start reference_stop reference_pids reference_settings reference_rules; do
			[ "$name" != "${1:-none}" ] || continue
			if [ "$name" = "reference_version" ]; then
				printf 'reference_version() { echo "9.9 test"; }\n'
			else
				printf '%s() { :; }\n' "$name"
			fi
		done
	} >"$adapter"
	chmod 700 "$adapter"
}

write_adapter
out=$(run check-adapter --reference "$adapter")
has "adapter: a good one prints the line of the manual test" "$out" \
	"adapter: six functions, version 9.9 test, query log on and off"
has "adapter: a good one exits 0" "$out" "exit=0"

chmod 770 "$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: a file that its group can write is refused" "$out" "writable by another user"
chmod 702 "$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: a file that others can write is refused" "$out" "writable by another user"
chmod 700 "$adapter"

for name in reference_version reference_start reference_stop reference_pids reference_settings reference_rules; do
	write_adapter "$name"
	out=$(run check-adapter --reference "$adapter")
	has "adapter: one without $name is refused" "$out" "does not define: $name"
done

printf 'echo something\n' >"$adapter"
chmod 700 "$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: one that defines none is refused" "$out" "does not define: reference_version reference_start"

write_adapter
printf 'reference_version() { :; }\n' >>"$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: a version that prints nothing is refused" "$out" "prints nothing, or more than one line"
write_adapter
printf 'reference_version() { echo a; echo b; }\n' >>"$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: a version of two lines is refused" "$out" "prints nothing, or more than one line"

write_adapter
printf 'reference_query_log="off"\n' >>"$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: one that cannot log says so" "$out" "query log off only"
printf 'reference_query_log="maybe"\n' >>"$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: an unknown kind of log is refused" "$out" "takes \"on off\" or \"off\""

write_adapter
printf 'exit 5\n' >>"$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: one that fails when sourced is refused" "$out" "did not load"

out=$(run check-adapter --reference "$tmp/none.sh")
has "adapter: a missing file is refused" "$out" "is not a file"
out=$(run check-adapter)
has "adapter: no file is refused" "$out" "Pass --reference FILE"

# The template of the repository defines the six functions, and prints no version until it is filled.
cp "$here/reference.example.sh" "$adapter"
chmod 700 "$adapter"
out=$(run check-adapter --reference "$adapter")
has "adapter: the template defines all six, and names no version yet" "$out" "prints nothing"
lacks "adapter: the template defines all six" "$out" "does not define"

# ---- the processes -------------------------------------------------------------------------
#
# These start real processes, and only stand-ins that this test owns: a script that sleeps. Each pid
# goes into a list, and the exit trap ends whatever of it is left, so a failed check leaves nothing
# behind. The real /proc is read here, and the signals are real, except where a fake tree and a
# logger of signals show that a guard sent none.

killlist="$tmp/killlist"
: >"$killlist"
cleanup() {
	local pid
	while read -r pid; do
		[ -z "$pid" ] || kill -9 -- "-$pid" "$pid" 2>/dev/null || true
	done <"$killlist"
	rm -rf "$tmp"
}
trap cleanup EXIT

real_python=$(command -v python3 || true)
bin7="$tmp/bin7"
mkdir -p "$bin7" "$tmp/stub"
export STUB_DIR="$tmp/stub"
export FAKE_DIR="$tmp/fake7"
mkdir -p "$FAKE_DIR"

# A server that answers prints the TXT value. One that does not answer prints nothing, or what a real
# dig prints on its standard output after a timeout, which is no answer either.
cat >"$bin7/dig" <<'TOOL'
#!/bin/bash
if [ -f "$FAKE_DIR/dig.timeout" ]; then
	echo ";; connection timed out; no servers could be reached"
	exit 9
fi
[ -f "$FAKE_DIR/dig.silent" ] || echo '"xxxxxxxxxx"'
TOOL
# The listening sockets: `ss.out` for UDP, and `ss.tcp` for TCP.
cat >"$bin7/ss" <<'TOOL'
#!/bin/bash
case "$*" in
*-ltn*) [ -f "$FAKE_DIR/ss.tcp" ] && cat "$FAKE_DIR/ss.tcp" ;;
*) [ -f "$FAKE_DIR/ss.out" ] && cat "$FAKE_DIR/ss.out" ;;
esac
exit 0
TOOL
cat >"$bin7/curl" <<'TOOL'
#!/bin/bash
[ ! -f "$FAKE_DIR/curl.fail" ]
TOOL
# The server of the lists is a stand-in too: any `-m http.server` is a sleep that notes its arguments.
cat >"$bin7/python3" <<TOOL
#!/bin/bash
if [ "\$1 \$2" = "-m http.server" ]; then
	echo "\$@" >"\$FAKE_DIR/http.args"
	[ ! -f "\$FAKE_DIR/http.fail" ] || exit 1
	exec sleep 300
fi
exec "$real_python" "\$@"
TOOL
chmod +x "$bin7"/*

# The stand-in server. It notes its arguments, starts a child of its own, and waits.
cat >"$tmp/stub/server" <<'TOOL'
#!/bin/bash
echo "$@" >"$STUB_DIR/args"
sleep 300 &
echo $! >"$STUB_DIR/child"
wait
TOOL
# One that ignores a stop.
cat >"$tmp/stub/stubborn" <<'TOOL'
#!/bin/bash
trap '' TERM
echo "$@" >"$STUB_DIR/args"
while :; do sleep 0.1; done
TOOL
chmod +x "$tmp/stub/server" "$tmp/stub/stubborn"

# Runs side.sh against the real /proc, with the stand-in tools and without the fake tree.
runr() {
	local out code
	set +e
	out=$(env -u SIDE_ROOT -u SIDE_KILL PATH="$bin7:$PATH" SIDE_RUN_ARGS="--hot 50 --mixed 1000 --blocked 50" \
		bash "$side" "$@" 2>&1)
	code=$?
	set -e
	printf '%s\nexit=%s\n' "$out" "$code"
}

# Whether a pid is a live process.
live() {
	local state
	state=$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' ' || true)
	[ -n "$state" ] && [ "${state#Z}" = "$state" ]
}

samples="$here/../../crates/blocklist/tests/lists"
S="$tmp/scratch"
mkdir -p "$S"
common=(--scratch "$S" --listen 192.0.2.5:5300 --upstream 192.0.2.7:5301 --lists "$samples" --generator 192.0.2.9 --wait 3 --grace 2)

have_setsid=0
command -v setsid >/dev/null && have_setsid=1
have_proc=0
[ -r /proc/self/stat ] && have_proc=1
if [ -z "$real_python" ] || [ "$have_setsid" -eq 0 ] || [ "$have_proc" -eq 0 ]; then
	printf 'skipped: python3, setsid or /proc is not here, so start tadoru cannot run\n'
else
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server")
	has "start: it says its pid" "$out" "pid: "
	has "start: it exits 0" "$out" "exit=0"
	pid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
	echo "$pid" >>"$killlist"
	if [ -n "$pid" ] && live "$pid"; then
		pass "start: the server runs after the shell that started it has exited"
	else
		fail "start: the server is not running" "$out"
	fi
	sleep 0.5
	child=$(cat "$STUB_DIR/child" 2>/dev/null || true)
	echo "$child" >>"$killlist"
	sid=$(ps -o sid= -p "$pid" | tr -d ' ')
	mysid=$(ps -o sid= -p "$$" | tr -d ' ')
	if [ "$sid" = "$pid" ] && [ "$sid" != "$mysid" ]; then
		pass "start: the server leads a session of its own"
	else
		fail "start: session $sid of pid $pid, and this test is in $mysid"
	fi
	node=$(cat "$S/under-test/config/node.toml")
	has "start: it sets the metrics on the server address" "$node" 'metrics_listen = "192.0.2.5:9153"'
	has "start: it sets the console on the server address" "$node" 'console_listen = ["192.0.2.5:9443"]'
	has "start: it turns the cache file off" "$node" "cache_snapshot_minutes = 0"
	has "start: it listens where it was told" "$node" 'listen = ["192.0.2.5:5300"]'
	has "start: the forward points at the upstream" "$(cat "$S/under-test/config/server.toml")" 'to = ["192.0.2.7:5301"]'
	has "start: the generator is in group five" "$(cat "$S/under-test/config/clients.toml")" 'group = "five"'
	has "start: the server got its three directories" "$(cat "$STUB_DIR/args")" "--config-dir $S/under-test/config"
	has "start: it names the log" "$out" "log: $S/under-test.log"
	if [ -f "$S/under-test.log" ]; then pass "start: the log of the server is kept"; else fail "start: no log of the server"; fi
	if [ ! -e "$S/upstream" ]; then pass "start: it makes no root for the upstream"; else fail "start: it made a root for the upstream"; fi
	has "start: the record holds the pid" "$(cat "$S/side/tadoru.pid")" "pid=$pid"
	has "start: the record holds the start time" "$(cat "$S/side/tadoru.pid")" "start="
	has "start: the record holds the command line" "$(cat "$S/side/tadoru.pid")" "cmd=/bin/bash $tmp/stub/server --config-dir"
	out=$(runr pids tadoru --scratch "$S")
	has "pids: it names the live pid" "$out" "$pid"

	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server")
	has "start: a second start is refused" "$out" "already runs at pid $pid"
	has "start: a second start exits 1" "$out" "exit=1"
	if live "$pid"; then pass "start: the refusal leaves the first server up"; else fail "start: the first server went down"; fi

	out=$(runr stop tadoru --scratch "$S" --grace 2)
	has "stop: it says stopped" "$out" "tadoru: stopped"
	if live "$pid"; then fail "stop: the server is still running"; else pass "stop: the server is gone"; fi
	if live "$child"; then fail "stop: a child of the server is left, an orphan"; else pass "stop: no child of the server is left"; fi
	if [ ! -e "$S/side/tadoru.pid" ]; then pass "stop: the record is removed"; else fail "stop: the record is still there"; fi
	out=$(runr stop tadoru --scratch "$S" --grace 2)
	has "stop: a second stop is harmless" "$out" "not started here"
	has "stop: a second stop exits 0" "$out" "exit=0"
	out=$(runr pids tadoru --scratch "$S")
	lacks "pids: nothing is named after a stop" "$out" "$pid"

	# A port in use is refused, and a server that never answers is stopped again.
	printf 'UNCONN 0 0 192.0.2.5:5300 0.0.0.0:*\n' >"$FAKE_DIR/ss.out"
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server")
	has "start: a port in use is refused" "$out" "is in use"
	rm "$FAKE_DIR/ss.out"
	if [ ! -e "$S/side/tadoru.pid" ]; then pass "start: a refused start leaves no record"; else fail "start: a refused start left a record"; fi

	touch "$FAKE_DIR/dig.silent"
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server" --wait 1)
	rm "$FAKE_DIR/dig.silent"
	has "start: a server that does not answer is a failure" "$out" "did not answer"
	has "start: that failure exits 1" "$out" "exit=1"
	child=$(cat "$STUB_DIR/child" 2>/dev/null || true)
	echo "$child" >>"$killlist"
	sleep 0.3
	if [ -n "$child" ] && live "$child"; then fail "start: the server that did not answer is still running"; else pass "start: the server that did not answer was stopped, with its child"; fi
	if [ ! -e "$S/side/tadoru.pid" ]; then pass "start: that stop removed the record"; else fail "start: that stop left a record"; fi

	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server" --no-console --metrics 192.0.2.5:9999)
	pid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
	echo "$pid" >>"$killlist"
	printf '%s\n' "$(cat "$STUB_DIR/child" 2>/dev/null)" >>"$killlist"
	node=$(cat "$S/under-test/config/node.toml")
	lacks "start: --no-console leaves the console off" "$node" "console_listen"
	has "start: --metrics sets the metrics address" "$node" 'metrics_listen = "192.0.2.5:9999"'
	runr stop tadoru --scratch "$S" --grace 2 >/dev/null

	# A server that ignores the stop is killed after the grace, and its group with it.
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/stubborn")
	pid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
	echo "$pid" >>"$killlist"
	out=$(runr stop tadoru --scratch "$S" --grace 1)
	has "stop: a server that ignores the stop is killed" "$out" "ignored a stop, so it is killed"
	if live "$pid"; then fail "stop: the stubborn server is still running"; else pass "stop: the stubborn server is gone"; fi


	# The console has a certificate of its own, so the server can start with it (the real binary is
	# asked about the roots in the Rust test).
	if command -v openssl >/dev/null; then
		out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server")
		pid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
		echo "$pid" >>"$killlist"
		printf '%s\n' "$(cat "$STUB_DIR/child" 2>/dev/null)" >>"$killlist"
		node=$(cat "$S/under-test/config/node.toml")
		has "start: the console has a certificate" "$node" "tls_certificate_file = \"$S/under-test/tls/cert.pem\""
		has "start: the console has a key" "$node" "tls_private_key_file = \"$S/under-test/tls/key.pem\""
		if [ -s "$S/under-test/tls/cert.pem" ] && [ -s "$S/under-test/tls/key.pem" ]; then pass "start: the certificate and the key are made"; else fail "start: no certificate or key"; fi
		has "start: the key is for its owner alone" "$(ls -l "$S/under-test/tls/key.pem")" "-rw-------"
		runr stop tadoru --scratch "$S" --grace 2 >/dev/null
	fi
	printf '#!/bin/bash\nexit 1\n' >"$bin7/openssl"
	chmod +x "$bin7/openssl"
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server")
	pid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
	echo "$pid" >>"$killlist"
	printf '%s\n' "$(cat "$STUB_DIR/child" 2>/dev/null)" >>"$killlist"
	has "start: with no certificate it says that the console stays off" "$out" "the console stays off"
	lacks "start: with no certificate there is no console setting" "$(cat "$S/under-test/config/node.toml")" "console_listen"
	runr stop tadoru --scratch "$S" --grace 2 >/dev/null
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server" --console 192.0.2.5:9443)
	has "start: --console with no certificate is a failure" "$out" "needs openssl"
	has "start: that failure exits 1" "$out" "exit=1"
	rm -f "$bin7/openssl"

	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server" --prepare-only)
	has "start: --prepare-only names the roots" "$out" "prepared: $S/under-test/config"
	if [ ! -e "$S/side/tadoru.pid" ]; then pass "start: --prepare-only starts nothing"; else fail "start: --prepare-only started a server"; fi

	# What dig prints after a timeout is no answer.
	touch "$FAKE_DIR/dig.timeout"
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server" --wait 1)
	rm "$FAKE_DIR/dig.timeout"
	has "start: a timeout text of dig is no answer" "$out" "did not answer"
	has "start: that exits 1" "$out" "exit=1"
	printf '%s\n' "$(cat "$STUB_DIR/child" 2>/dev/null)" >>"$killlist"

	# A leader that exits and leaves a child: stop ends the group.
	cat >"$tmp/stub/leaver" <<'TOOL'
#!/bin/bash
sleep 300 &
echo $! >"$STUB_DIR/child"
sleep 2
TOOL
	chmod +x "$tmp/stub/leaver"
	rm -f "$STUB_DIR/child"
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/leaver")
	pid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
	echo "$pid" >>"$killlist"
	child=$(cat "$STUB_DIR/child" 2>/dev/null || true)
	echo "$child" >>"$killlist"
	n=0
	while live "$pid" && [ "$n" -lt 40 ]; do sleep 0.2; n=$((n + 1)); done
	if live "$child"; then pass "group: the child outlives its leader"; else fail "group: the child went with the leader"; fi
	out=$(runr stop tadoru --scratch "$S" --grace 1)
	has "group: stop reports the group that outlived the leader" "$out" "outlived the leader"
	has "group: that stop exits 0" "$out" "exit=0"
	sleep 0.3
	if live "$child"; then fail "group: the child is left, an orphan"; else pass "group: the child is gone"; fi

	# A record that another user could write is not trusted, and nothing is signalled.
	out=$(runr start tadoru "${common[@]}" --binary "$tmp/stub/server")
	pid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
	echo "$pid" >>"$killlist"
	printf '%s\n' "$(cat "$STUB_DIR/child" 2>/dev/null)" >>"$killlist"
	chmod 666 "$S/side/tadoru.pid"
	out=$(runr stop tadoru --scratch "$S" --grace 1)
	has "record: a record that others can write is refused" "$out" "so its records are not trusted"
	if live "$pid"; then pass "record: the refusal leaves the process alone"; else fail "record: the process was stopped"; fi
	chmod 600 "$S/side/tadoru.pid"
	chmod 777 "$S/side"
	out=$(runr stop tadoru --scratch "$S" --grace 1)
	has "record: a directory that others can write is refused" "$out" "so its records are not trusted"
	if live "$pid"; then pass "record: that refusal leaves the process alone too"; else fail "record: the process was stopped"; fi
	chmod 700 "$S/side"
	runr stop tadoru --scratch "$S" --grace 2 >/dev/null

	# The lists.
	out=$(runr serve-lists --scratch "$S" --lists "$samples" --port 18099 --grace 2)
	lpid=$(printf '%s\n' "$out" | sed -n 's/^pid: //p')
	echo "$lpid" >>"$killlist"
	has "serve-lists: it says where the lists are" "$out" "url: http://127.0.0.1:18099/"
	has "serve-lists: it binds loopback alone" "$(cat "$FAKE_DIR/http.args")" "--bind 127.0.0.1"
	has "serve-lists: it serves the directory that it was given" "$(cat "$FAKE_DIR/http.args")" "--directory $samples"
	if live "$lpid"; then pass "serve-lists: the server of the lists runs"; else fail "serve-lists: it does not run"; fi
	has "serve-lists: the record is of the process that serves, not of a shim" "$(cat "$S/side/lists.pid")" "cmd=sleep 300"
	out=$(runr serve-lists --scratch "$S" --lists "$samples" --port 18099)
	has "serve-lists: a second one is refused" "$out" "already runs"
	out=$(runr stop-lists --scratch "$S" --grace 2)
	has "stop-lists: it says stopped" "$out" "lists: stopped"
	if live "$lpid"; then fail "stop-lists: the server of the lists still runs"; else pass "stop-lists: the server of the lists is gone"; fi

	# The port is checked as TCP, and the server must serve.
	printf 'LISTEN 0 5 127.0.0.1:18099 0.0.0.0:*\n' >"$FAKE_DIR/ss.tcp"
	out=$(runr serve-lists --scratch "$S" --lists "$samples" --port 18099)
	rm "$FAKE_DIR/ss.tcp"
	has "serve-lists: a TCP port in use is refused" "$out" "TCP port 18099 is in use"
	has "serve-lists: that exits 1" "$out" "exit=1"
	printf 'UNCONN 0 0 127.0.0.1:18099 0.0.0.0:*\n' >"$FAKE_DIR/ss.out"
	out=$(runr serve-lists --scratch "$S" --lists "$samples" --port 18099 --grace 2)
	rm "$FAKE_DIR/ss.out"
	has "serve-lists: a UDP socket on that port does not matter" "$out" "url: "
	runr stop-lists --scratch "$S" --grace 2 >/dev/null
	touch "$FAKE_DIR/http.fail"
	out=$(runr serve-lists --scratch "$S" --lists "$samples" --port 18099 --wait 2)
	rm "$FAKE_DIR/http.fail"
	has "serve-lists: a server that exits at once is a failure" "$out" "exit=1"
	if [ ! -e "$S/side/lists.pid" ]; then pass "serve-lists: that failure leaves no record"; else fail "serve-lists: that failure left a record"; fi
	touch "$FAKE_DIR/curl.fail"
	out=$(runr serve-lists --scratch "$S" --lists "$samples" --port 18099 --wait 2 --grace 1)
	rm "$FAKE_DIR/curl.fail"
	has "serve-lists: a server that does not serve is a failure" "$out" "did not answer"
	has "serve-lists: that exits 1" "$out" "exit=1"
	if [ ! -e "$S/side/lists.pid" ]; then pass "serve-lists: that failure stops what it started"; else fail "serve-lists: that failure left a record"; fi
fi

# ---- the guards on the pid -----------------------------------------------------------------
#
# A record can hold any pid, by a fault or by hand. `stop` must send no signal for the pid 1, for an
# empty pid, for a pid of another user, and for a process that is not the one that was started. The
# signals go to a logger here, and the fake tree gives the processes that the logger could have hit.

G="$tmp/guard"
mkdir -p "$G/side" "$G/root/proc/1" "$G/root/proc/77" "$G/root/proc/78"
cat >"$G/kill-logger" <<TOOL
#!/bin/bash
echo "\$@" >>"$G/kill.log"
TOOL
chmod +x "$G/kill-logger"

# A fake process: its stat with a start time, its status with a user, and its command line.
fake_process() { # pid uid start cmd
	printf '%s (name) S 1 %s %s 0 -1 4194560 0 0 0 0 1 1 0 0 20 0 1 0 %s 100 100\n' "$1" "$1" "$1" "$3" >"$G/root/proc/$1/stat"
	printf 'Name:\tn\nUid:\t%s\t%s\t%s\t%s\n' "$2" "$2" "$2" "$2" >"$G/root/proc/$1/status"
	printf '%s' "$4" | tr ' ' '\0' >"$G/root/proc/$1/cmdline"
}
record() { # name pid start cmd
	printf 'kind=process\npid=%s\nstart=%s\ncmd=%s\n' "$2" "$3" "$4" >"$G/side/$1.pid"
}
# Runs stop against the fake tree and the logger.
guarded() {
	local out code
	: >"$G/kill.log"
	set +e
	out=$(SIDE_ROOT="$G/root" SIDE_KILL="$G/kill-logger" bash "$side" stop "$1" --scratch "$G" --grace 1 2>&1)
	code=$?
	set -e
	printf '%s\nexit=%s\nsignals=%s\n' "$out" "$code" "$(wc -l <"$G/kill.log" | tr -d ' ')"
}

fake_process 1 0 5 "init"
record tadoru 1 5 "init"
out=$(guarded tadoru)
has "guard: pid 1 is refused" "$out" "never stopped"
has "guard: pid 1 sends no signal" "$out" "signals=0"
has "guard: pid 1 exits 1" "$out" "exit=1"

record tadoru "" 5 "init"
out=$(guarded tadoru)
has "guard: an empty pid is refused" "$out" "holds no pid"
has "guard: an empty pid sends no signal" "$out" "signals=0"

record tadoru "abc" 5 "init"
out=$(guarded tadoru)
has "guard: a pid that is not a number is refused" "$out" "not a pid"

record tadoru 0 5 "init"
out=$(guarded tadoru)
has "guard: pid 0 is refused" "$out" "never stopped"
has "guard: pid 0 sends no signal" "$out" "signals=0"

fake_process 77 "$((me + 12345))" 900 "/usr/bin/other --flag"
record tadoru 77 900 "/usr/bin/other --flag"
out=$(guarded tadoru)
has "guard: a pid of another user is refused" "$out" "belongs to user"
has "guard: a pid of another user sends no signal" "$out" "signals=0"
has "guard: a pid of another user exits 1" "$out" "exit=1"

fake_process 78 "$me" 900 "/usr/bin/mine --flag"
record tadoru 78 901 "/usr/bin/mine --flag"
out=$(guarded tadoru)
has "guard: a start time that differs leaves the process alone" "$out" "left alone"
has "guard: a start time that differs sends no signal" "$out" "signals=0"
has "guard: a start time that differs exits 0" "$out" "exit=0"
if [ ! -e "$G/side/tadoru.pid" ]; then pass "guard: that stale record is removed"; else fail "guard: that stale record is still there"; fi

record tadoru 78 900 "/usr/bin/mine --other"
out=$(guarded tadoru)
has "guard: a command line that differs, with the same start time, is refused" "$out" "another command line than the record"
has "guard: that refusal exits 1" "$out" "exit=1"
has "guard: a command line that differs sends no signal" "$out" "signals=0"
if [ -e "$G/side/tadoru.pid" ]; then pass "guard: that refusal keeps the record"; else fail "guard: that refusal dropped the record"; fi

record tadoru 78 900 "/usr/bin/mine --flag"
out=$(guarded tadoru)
has "guard: a process that matches gets the signal" "$out" "signals=2"
has "guard: the signal of a group leader goes to its group" "$(cat "$G/kill.log")" "-TERM -- -78"

printf 'kind=other\npid=78\n' >"$G/side/tadoru.pid"
out=$(guarded tadoru)
has "guard: a record of another kind is refused" "$out" "not the record of a process"
has "guard: a record of another kind sends no signal" "$out" "signals=0"

# Real processes: a bystander of this test is never touched, and a record of a dead pid is dropped.
if [ "$have_proc" -eq 0 ]; then
	printf 'skipped: /proc is not here, so the guards on a real process cannot run\n'
else
sleep 300 &
bystander=$!
echo "$bystander" >>"$killlist"
mkdir -p "$G/real/side"
ident=$(awk '{print $22}' "/proc/$bystander/stat")
printf 'kind=process\npid=%s\nstart=%s\ncmd=%s\n' "$bystander" "$((ident + 1))" "sleep 300" >"$G/real/side/tadoru.pid"
out=$(env -u SIDE_ROOT -u SIDE_KILL bash "$side" stop tadoru --scratch "$G/real" --grace 1 2>&1)
has "guard: a real process with the wrong start time is left alone" "$out" "left alone"
if live "$bystander"; then pass "guard: the bystander is still running"; else fail "guard: the bystander was killed"; fi
printf 'kind=process\npid=%s\nstart=%s\ncmd=%s\n' "$bystander" "$ident" "sleep 999" >"$G/real/side/tadoru.pid"
out=$(env -u SIDE_ROOT -u SIDE_KILL bash "$side" stop tadoru --scratch "$G/real" --grace 1 2>&1 || true)
has "guard: a real process with another command line is refused" "$out" "another command line than the record"
if live "$bystander"; then pass "guard: the bystander survives that too"; else fail "guard: the bystander was killed"; fi
kill "$bystander" 2>/dev/null || true
wait "$bystander" 2>/dev/null || true
printf 'kind=process\npid=%s\nstart=%s\ncmd=%s\n' "$bystander" "$ident" "sleep 300" >"$G/real/side/tadoru.pid"
out=$(env -u SIDE_ROOT -u SIDE_KILL bash "$side" stop tadoru --scratch "$G/real" --grace 1 2>&1)
has "guard: a record of a dead process is dropped" "$out" "already gone"
fi

# ---- the reference server through its adapter ----------------------------------------------

R="$tmp/ref"
mkdir -p "$R"
if [ "$have_setsid" -eq 0 ]; then
	printf 'skipped: setsid is not here, so the adapter cannot run detached\n'
else
cat >"$R/adapter.sh" <<TOOL
reference_query_log="on off"
reference_version() { echo "1.0 test"; }
reference_start() { echo "\$@" >"$R/start.args"; sleep 300 & echo \$! >"$R/pid"; }
reference_stop() { echo stop >>"$R/calls"; [ -f "$R/stubborn" ] || kill \$(cat "$R/pid" 2>/dev/null) 2>/dev/null || true; }
reference_pids() { [ -f "$R/pid" ] && cat "$R/pid"; return 0; }
reference_settings() { :; }
reference_rules() { :; }
TOOL
chmod 700 "$R/adapter.sh"
rargs=(--scratch "$R/s" --reference "$R/adapter.sh" --listen 192.0.2.5:5300 --upstream 192.0.2.7:5301 --lists-url http://127.0.0.1:8099/ --wait 2 --grace 1)

out=$(runr start reference "${rargs[@]}")
rpid=$(cat "$R/pid" 2>/dev/null || true)
echo "$rpid" >>"$killlist"
has "reference: start gives its pids" "$out" "pid: $rpid"
has "reference: the query log is off" "$(cat "$R/start.args")" "192.0.2.5:5300 192.0.2.7:5301 http://127.0.0.1:8099/ off"
if [ -n "$rpid" ] && live "$rpid"; then pass "reference: the server runs after start"; else fail "reference: the server does not run" "$out"; fi
out=$(runr pids reference "${rargs[@]}")
has "reference: pids asks the adapter" "$out" "$rpid"
out=$(runr stop reference "${rargs[@]}")
has "reference: stop says stopped" "$out" "reference: stopped"
sleep 0.3
if live "$rpid"; then fail "reference: the adapter left the process"; else pass "reference: the process is gone after stop"; fi

out=$(runr start reference-log "${rargs[@]}")
rpid=$(cat "$R/pid" 2>/dev/null || true)
echo "$rpid" >>"$killlist"
has "reference-log: the query log is on" "$(cat "$R/start.args")" "http://127.0.0.1:8099/ on"
runr stop reference-log "${rargs[@]}" >/dev/null

# An adapter that leaves the process, or never answers, is a failure of the adapter.
touch "$R/stubborn"
runr start reference "${rargs[@]}" >/dev/null
rpid=$(cat "$R/pid" 2>/dev/null || true)
echo "$rpid" >>"$killlist"
out=$(runr stop reference "${rargs[@]}")
has "reference: a process that reference_stop leaves is named" "$out" "these processes remain: $rpid"
has "reference: that failure exits 1" "$out" "exit=1"
if live "$rpid"; then pass "reference: this script kills nothing of the adapter"; else fail "reference: this script killed a process of the adapter"; fi
kill "$rpid" 2>/dev/null || true
rm -f "$R/stubborn" "$R/s/side/reference.pid"

: >"$R/calls"
touch "$FAKE_DIR/dig.silent"
out=$(runr start reference "${rargs[@]}" --wait 1)
rm "$FAKE_DIR/dig.silent"
printf '%s\n' "$(cat "$R/pid" 2>/dev/null)" >>"$killlist"
has "reference: a server that does not answer fails" "$out" "did not answer"
has "reference: that start calls reference_stop" "$(cat "$R/calls")" "stop"

printf 'reference_query_log="off"\n' >"$R/off.sh"
sed -n '2,$p' "$R/adapter.sh" >>"$R/off.sh"
chmod 700 "$R/off.sh"
out=$(runr start reference-log "${rargs[@]}" --reference "$R/off.sh")
has "reference-log: an adapter that cannot log is refused" "$out" "cannot turn its query log on"
chmod 770 "$R/adapter.sh"
out=$(runr start reference "${rargs[@]}")
has "reference: an adapter that others can write is refused" "$out" "writable by another user"
chmod 700 "$R/adapter.sh"
out=$(runr start reference --scratch "$R/s" --listen 192.0.2.5:5300 --upstream 192.0.2.7:5301 --lists-url x)
has "reference: start needs the adapter file" "$out" "needs --reference FILE"
# An adapter is checked on each use, as check-adapter checks it.
grep -v '^reference_pids' "$R/adapter.sh" >"$R/nopids.sh"
chmod 700 "$R/nopids.sh"
out=$(runr start reference "${rargs[@]}" --reference "$R/nopids.sh")
has "reference: start refuses an adapter that lacks a function" "$out" "reference_pids"
has "reference: that exits 1" "$out" "exit=1"
out=$(runr stop reference "${rargs[@]}" --reference "$R/nopids.sh")
has "reference: stop checks the adapter too" "$out" "reference_pids"
out=$(runr pids reference "${rargs[@]}" --reference "$R/nopids.sh")
has "reference: pids checks the adapter too" "$out" "reference_pids"
sed 's/^reference_query_log=.*/reference_query_log="yes"/' "$R/adapter.sh" >"$R/badlog.sh"
chmod 700 "$R/badlog.sh"
out=$(runr start reference "${rargs[@]}" --reference "$R/badlog.sh")
has "reference: start refuses a query log setting that is no kind" "$out" "reference_query_log"
has "reference: that exits 1 too" "$out" "exit=1"
if [ ! -e "$R/start.args.none" ] && [ ! -e "$R/s/side/reference.pid" ]; then pass "reference: a refused adapter starts nothing"; else fail "reference: a refused adapter left a record"; fi

# A reference_pids that fails is a failure, and a stop does not say stopped.
runr start reference "${rargs[@]}" >/dev/null
rpid=$(cat "$R/pid" 2>/dev/null || true)
echo "$rpid" >>"$killlist"
sed 's/^reference_pids() .*/reference_pids() { return 1; }/' "$R/adapter.sh" >"$R/failpids.sh"
chmod 700 "$R/failpids.sh"
out=$(runr stop reference "${rargs[@]}" --reference "$R/failpids.sh")
lacks "reference: a failing reference_pids is not 'stopped'" "$out" "reference: stopped"
has "reference: a failing reference_pids exits 1" "$out" "exit=1"

# The port is checked without --listen, from the record of the start.
printf 'UNCONN 0 0 192.0.2.5:5300 0.0.0.0:*\n' >"$FAKE_DIR/ss.out"
out=$(runr stop reference --scratch "$R/s" --reference "$R/adapter.sh" --grace 1)
rm "$FAKE_DIR/ss.out"
has "reference: stop without --listen still checks the port of the start" "$out" "the port of 192.0.2.5:5300 is still in use"
has "reference: that exits 1" "$out" "exit=1"
if [ -e "$R/s/side/reference.pid" ]; then pass "reference: that failure keeps the record"; else fail "reference: that failure dropped the record"; fi
out=$(runr stop reference --scratch "$R/s" --reference "$R/adapter.sh" --grace 1)
has "reference: stop without --listen stops when the port is free" "$out" "reference: stopped"
sleep 0.3

# A dig timeout is no answer for the adapter either.
touch "$FAKE_DIR/dig.timeout"
out=$(runr start reference "${rargs[@]}" --wait 1)
rm "$FAKE_DIR/dig.timeout"
printf '%s\n' "$(cat "$R/pid" 2>/dev/null)" >>"$killlist"
has "reference: a timeout text of dig is no answer" "$out" "did not answer"
rm -f "$R/s/side/reference.pid"

# A record with no listen address and no --listen: the port cannot be checked.
printf 'kind=adapter\n' >"$R/s/side/reference.pid"
out=$(runr stop reference --scratch "$R/s" --reference "$R/adapter.sh" --grace 1)
has "reference: with no address to check, stop says so" "$out" "its port is not checked"
rm -f "$R/s/side/reference.pid"
out=$(runr start nothing --scratch "$R/s")
has "start: an unknown server is refused" "$out" "start takes tadoru, reference or reference-log"
out=$(runr start tadoru --listen 192.0.2.5:5300 --upstream 192.0.2.7:5301 --lists "$samples" --binary "$tmp/stub/server")
has "start: it needs --scratch" "$out" "needs --scratch DIR"
fi

# ---- the rest ------------------------------------------------------------------------------

out=$(run nothing)
has "an unknown command is refused" "$out" "unknown command: nothing"
has "an unknown command exits 1" "$out" "exit=1"

printf '\n%s passed, %s failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
