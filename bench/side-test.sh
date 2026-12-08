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
#   bash bench/side-test.sh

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
	if printf '%s\n' "$output" | grep -qF -- "$text"; then
		pass "$name"
	else
		fail "$name: missing '$text'" "$output"
	fi
}

# The output does not hold the text.
lacks() {
	local name="$1" output="$2" text="$3"
	if printf '%s\n' "$output" | grep -qF -- "$text"; then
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

# ---- the rest ------------------------------------------------------------------------------

out=$(run nothing)
has "an unknown command is refused" "$out" "unknown command: nothing"
has "an unknown command exits 1" "$out" "exit=1"

printf '\n%s passed, %s failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
