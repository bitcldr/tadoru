#!/bin/bash
#
# A comparison of this server with a reference server, from the generator. Part one: the flags, the
# checks of both machines, the query files with their sums, `facts.md`, and the plan. It runs no
# load. The loop that runs the plan is a later part, and it calls `run_plan` where this stops.
#
#   ./tools/bench/compare.sh \
#     --server bench@192.168.1.2 --listen 192.168.1.2:5300 \
#     --generator 192.168.1.3 --machine x86 \
#     --reference /home/bench/bench-reference.sh --lists /home/bench/bench-lists \
#     --scratch /home/bench/bench-scratch --runs 3 --out ~/bench-compare
#
# `--dry-run` prints the plan and each command that a run would make, and starts nothing. The checks
# that only read this machine, the tree and the version of the binary, still run, because they are
# what refuses a run.
#
# BENCH_SSH names the program that stands in for `ssh`, which a test of the whole path uses.

set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)

SERVER=""
SERVER_REPO="$repo"
LISTEN=""
GENERATOR=""
UPSTREAM=""
MACHINE=""
REFERENCE=""
LISTS=""
SCRATCH=""
LOADS="hot mixed blocked cold"
RATES=""
RUNS=3
LENGTH=60
WARMUP=30
SETTLE=10
IDLE_WAIT=120
ONLY=""
OUT=""
DRY_RUN=0
ALLOW_DIRTY=0
BINARY="$repo/target/release/tadoru"

# The order of the servers of rule 5, before it rotates, and the loads in their order.
SERVERS=(tadoru reference reference-log)
ALL_LOADS=(hot mixed blocked cold)
# The loads that the server with its query log on takes.
LOG_LOADS=(hot mixed)
# The three lists of the fixture, and the one that blocked.txt draws from.
LIST_FILES=(hagezi-pro.txt oisd-domainswild2.txt adguard-dns.txt)
BLOCKED_LIST="hagezi-pro.txt"
# The files that both machines build with the same seed, and must hold the same bytes.
QUERY_FILES=(hot.txt mixed.txt blocked.txt cold.txt records.zone)
# The command of rule 3, as the loop of a later part builds it.
DNSPERF_FLAGS="-c 64 -T 8 -q 512 -e -O latency-histogram -O suppress=timeout"

usage() {
	cat <<'EOF'
Usage: compare.sh --server USER@HOST --listen ADDR:PORT --generator ADDR --machine NAME \
                  --reference FILE --lists DIR --scratch DIR --out DIR [options]

Required:

  --server USER@HOST   The server machine, for SSH
  --listen ADDR:PORT   Where each server answers, on the server machine
  --generator ADDR     This machine on the switch. dnsperf sends from it
  --machine NAME       The name of the server machine in the record, such as pi or x86
  --reference FILE     The adapter file, on the server machine
  --lists DIR          The full lists, on the server machine
  --scratch DIR        The state of this server, on the server machine
  --out DIR            Where the record directory goes

Options:

  --server-repo PATH   The checkout on the server machine. Default the path of this checkout
  --upstream ADDR:PORT The fixture upstream, which this script starts here. Default the generator at 5301
  --binary PATH        The release binary of this server here. Default target/release/tadoru
  --loads "a b"        Which loads. Default "hot mixed blocked cold"
  --rates "N N"        The rungs of every load. Default the ladders of --machine, for x86 and pi
  --runs N             How many runs. Default 3. Fewer than 3 prints no median
  --length N           The seconds of the measured part. Default 60
  --warmup N           The seconds of the warm-up. Default 30
  --settle N           The seconds of the settle part of a rung. Default 10
  --idle-wait N        The most seconds to wait for an idle machine. Default 120. 0 skips the check
  --only NAME          One server: tadoru, reference or reference-log
  --dry-run            Print the plan and each command, and start nothing
  --allow-dirty        Allow a tree with changes. Every block then says so
EOF
}

say() { printf '%s\n' "$*" >&2; }
die() {
	say "compare.sh: $*"
	exit 1
}

# ---- the flags -----------------------------------------------------------------------------

while [ $# -gt 0 ]; do
	case "$1" in
	--server) SERVER="${2:-}" && shift 2 ;;
	--server-repo) SERVER_REPO="${2:-}" && shift 2 ;;
	--listen) LISTEN="${2:-}" && shift 2 ;;
	--generator) GENERATOR="${2:-}" && shift 2 ;;
	--upstream) UPSTREAM="${2:-}" && shift 2 ;;
	--machine) MACHINE="${2:-}" && shift 2 ;;
	--reference) REFERENCE="${2:-}" && shift 2 ;;
	--lists) LISTS="${2:-}" && shift 2 ;;
	--scratch) SCRATCH="${2:-}" && shift 2 ;;
	--binary) BINARY="${2:-}" && shift 2 ;;
	--loads) LOADS="${2:-}" && shift 2 ;;
	--rates) RATES="${2:-}" && shift 2 ;;
	--runs) RUNS="${2:-}" && shift 2 ;;
	--length) LENGTH="${2:-}" && shift 2 ;;
	--warmup) WARMUP="${2:-}" && shift 2 ;;
	--settle) SETTLE="${2:-}" && shift 2 ;;
	--idle-wait) IDLE_WAIT="${2:-}" && shift 2 ;;
	--only) ONLY="${2:-}" && shift 2 ;;
	--out) OUT="${2:-}" && shift 2 ;;
	--dry-run) DRY_RUN=1 && shift ;;
	--allow-dirty) ALLOW_DIRTY=1 && shift ;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument: $1" ;;
	esac
done

is_number() {
	case "$1" in
	'' | *[!0-9]*) return 1 ;;
	*) return 0 ;;
	esac
}

# An address and a port, as ADDR:PORT with a port that is a number.
is_address() {
	local port="${1##*:}"
	[ "$1" != "$port" ] && [ -n "${1%:*}" ] && is_number "$port" && [ "$port" -gt 0 ] && [ "$port" -lt 65536 ]
}

validate_flags() {
	local name load rate found server
	for name in SERVER LISTEN GENERATOR MACHINE REFERENCE LISTS SCRATCH OUT; do
		[ -n "${!name}" ] || die "--$(printf '%s' "$name" | tr 'A-Z_' 'a-z-') is required. See --help"
	done
	is_address "$LISTEN" || die "--listen takes ADDR:PORT, and not '$LISTEN'"
	[ -n "$UPSTREAM" ] || UPSTREAM="$GENERATOR:5301"
	is_address "$UPSTREAM" || die "--upstream takes ADDR:PORT, and not '$UPSTREAM'"
	for name in RUNS LENGTH WARMUP SETTLE; do
		{ is_number "${!name}" && [ "${!name}" -gt 0 ]; } || die "--$(printf '%s' "$name" | tr 'A-Z_' 'a-z-') takes a whole number above 0"
	done
	is_number "$IDLE_WAIT" || die "--idle-wait takes whole seconds"
	set -f
	for load in $LOADS; do
		found=0
		for name in "${ALL_LOADS[@]}"; do [ "$name" != "$load" ] || found=1; done
		[ "$found" -eq 1 ] || die "--loads takes hot, mixed, blocked and cold, and not '$load'"
	done
	[ -n "$LOADS" ] || die "--loads names no load"
	for rate in $RATES; do
		{ is_number "$rate" && [ "$rate" -gt 0 ]; } || die "--rates takes whole numbers above 0, and not '$rate'"
	done
	set +f
	if [ -n "$ONLY" ]; then
		found=0
		for server in "${SERVERS[@]}"; do [ "$server" != "$ONLY" ] || found=1; done
		[ "$found" -eq 1 ] || die "--only takes tadoru, reference or reference-log, and not '$ONLY'"
	fi
	case "$MACHINE" in
	x86 | pi) : ;;
	*) [ -n "$RATES" ] || die "--machine $MACHINE has no ladder of its own. Pass --rates" ;;
	esac
}

# ---- the plan ------------------------------------------------------------------------------

# The rungs of one load, as the default ladders of the machine give them. `--rates` replaces all of
# them. The cold ladder of x86 stops lower, because the link of the generator carries both the query
# and the answer of the upstream for each cold query.
rates_for() {
	local load="$1"
	if [ -n "$RATES" ]; then
		echo "$RATES"
		return
	fi
	case "$MACHINE:$load" in
	x86:cold) echo "25000 50000 100000 125000 150000" ;;
	x86:*) echo "25000 50000 100000 150000 200000" ;;
	pi:*) echo "5000 10000 20000 40000 60000" ;;
	esac
}

# The servers of run N, in the order of rule 5: the list turned left by one place for each run, so
# each server comes first once in three runs. `--only` keeps one of them.
servers_of_run() {
	local run="$1" offset i server
	offset=$(((run - 1) % ${#SERVERS[@]}))
	for ((i = 0; i < ${#SERVERS[@]}; i++)); do
		server=${SERVERS[$(((offset + i) % ${#SERVERS[@]}))]}
		if [ -z "$ONLY" ] || [ "$ONLY" = "$server" ]; then
			echo "$server"
		fi
	done
}

# The loads of one server, in the fixed order hot, mixed, blocked, cold. The server with its query log on takes two.
loads_of() {
	local server="$1" load wanted
	set -f
	for load in "${ALL_LOADS[@]}"; do
		for wanted in $LOADS; do
			[ "$wanted" = "$load" ] || continue
			if [ "$server" = "reference-log" ]; then
				case " ${LOG_LOADS[*]} " in
				*" $load "*) echo "$load" ;;
				esac
			else
				echo "$load"
			fi
		done
	done
	set +f
}

# The plan, one step in a line: `plan preflight SERVER STEP` before run 1, and `plan RUN SERVER LOAD
# STEP [RATE]` for each load. Each load starts with the idle check and a fresh start, and ends with
# the stop, so no two servers run at once. A test reads these lines, and the loop of a later part
# runs them.
print_plan() {
	local run server load rate
	for server in tadoru reference; do
		if [ -z "$ONLY" ] || [ "$ONLY" = "$server" ]; then
			printf 'plan preflight %s idle\n' "$server"
			printf 'plan preflight %s start\n' "$server"
			printf 'plan preflight %s stop\n' "$server"
		fi
	done
	for ((run = 1; run <= RUNS; run++)); do
		for server in $(servers_of_run "$run"); do
			for load in $(loads_of "$server"); do
				printf 'plan %s %s %s idle\n' "$run" "$server" "$load"
				printf 'plan %s %s %s start\n' "$run" "$server" "$load"
				printf 'plan %s %s %s prefill\n' "$run" "$server" "$load"
				printf 'plan %s %s %s warmup\n' "$run" "$server" "$load"
				for rate in $(rates_for "$load"); do
					printf 'plan %s %s %s rung %s\n' "$run" "$server" "$load" "$rate"
				done
				printf 'plan %s %s %s stop\n' "$run" "$server" "$load"
			done
		done
	done
}

# ---- the commands, here and there ---------------------------------------------------------

DAY=$(date +%F)
RECORD=""

# Quotes each argument for the shell of the other machine.
quoted() {
	local arg out=""
	for arg in "$@"; do
		out="$out$(printf '%q' "$arg") "
	done
	printf '%s' "${out% }"
}

SSH_COMMAND=()
SSH_CONTROL=""

# One command on the server machine, over the connection that stays open. In a dry run it is printed.
# A program named by BENCH_SSH is given the host and one string, as ssh gives them, and no option.
remote() {
	local command
	command=$(quoted "$@")
	if [ "$DRY_RUN" -eq 1 ]; then
		printf 'would run on %s: %s\n' "$SERVER" "$command"
		return 0
	fi
	"${SSH_COMMAND[@]}" "$SERVER" "$command"
}

# Reads from the server machine where it can, and says "not read" in a dry run.
remote_read() {
	if [ "$DRY_RUN" -eq 1 ]; then
		printf 'would run on %s: %s\n' "$SERVER" "$(quoted "$@")" >&2
		return 0
	fi
	remote "$@"
}

sha256_here() {
	if command -v sha256sum >/dev/null; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# The same sum, on the server machine.
sha256_there() {
	# The single quotes are meant: the shell on the server machine expands "$1".
	# shellcheck disable=SC2016
	remote sh -c 'if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi' sh "$1" |
		awk '{print $1}'
}

# ---- step 1: the tools here ----------------------------------------------------------------

check_tools() {
	local tool missing=""
	say "step 1: the tools here"
	if [ "$DRY_RUN" -eq 1 ]; then
		printf 'would check the tools: dnsperf dig curl ssh python3 git, and %s\n' "$BINARY"
		return 0
	fi
	for tool in dnsperf dig curl python3 git; do
		command -v "$tool" >/dev/null || missing="$missing $tool"
	done
	if [ -z "${BENCH_SSH:-}" ]; then
		command -v ssh >/dev/null || missing="$missing ssh"
	fi
	command -v sha256sum >/dev/null || command -v shasum >/dev/null || missing="$missing sha256sum"
	[ -z "$missing" ] || die "these tools are not here:$missing"
	[ -x "$BINARY" ] || die "$BINARY is not there. Build the release first, or pass --binary"
}

# ---- step 2: the connection ----------------------------------------------------------------

open_connection() {
	say "step 2: one SSH connection to $SERVER, kept open"
	if [ "$DRY_RUN" -eq 1 ]; then
		printf 'would open one connection to %s with ControlMaster and BatchMode=yes\n' "$SERVER"
		return 0
	fi
	if [ -n "${BENCH_SSH:-}" ]; then
		# shellcheck disable=SC2206
		SSH_COMMAND=(${BENCH_SSH})
	else
		SSH_CONTROL=$(mktemp -d "${TMPDIR:-/tmp}/compare-ssh.XXXXXX")
		SSH_COMMAND=(ssh -o BatchMode=yes -o ControlMaster=auto -o ControlPersist=yes
			-o "ControlPath=$SSH_CONTROL/%C")
		trap close_connection EXIT
	fi
	remote true || die "cannot reach $SERVER over SSH with a key and no password"
}

close_connection() {
	if [ -n "$SSH_CONTROL" ]; then
		"${SSH_COMMAND[@]}" -O exit "$SERVER" >/dev/null 2>&1 || true
		rm -rf "$SSH_CONTROL"
	fi
}

# ---- step 3: the checks of both sides ------------------------------------------------------

# The commit that `tadoru --version` names in its brackets, and whether it is the head of the tree.
version_commit() {
	local line
	line=$("$1" --version 2>&1 | head -n 1) || true
	printf '%s\n' "$line" | sed -n 's/.*(\([0-9a-fA-F]\{7,40\}\)).*/\1/p'
}

# `commit` is the start of `head`, or the other way round: the build names a short hash.
same_commit() {
	case "$2" in
	"$1"*) return 0 ;;
	esac
	case "$1" in
	"$2"*) return 0 ;;
	esac
	return 1
}

# The checks that read only this machine. A dry run makes them too, because they are what refuses a
# run.
check_here() {
	local head full dirty named
	say "step 3: the tree and the binary here"
	git -C "$repo" rev-parse --git-dir >/dev/null 2>&1 || die "$repo is not a git checkout"
	head=$(git -C "$repo" rev-parse --short HEAD)
	full=$(git -C "$repo" rev-parse HEAD)
	dirty=$(git -C "$repo" status --porcelain)
	if [ -n "$dirty" ]; then
		[ "$ALLOW_DIRTY" -eq 1 ] || die "the tree here has changes. Commit them, or pass --allow-dirty, and every block then says so"
		say "note: the tree here has changes, and every block will say so"
	fi
	HEAD_SHORT="$head"
	HEAD_FULL="$full"
	TREE_STATE="clean"
	[ -z "$dirty" ] || TREE_STATE="with changes"
	if [ -x "$BINARY" ]; then
		named=$(version_commit "$BINARY")
		[ -n "$named" ] || die "tadoru --version of $BINARY names no commit, so it is not the build of this tree"
		same_commit "$named" "$full" || die "tadoru --version here names $named, and the head of the tree is $head. Build the release again"
	elif [ "$DRY_RUN" -eq 0 ]; then
		die "$BINARY is not there"
	else
		say "note: $BINARY is not there, and a real run would stop here"
	fi
	if [ "$DRY_RUN" -eq 0 ] && command -v ss >/dev/null; then
		! ss -H -lun 2>/dev/null | awk -v p="${UPSTREAM##*:}" '{n = split($4, a, ":"); if (a[n] == p) f = 1} END {exit !f}' ||
			die "the port of $UPSTREAM is in use here. The fixture upstream needs it"
	fi
}

# The checks on the server machine, over the connection.
check_there() {
	local there_head there_dirty there_version file where tool
	say "step 3: the server side"
	if [ "$DRY_RUN" -eq 1 ]; then
		remote git -C "$SERVER_REPO" rev-parse --short HEAD
		remote git -C "$SERVER_REPO" status --porcelain
		remote "$SERVER_REPO/target/release/tadoru" --version
		remote test -f "$SERVER_REPO/tools/bench/side.sh"
		remote bash "$SERVER_REPO/tools/bench/side.sh" check-adapter --reference "$REFERENCE"
		for file in "${LIST_FILES[@]}"; do remote test -r "$LISTS/$file"; done
		remote df -T -- "$SCRATCH"
		remote ss -H -lun
		return 0
	fi
	there_head=$(remote git -C "$SERVER_REPO" rev-parse --short HEAD) || die "$SERVER_REPO is not a git checkout on $SERVER"
	same_commit "$there_head" "$HEAD_SHORT" || die "the commit there is $there_head, and here it is $HEAD_SHORT"
	there_dirty=$(remote git -C "$SERVER_REPO" status --porcelain) || true
	if [ -n "$there_dirty" ]; then
		[ "$ALLOW_DIRTY" -eq 1 ] || die "the tree on $SERVER has changes. Commit them, or pass --allow-dirty"
		TREE_STATE="with changes (here or there)"
	fi
	remote test -x "$SERVER_REPO/target/release/tadoru" || die "no release binary at $SERVER_REPO/target/release/tadoru on $SERVER"
	there_version=$(remote "$SERVER_REPO/target/release/tadoru" --version 2>&1 | head -n 1) || true
	where=$(printf '%s\n' "$there_version" | sed -n 's/.*(\([0-9a-fA-F]\{7,40\}\)).*/\1/p')
	[ -n "$where" ] || die "tadoru --version on $SERVER names no commit"
	same_commit "$where" "$HEAD_FULL" || die "tadoru --version on $SERVER names $where, and the head is $HEAD_SHORT. Build the release there"
	remote test -f "$SERVER_REPO/tools/bench/side.sh" || die "$SERVER_REPO/tools/bench/side.sh is not on $SERVER"
	remote bash "$SERVER_REPO/tools/bench/side.sh" check-adapter --reference "$REFERENCE" >&2 ||
		die "the adapter file $REFERENCE on $SERVER is refused"
	for file in "${LIST_FILES[@]}"; do
		remote test -r "$LISTS/$file" || die "$LISTS/$file is not readable on $SERVER"
	done
	remote test -d "$SCRATCH" || die "the scratch directory $SCRATCH is not on $SERVER"
	tool=$(remote df -T -- "$SCRATCH" | awk 'NR == 2 {print $2}') || true
	[ -n "$tool" ] || die "the file system of $SCRATCH cannot be read on $SERVER"
	if remote ss -H -lun | awk -v p="${LISTEN##*:}" '{n = split($4, a, ":"); if (a[n] == p) f = 1} END {exit !f}'; then
		die "the port of $LISTEN is in use on $SERVER, so a server runs there"
	fi
}

# ---- step 4: the query files ---------------------------------------------------------------

# The files that both sides build. The list that blocked.txt draws from is copied off the server
# machine and checked against its sum there, so both sides draw from the same bytes. The seed is
# fixed, so the same program gives the same files, and the sums prove it.
build_query_files() {
	local dir="$1" list="$2" file here_sum there_sum
	say "step 4: the query files, built here and there from one list"
	if [ "$DRY_RUN" -eq 1 ]; then
		printf 'would copy %s from %s, and check its sum there\n' "$BLOCKED_LIST" "$SERVER"
		printf 'would run: python3 %s/queries.py --out %s --blocklist %s\n' "$here" "$dir" "$list"
		remote python3 "$SERVER_REPO/tools/bench/queries.py" --out "$SCRATCH/files" --blocklist "$LISTS/$BLOCKED_LIST"
		for file in "${QUERY_FILES[@]}"; do
			printf 'would compare the sha256 of %s here and there\n' "$file"
		done
		return 0
	fi
	mkdir -p "$dir"
	remote cat "$LISTS/$BLOCKED_LIST" >"$list"
	here_sum=$(sha256_here "$list")
	there_sum=$(sha256_there "$LISTS/$BLOCKED_LIST")
	[ "$here_sum" = "$there_sum" ] || die "$BLOCKED_LIST copied from $SERVER has sum $here_sum, and there it is $there_sum"
	python3 "$here/queries.py" --out "$dir" --blocklist "$list" --self-test >"$dir/queries.log" 2>&1 ||
		die "queries.py failed here, see $dir/queries.log"
	remote mkdir -p "$SCRATCH/files"
	remote python3 "$SERVER_REPO/tools/bench/queries.py" --out "$SCRATCH/files" --blocklist "$LISTS/$BLOCKED_LIST" >/dev/null ||
		die "queries.py failed on $SERVER"
	: >"$dir/sums.txt"
	for file in "${QUERY_FILES[@]}"; do
		here_sum=$(sha256_here "$dir/$file")
		there_sum=$(sha256_there "$SCRATCH/files/$file")
		[ "$here_sum" = "$there_sum" ] || die "$file is not the same on both machines (here $here_sum, there $there_sum)"
		printf '%s  %s\n' "$here_sum" "$file" >>"$dir/sums.txt"
	done
	LIST_SUM=$(sha256_here "$list")
}

# ---- step 5: facts.md ----------------------------------------------------------------------

# The network interface that carries an address, from the routing table of that machine.
iface_of() {
	printf '%s\n' "$1" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1
}

# The facts of the record that are known before the loop. A later part adds the settings of the
# adapter and the rule counts after the pre-flight. The reference server is named "reference" and no
# other word.
write_facts() {
	local file="$1" dir="$2" dev_here dev_there version name
	say "step 5: facts.md"
	if [ "$DRY_RUN" -eq 1 ]; then
		printf 'would run: bash %s/side.sh facts, here and on %s, and write %s\n' "$here" "$SERVER" "$file"
		remote bash "$SERVER_REPO/tools/bench/side.sh" facts --state "$SCRATCH" --binary "$SERVER_REPO/target/release/tadoru" --reference "$REFERENCE"
		return 0
	fi
	dev_here=$(iface_of "$(ip -o route get "${SERVER#*@}" 2>/dev/null || true)")
	dev_there=$(iface_of "$(remote ip -o route get "$GENERATOR" 2>/dev/null || true)")
	{
		echo "# Facts of the comparison"
		echo
		echo "Date: $DAY. Machine: $MACHINE. Tree: $TREE_STATE. Commit: \`$HEAD_SHORT\`."
		echo
		echo "## The run"
		echo
		echo "- Servers: tadoru, reference, reference-log. Runs: $RUNS. Loads: $LOADS."
		echo "- Rungs: ${RATES:-the default ladders of $MACHINE}. Warm-up $WARMUP s, settle $SETTLE s, window $LENGTH s."
		echo "- The command of each window: \`dnsperf -s HOST -p PORT -d FILE -a $GENERATOR $DNSPERF_FLAGS -Q RATE -l SECONDS\`."
		echo "- The server answers at $LISTEN. The fixture upstream is at $UPSTREAM, on the generator."
		echo "- Idle check: $([ "$IDLE_WAIT" -eq 0 ] && echo "skipped (--idle-wait 0)" || echo "up to $IDLE_WAIT s")."
		echo
		echo "## The generator ($(hostname))"
		echo
		echo '```'
		bash "$here/side.sh" facts ${dev_here:+--net "$dev_here"} --state "$dir" --binary "$BINARY"
		echo '```'
		echo
		echo "## The server machine ($MACHINE)"
		echo
		echo '```'
		remote bash "$SERVER_REPO/tools/bench/side.sh" facts ${dev_there:+--net "$dev_there"} --state "$SCRATCH" \
			--binary "$SERVER_REPO/target/release/tadoru" --reference "$REFERENCE"
		echo '```'
		echo
		echo "## The tools"
		echo
		version=$(dnsperf -V 2>&1 | head -n 1 || true)
		echo "- dnsperf: ${version:-not readable}"
		version=$(docker --version 2>/dev/null || true)
		echo "- docker: ${version:-not installed here}"
		echo
		echo "## The lists, and the query files"
		echo
		echo "- \`$BLOCKED_LIST\` as copied for blocked.txt, sha256 $LIST_SUM"
		for name in "${LIST_FILES[@]}"; do
			echo "- \`$name\` on the server machine: sha256 $(sha256_there "$LISTS/$name"), modified $(remote date -r "$LISTS/$name" +%F 2>/dev/null || echo unknown)"
		done
		echo "- Sums of the query files, equal on both machines:"
		echo
		echo '```'
		cat "$dir/sums.txt"
		echo '```'
	} >"$file"
}

# ---- the loop: a later part ----------------------------------------------------------------

# The place where the loop of a later part takes over: the upstream, the pre-flight, and then the
# steps of the plan. This part stops here and says so.
run_plan() {
	say "the plan is above. This version runs no load: nothing was started, and the record holds facts.md and the query files"
}

# ---- main ----------------------------------------------------------------------------------

validate_flags
HEAD_SHORT="" HEAD_FULL="" TREE_STATE="" LIST_SUM=""
RECORD="$OUT/bench-compare-$DAY-$MACHINE"

check_tools
open_connection
check_here
check_there

if [ "$DRY_RUN" -eq 0 ]; then
	mkdir -p "$RECORD/files" "$RECORD/blocks" "$RECORD/raw" "$RECORD/samples"
fi
build_query_files "$RECORD/files" "$RECORD/files/$BLOCKED_LIST"
write_facts "$RECORD/facts.md" "$RECORD"
print_plan
run_plan
