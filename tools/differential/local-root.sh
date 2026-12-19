# shellcheck shell=bash
# The --local-root run of run.sh: BIND serves a signed scratch root, and the replies of a local copy
# of the same root must agree with it. Then this server takes the root from BIND as its local root,
# BIND stops, and the copy expires. run.sh reads this file and bind-primary.sh, whose helpers it
# uses, and calls local_root once the options are known. It needs the variables of run.sh: here,
# BINARY, REPLIES, REPLIES_PID, OURS, THEIRS, IMAGE, CONTAINER, ROOT_CONTAINERS, ROOT_NETWORK,
# SCRATCH and PID.
# tools/differential/README.md says what each step checks.
#
# The reply tool makes the root: one key of `test-signing` signs it, its ZONEMD is of SIMPLE and
# SHA-384, and its SOA has a refresh of 60, a retry of 10 and an expire of 70, with an SOA set of
# 7,200 seconds and a MINIMUM of 3,600. It writes the zone for BIND and the trust anchor file of a
# state root, then answers on 127.0.0.1:OURS from the index that the walk reads.

# The serial of the scratch root.
ROOT_SERIAL=2026121801
# The questions that both answer.
ROOT_QUESTIONS="$here/local-root/questions.txt"

# The named.conf of BIND as the authority of the scratch root, on loopback alone, in the network
# of the host. It lets 127.0.0.1 transfer the root, which the local root of this server does.
write_root_conf() {
	{
		echo 'options {'
		echo '    directory "/var/cache/bind";'
		echo "    listen-on port $THEIRS { 127.0.0.1; };"
		echo '    listen-on-v6 { none; };'
		echo '    query-source address 127.0.0.1;'
		echo '    transfer-source 127.0.0.1;'
		echo '    notify-source 127.0.0.1;'
		echo '    recursion no;'
		echo '    minimal-responses no-auth;'
		echo '    dnssec-validation no;'
		echo '    session-keyfile none;'
		echo '    allow-query { any; };'
		echo '    allow-transfer { 127.0.0.1; };'
		echo '    notify no;'
		echo '};'
		echo 'controls { };'
		echo 'zone "." { type primary; file "/zones/root.zone"; };'
	} >"$1"
	chmod 644 "$1"
}

# Whether the reply tool printed its line `ready`.
replies_ready() { grep -qx ready "$SCRATCH/replies.log" 2>/dev/null; }

local_root() {
	local build compared
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	[ -x "$REPLIES" ] ||
		die "$REPLIES is not there. Run cargo build -p tadoru --example local_root_replies first"
	[ -r "$ROOT_QUESTIONS" ] || die "$ROOT_QUESTIONS is not there"
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

	# The fixture, and the replies of its copy on loopback.
	mkdir -p "$SCRATCH/root"
	"$REPLIES" --dir "$SCRATCH/root" --listen "127.0.0.1:$OURS" --serial "$ROOT_SERIAL" \
		>"$SCRATCH/replies.log" 2>&1 &
	REPLIES_PID=$!
	wait_for 30 replies_ready || { cat "$SCRATCH/replies.log" >&2; die "the reply tool did not start"; }
	chmod -R a+rX "$SCRATCH/root"

	# The signatures and the NSEC chain of the root, as a tool of BIND reads them, before BIND
	# serves it. The container has no network. One key with the SEP bit signs every set, as a key
	# of `test-signing` does, so `-z` lets that key stand for both roles: without it,
	# dnssec-verify asks for a zone signing key apart from the key signing key.
	docker run --rm --network none -v "$SCRATCH/root:/zones:ro" --entrypoint dnssec-verify \
		"$IMAGE" -z -o . /zones/root.zone >"$SCRATCH/verify.log" 2>&1 ||
		{ cat "$SCRATCH/verify.log" >&2; die "dnssec-verify refuses the scratch root"; }
	echo "dnssec-verify: $(grep -E 'signed|verified' "$SCRATCH/verify.log" | tr '\n' ' ')"

	write_root_conf "$SCRATCH/named-root.conf"
	start_bind "$CONTAINER" "$SCRATCH/named-root.conf" -v "$SCRATCH/root:/zones:ro"
	wait_for "$WAIT" holds "$THEIRS" . || fail "BIND did not serve the scratch root"
	[ "$(serial_of "$THEIRS" .)" = "$ROOT_SERIAL" ] || fail "BIND serves the root at serial '$(serial_of "$THEIRS" .)'"
	docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who BIND --expect "$THEIRS" ||
		fail "BIND listens beyond loopback, or not on 127.0.0.1:$THEIRS"
	sh -c "$snapshot" sh "$REPLIES_PID" |
		python3 "$here/sockets.py" --who "the reply tool" --expect "$OURS" ||
		fail "the reply tool listens beyond loopback, or not on 127.0.0.1:$OURS"

	echo "BIND: $(docker exec "$CONTAINER" named -v)"
	echo
	compared=0
	python3 "$here/compare.py" --local-root --origin . --ours "127.0.0.1:$OURS" \
		--theirs "127.0.0.1:$THEIRS" --questions "$ROOT_QUESTIONS" || compared=$?
	echo
	kill "$REPLIES_PID" 2>/dev/null || true
	wait "$REPLIES_PID" 2>/dev/null || true
	REPLIES_PID=""
	[ "$compared" -eq 0 ] || fail "the replies of the copy and of BIND differ"
	local_root_expiry
}

# The fake root servers: the two root servers of the scratch root, at the addresses of its glue, on
# a Docker network of their own. The walk of this server reaches a root server only at an address
# that is not loopback, on port 53, so they cannot listen on loopback. No port is published, and the
# network is internal, so it has no route out: only this host and the network reach them.
FAKE_ROOTS=(192.0.2.1 192.0.2.2)
ROOT_SUBNET=192.0.2.0/24
ROOT_GATEWAY=192.0.2.254
# Where this server gives its metrics, on loopback.
METRICS_PORT=5303
# The counter of the queries that the walk sends to a name server below the root.
BELOW_ROOT=dns_below_root_queries_total
# The most seconds from the stop of BIND to the expiry of the copy: the expire of 70 seconds after
# the last check, which comes each minute, and the slack of a retry.
EXPIRY_BOUND=120

# The named.conf of a fake root server: the scratch root as a primary, with every query in its log.
# It answers on port 53 of its address in its own network, and sends no NOTIFY.
write_fake_conf() {
	{
		echo 'options {'
		echo '    directory "/var/cache/bind";'
		echo '    listen-on port 53 { any; };'
		echo '    listen-on-v6 { none; };'
		echo '    recursion no;'
		echo '    notify no;'
		echo '    minimal-responses no-auth;'
		echo '    dnssec-validation no;'
		echo '    session-keyfile none;'
		echo '    allow-query { any; };'
		echo '    querylog yes;'
		echo '};'
		echo 'controls { };'
		echo 'zone "." { type primary; file "/zones/root.zone"; };'
	} >"$1"
	chmod 644 "$1"
}

# The networks of Docker whose subnet overlaps the subnet of the fake root servers, one a line.
overlapping_networks() {
	local id
	for id in $(docker network ls -q); do
		docker network inspect -f '{{.Name}}{{range .IPAM.Config}} {{.Subnet}}{{end}}' "$id" || true
	done | python3 -I -c '
import ipaddress, sys
ours = ipaddress.ip_network(sys.argv[1])
for line in sys.stdin:
    name, *subnets = line.split()
    for subnet in subnets:
        try:
            other = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            continue
        if other.version == ours.version and other.overlaps(ours):
            print(f"{name} ({subnet})")
' "$ROOT_SUBNET"
}

# The count of the `query:` lines in the log of a container, which `querylog yes` writes, one per
# query. No other line counts.
queries_of() {
	local text
	text=$(docker logs "$1" 2>&1) || { echo -1; return; }
	grep -c ' query: ' <<<"$text" || true
}
queries_are() { [ "$(queries_of "$1")" = "$2" ]; }

# Whether the server at ADDRESS on port 53 answers the SOA of the root with AA set.
root_answers() {
	local printed
	printed=$(dig +norec +time=1 +tries=1 @"$1" . SOA 2>/dev/null) || return 1
	grep -q 'status: NOERROR' <<<"$printed" && grep -Eq '^;; flags:[a-z ]* aa[ ;]' <<<"$printed"
}

# The sum of a counter of this server over its labels, from its metrics on loopback.
metric_sum() {
	curl -s --max-time 5 "http://127.0.0.1:$METRICS_PORT/metrics" |
		awk -v name="$1" '$1 == name || index($1, name "{") == 1 { sum += $NF } END { print sum + 0 }'
}

# The code and the flags of the answer of this server to NAME TYPE, asked with RD and AD, as
# `CODE flag flag`.
ask_ours() {
	local printed
	printed=$(dig +rec +adflag +time=5 +tries=1 @127.0.0.1 -p "$OURS" "$1" "$2" 2>/dev/null) || true
	printf '%s %s\n' "$(sed -n 's/^.*status: \([A-Z]*\),.*$/\1/p' <<<"$printed")" \
		"$(sed -n 's/^;; flags: \([a-z ]*\);.*$/\1/p' <<<"$printed")"
}
# Whether the answer of this server to NAME TYPE has the code CODE and the AD bit.
secure_answer() {
	local got
	got=$(ask_ours "$1" "$2")
	[ "${got%% *}" = "$3" ] && grep -qw ad <<<"${got#* }"
}

# The fields of the local root in the row of the zone `root`.
in_use_is() { [ "$(row_field root local_root.in_use)" = "$1" ]; }
expired() { in_use_is False && [ "$(row_field root local_root.reason)" = expired ]; }
in_force_at() { in_use_is True && [ "$(row_field root local_root.serial)" = "$1" ]; }

# The fake root servers on their network, and the check that this host reaches each of them.
start_fake_roots() {
	local over at
	over=$(overlapping_networks)
	[ -z "$over" ] ||
		fail "a Docker network already holds addresses of $ROOT_SUBNET, which the fake root servers need: $over. Remove it, then run again"
	ROOT_NETWORK="tadoru-differential-root-$$"
	docker network create --internal --subnet "$ROOT_SUBNET" --gateway "$ROOT_GATEWAY" \
		"$ROOT_NETWORK" >/dev/null || fail "the network $ROOT_NETWORK of the fake root servers did not start"
	write_fake_conf "$SCRATCH/named-fake.conf"
	for at in "${!FAKE_ROOTS[@]}"; do
		docker run -d --name "${ROOT_CONTAINERS[$at]}" --network "$ROOT_NETWORK" \
			--ip "${FAKE_ROOTS[$at]}" -v "$SCRATCH/named-fake.conf:/etc/bind/named.conf:ro" \
			-v "$SCRATCH/root:/zones:ro" "$IMAGE" -4 >/dev/null ||
			fail "the fake root server at ${FAKE_ROOTS[$at]} did not start"
		[ -z "$(docker port "${ROOT_CONTAINERS[$at]}")" ] ||
			fail "the fake root server at ${FAKE_ROOTS[$at]} publishes a port"
	done
	for at in "${!FAKE_ROOTS[@]}"; do
		wait_for "$WAIT" root_answers "${FAKE_ROOTS[$at]}" ||
			fail "this host gets no answer from the fake root server at ${FAKE_ROOTS[$at]} on the internal Docker network $ROOT_NETWORK, so the walk could not reach it either"
	done
	echo "the fake root servers answer at ${FAKE_ROOTS[*]}, on the internal network $ROOT_NETWORK, with no port published"
}

# This server, with the scratch root as its local root from BIND, the fake root servers as its
# hints, the key of the scratch root as its one trust anchor, and the least timers of [zones]. The
# walk asks over IPv4 alone, so no query of the control of step 2 goes to the IPv6 glue of ns.com.
start_with_local_root() {
	mkdir -p "$SCRATCH/config/zones/root" "$SCRATCH/state" "$SCRATCH/run"
	printf 'listen = ["127.0.0.1:%s"]\nallow_recursion = ["127.0.0.0/8", "::1/128"]\nmetrics_listen = "127.0.0.1:%s"\nclock_grace_minutes = 0\n' \
		"$OURS" "$METRICS_PORT" >"$SCRATCH/config/node.toml"
	{
		echo 'resolution = "recurse"'
		echo "root_hints = [\"${FAKE_ROOTS[0]}\", \"${FAKE_ROOTS[1]}\"]"
		echo 'qname_minimization = "off"'
		echo 'ipv6 = "disabled"'
		echo
		echo '[zones]'
		echo 'min_refresh = 60'
		echo 'min_retry = 10'
	} >"$SCRATCH/config/server.toml"
	printf 'name = "."\nkind = "local_root"\nprimaries = ["127.0.0.1:%s"]\n' "$THEIRS" \
		>"$SCRATCH/config/zones/root/zone.toml"
	cp "$SCRATCH/root/trust-anchors.toml" "$SCRATCH/state/trust-anchors.toml"
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!
}

# Whether no try of the copy runs, and the next starts QUIET seconds from now or later.
quiet_for() {
	local next
	[ "$(row_field root secondary.running)" = False ] || return 1
	next=$(row_field root secondary.next_check_at)
	[ -n "$next" ] && [ "$next" -ge $(($(date +%s) + $1)) ]
}

# Step 2: the walk answers from the copy, and asks no root server. The run first shows that the
# count can move: one query of its own to the first fake root server raises its count by one. Then
# it waits until no try of the copy runs and the next is QUIET_WINDOW seconds away at least, so the
# window holds the questions of the walk alone, and the row shows after the questions that no try
# ended in it. In that window this server answers a TLD that does not exist and the DS set of
# `com`, each with AD, once: a second pass would come from the cache.
# Both counts of the fake root servers stay as they are, and so do dns_upstream_queries_total and
# dns_local_root_fallbacks_total, which counts each question of the root that the walk sends to
# the root servers. dns_local_root_answers_total rises by one reply of the copy at least for each
# question. The counter of the queries below the root stays too, so the copy answered with no
# query at all. A query counts when its exchange ends, at the latest a timeout of 2 seconds after
# it left. So the window starts only once that counter held still for STILL seconds, and the quiet
# check of the copy comes after that wait, so the window keeps its QUIET_WINDOW seconds. The last
# check of the counter in the window waits STILL seconds too, so a late count of a query that the
# answer did not wait for is seen.
# Then the control of that counter: www.net. A takes the referral to net from the copy, and the
# walk asks ns.net at 192.0.2.20, where no server answers on the internal network. That query
# leaves and gets no reply, so the counter must rise. So a wrong name of the counter in this script
# fails the run rather than reads as 0 before and after the window. The control comes after the
# window, so its walk, which goes on to its deadline, adds nothing to the window.
QUIET_WINDOW=15
STILL=3

# Whether the counter of the queries below the root holds still for STILL seconds.
below_root_still() {
	local before
	before=$(metric_sum "$BELOW_ROOT")
	sleep "$STILL"
	[ "$(metric_sum "$BELOW_ROOT")" = "$before" ]
}
# Whether the counter held still, and then no try of the copy runs and the next is QUIET_WINDOW
# seconds away at least.
window_ready() { below_root_still && quiet_for "$QUIET_WINDOW"; }
# Whether the counter of the queries below the root is above COUNT.
below_root_above() { [ "$(metric_sum "$BELOW_ROOT")" -gt "$1" ]; }
step_in_force() {
	local before first second upstream fallbacks read tried below
	before=$(queries_of "${ROOT_CONTAINERS[0]}")
	root_answers "${FAKE_ROOTS[0]}" || fail "the fake root server at ${FAKE_ROOTS[0]} does not answer the control"
	wait_for 5 queries_are "${ROOT_CONTAINERS[0]}" $((before + 1)) ||
		fail "the count of the fake root server at ${FAKE_ROOTS[0]} went from $before to $(queries_of "${ROOT_CONTAINERS[0]}") for one query, so it cannot show a query of the walk"
	echo "the control: one query to ${FAKE_ROOTS[0]} moved its count from $before to $((before + 1))"
	# The refresh of the copy is 60 seconds, so a window of QUIET_WINDOW comes within a minute.
	wait_for 75 window_ready ||
		fail "no window of $QUIET_WINDOW seconds with no try of the copy, after $BELOW_ROOT held still for $STILL seconds, came within 75 seconds: running '$(row_field root secondary.running)', next_check_at '$(row_field root secondary.next_check_at)', $BELOW_ROOT $(metric_sum "$BELOW_ROOT")"
	tried=$(row_field root secondary.last_try.at)
	below=$(metric_sum "$BELOW_ROOT")
	first=$(queries_of "${ROOT_CONTAINERS[0]}")
	second=$(queries_of "${ROOT_CONTAINERS[1]}")
	upstream=$(metric_sum dns_upstream_queries_total)
	fallbacks=$(metric_sum dns_local_root_fallbacks_total)
	read=$(metric_sum dns_local_root_answers_total)
	secure_answer no-such-tld. A NXDOMAIN ||
		fail "this server answered no-such-tld. A with '$(ask_ours no-such-tld. A)', not NXDOMAIN with AD, from its copy"
	secure_answer com. DS NOERROR ||
		fail "this server answered com. DS with '$(ask_ours com. DS)', not NOERROR with AD, from its copy"
	[ "$(queries_of "${ROOT_CONTAINERS[0]}")" = "$first" ] && [ "$(queries_of "${ROOT_CONTAINERS[1]}")" = "$second" ] ||
		fail "the walk asked a fake root server while the copy is in force: the counts went from $first and $second to $(queries_of "${ROOT_CONTAINERS[0]}") and $(queries_of "${ROOT_CONTAINERS[1]}")"
	[ "$(metric_sum dns_local_root_fallbacks_total)" = "$fallbacks" ] ||
		fail "dns_local_root_fallbacks_total went from $fallbacks to $(metric_sum dns_local_root_fallbacks_total) while the copy is in force"
	[ "$(metric_sum dns_upstream_queries_total)" = "$upstream" ] ||
		fail "dns_upstream_queries_total went from $upstream to $(metric_sum dns_upstream_queries_total) while the copy is in force"
	# A query of the walk counts when its exchange ends, so a late count is seen after STILL seconds.
	sleep "$STILL"
	[ "$(metric_sum "$BELOW_ROOT")" = "$below" ] ||
		fail "$BELOW_ROOT went from $below to $(metric_sum "$BELOW_ROOT") while the copy is in force, so the walk sent a query for a zone below the root"
	[ "$(metric_sum dns_local_root_answers_total)" -ge $((read + 2)) ] ||
		fail "dns_local_root_answers_total went from $read to $(metric_sum dns_local_root_answers_total) for two questions, so the walk did not read the copy for each"
	quiet_for 0 && [ "$(row_field root secondary.last_try.at)" = "$tried" ] ||
		fail "a try of the copy ran in the window of step 2, so the window does not hold the questions of the walk alone"
	echo "this server: NXDOMAIN and the DS set of com with AD from the copy, which answered $(($(metric_sum dns_local_root_answers_total) - read)) replies, with no query at all: none to the root servers, none below the root and none to a forwarder, and no try of the copy in the window"
	# The control of the counter of the queries below the root. The answer does not matter.
	ask_ours www.net. A >/dev/null
	wait_for 10 below_root_above "$below" ||
		fail "$BELOW_ROOT stayed at $below after a question that the walk sends to ns.net at 192.0.2.20, so the run cannot show a query below the root"
	echo "the control: www.net. A moved $BELOW_ROOT from $below to $(metric_sum "$BELOW_ROOT")"
}

# Steps 3 and 4: BIND stops, the copy expires, and after a flush the walk asks the fake root servers.
step_expiry() {
	local stopped took first second expired_fallbacks
	docker stop -t 2 "$CONTAINER" >/dev/null || fail "BIND did not stop"
	stopped=$(date +%s)
	wait_for "$EXPIRY_BOUND" expired ||
		fail "the copy is not expired $EXPIRY_BOUND seconds after BIND stopped: in_use '$(row_field root local_root.in_use)', reason '$(row_field root local_root.reason)'"
	took=$(($(date +%s) - stopped))
	echo "this server: BIND stopped, and the copy expired $took seconds later"
	curl -s --max-time 10 --unix-socket "$SCRATCH/run/api.sock" -X POST \
		-H 'content-type: application/json' -d '{"all": true}' \
		http://localhost/api/cache/flush >"$SCRATCH/flush.json" ||
		fail "the flush of the cache did not answer"
	grep -q '{' "$SCRATCH/flush.json" || fail "the flush of the cache answered '$(cat "$SCRATCH/flush.json")'"
	first=$(queries_of "${ROOT_CONTAINERS[0]}")
	second=$(queries_of "${ROOT_CONTAINERS[1]}")
	expired_fallbacks=$(metric_sum 'dns_local_root_fallbacks_total{reason="expired"}')
	secure_answer no-such-tld-2. A NXDOMAIN ||
		fail "with the copy expired, this server answered no-such-tld-2. A with '$(ask_ours no-such-tld-2. A)', not NXDOMAIN with AD"
	[ "$(($(queries_of "${ROOT_CONTAINERS[0]}") + $(queries_of "${ROOT_CONTAINERS[1]}")))" -gt $((first + second)) ] ||
		fail "with the copy expired, the walk asked no fake root server"
	{ docker logs "${ROOT_CONTAINERS[0]}" 2>&1; docker logs "${ROOT_CONTAINERS[1]}" 2>&1; } |
		grep ' query: ' | grep -qi 'no-such-tld-2' ||
		fail "no fake root server logged the question for no-such-tld-2"
	[ "$(metric_sum 'dns_local_root_fallbacks_total{reason="expired"}')" -gt "$expired_fallbacks" ] ||
		fail "dns_local_root_fallbacks_total{reason=\"expired\"} stayed at $expired_fallbacks, so the walk did not count its question to the root servers as one of an expired copy"
	echo "this server: with the copy expired, NXDOMAIN with AD for no-such-tld-2. from the fake root servers, whose counts went from $first and $second to $(queries_of "${ROOT_CONTAINERS[0]}") and $(queries_of "${ROOT_CONTAINERS[1]}"), and the expired fallbacks from $expired_fallbacks to $(metric_sum 'dns_local_root_fallbacks_total{reason="expired"}')"
}

# Part 2: this server takes the root from BIND as its local root.
local_root_expiry() {
	! curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$METRICS_PORT/" ||
		die "something already answers on 127.0.0.1:$METRICS_PORT, where this server gives its metrics"
	start_fake_roots
	start_with_local_root
	wait_for "$WAIT" in_force_at "$ROOT_SERIAL" ||
		fail "the copy is not in force at serial $ROOT_SERIAL: in_use '$(row_field root local_root.in_use)', reason '$(row_field root local_root.reason)'"
	echo "this server: the local root is in force at serial $ROOT_SERIAL, from BIND"
	sh -c "$snapshot" sh "$PID" | python3 "$here/sockets.py" --who "this server" --expect "$OURS" ||
		fail "this server listens beyond loopback, or not on 127.0.0.1:$OURS"
	step_in_force
	step_expiry
	kill -0 "$PID" 2>/dev/null || fail "this server stopped"
}
