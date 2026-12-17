# shellcheck shell=bash
# The --bind-primary run of run.sh: BIND is the primary of the fixture and this server is its
# secondary. run.sh reads this file and calls bind_primary once the options are known. It needs the
# variables of run.sh: here, BINARY, OURS, THEIRS, SECOND, IMAGE, CONTAINER, SECOND_CONTAINER,
# SCRATCH, PID, ids, names, anames, leave, NOTIFIED, DROPPED, NOTIFIED_WAIT, REFRESH, WAIT, and
# BIND_RUN: empty for the whole run, `refused` for the control of the refusal, `notify` for the
# control of the NOTIFY of the chain. tools/differential/README.md says what each step checks.
#
# The zones. example.test has a REFRESH of a day, so only a NOTIFY moves a copy of it that soon. It
# carries the first copy, the change by IXFR, the NOTIFY and the chain to the second BIND.
# sub.example.test has short timers, a REFRESH of 60 seconds, a RETRY of 10 and an EXPIRE of 100,
# the least this server allows for its copy. It carries the stop of BIND, EDNS EXPIRE and the
# primary that falls behind the copy. The second BIND is a secondary of example.test on this server,
# and of sub.example.test on the first BIND, so it stands beside this server in the last step.

# The seconds that sub.example.test has before its copy is stale, and the values that its timers
# take: the zone starts with SHORT_TIMERS, and EDNS EXPIRE moves its EXPIRE to SHORT_EXPIRE.
SHORT_TIMERS="60 10 100"
SHORT_EXPIRE=40
# The pattern of the SOA record that the sed of each step rewrites, up to the timers.
SOA_RE='^(@[[:space:]]+IN[[:space:]]+SOA[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+\([[:space:]]*[0-9]+[[:space:]]+)[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+'
# The slack of a deadline that the server counts in whole seconds.
SLACK=3

# The JSON of the row of a zone, from the API socket of this server. That caller is the user that
# runs the server, so the socket takes it as an operator with no token.
zone_row() {
	curl -s --max-time 5 --unix-socket "$SCRATCH/run/api.sock" "http://localhost/api/zones/$1" || true
}

# The value of a dotted path in the row of a zone, or nothing.
pick='import json, sys
try:
    value = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for key in sys.argv[1].split("."):
    value = value.get(key) if isinstance(value, dict) else None
print("" if value is None else value)'
row_field() {
	zone_row "$1" | python3 -I -c "$pick" "$2"
}

# The serial that the server on 127.0.0.1:PORT answers for a zone, or nothing. A dig that gets no
# answer is nothing too, rather than the end of the run.
serial_of() {
	{ dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$1" "$2" SOA 2>/dev/null || true; } |
		awk 'NF == 7 { print $3 }'
}

# The code of the answer to the SOA of a zone, from the server on 127.0.0.1:PORT.
status_of() {
	{ dig +norec +time=1 +tries=1 @127.0.0.1 -p "$1" "$2" SOA 2>/dev/null || true; } |
		sed -n 's/^.*status: \([A-Z]*\),.*$/\1/p'
}

# Whether a server answers the SOA of a zone with AA set, which a server that holds the zone does.
holds() {
	local printed
	printed=$(dig +norec +time=1 +tries=1 @127.0.0.1 -p "$1" "$2" SOA 2>/dev/null) || return 1
	grep -q 'status: NOERROR' <<<"$printed" && grep -Eq '^;; flags:[a-z ]* aa[ ;]' <<<"$printed"
}

# Run a test until it passes or LIMIT seconds pass, then once more, so the status is its own.
wait_for() {
	local limit=$1 end
	shift
	end=$(($(date +%s) + limit))
	while [ "$(date +%s)" -lt "$end" ]; do
		"$@" && return 0
		sleep 0.5
	done
	"$@"
}

# The tests that wait_for runs.
state_is() { [ "$(row_field "$1" secondary.state)" = "$2" ]; }
serial_is() { [ "$(serial_of "$1" "$2")" = "$3" ]; }
serving_is() { [ "$(row_field "$1" serving)" = "$2" ]; }
status_is() { [ "$(status_of "$1" "$2")" = "$3" ]; }
last_try_names() { row_field "$1" secondary.last_try.detail | grep -Eiq "$2"; }
# A pipe into grep -q would end the log early, and pipefail would call that a failure.
log_has() {
	local text
	text=$(docker logs "$1" 2>&1) || return 1
	grep -Eq "$2" <<<"$text"
}

# The same, for the lines of a container since a time, in seconds since 1970.
log_has_since() {
	local text
	text=$(docker logs --since "$2" "$1" 2>&1) || return 1
	grep -Eq "$3" <<<"$text"
}

# The failure of the run: the logs of everything that runs, then the reason.
fail() {
	echo "--- this server" >&2
	tail -40 "$SCRATCH/tadoru.log" >&2 || true
	for name in "$CONTAINER" "$SECOND_CONTAINER"; do
		if docker inspect "$name" >/dev/null 2>&1; then
			echo "--- $name" >&2
			docker logs "$name" 2>&1 | tail -40 >&2 || true
		fi
	done
	die "$*"
}

# The lines of the log of a BIND about a NOTIFY of a zone from 127.0.0.1.
notifies_of() {
	docker logs "$1" 2>&1 | grep -F "zone $2/IN: notify from 127.0.0.1#" | sed 's/^.*zone /BIND: zone /'
}

# The open files of a process and the tables of its network, as run.sh reads them for --secondary.
# shellcheck disable=SC2016
snapshot='for f in /proc/"$1"/fd/*; do printf "fd %s\n" "$(readlink "$f")"; done
for t in tcp tcp6 udp udp6 raw raw6; do echo "== $t"; cat /proc/net/$t 2>/dev/null; done'

# Each server of the run listens on loopback alone, on its own port.
only_loopback() {
	docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who "BIND (primary)" --expect "$THEIRS" ||
		fail "the first BIND listens beyond loopback, or not on 127.0.0.1:$THEIRS"
	if docker inspect "$SECOND_CONTAINER" >/dev/null 2>&1; then
		docker exec "$SECOND_CONTAINER" sh -c "$snapshot" sh 1 |
			python3 "$here/sockets.py" --who "BIND (second)" --expect "$SECOND" ||
			fail "the second BIND listens beyond loopback, or not on 127.0.0.1:$SECOND"
	fi
	sh -c "$snapshot" sh "$PID" | python3 "$here/sockets.py" --who "this server" --expect "$OURS" ||
		fail "this server listens beyond loopback, or not on 127.0.0.1:$OURS"
}

# The named.conf of a BIND. ROLE is `primary` for the first, which serves the files and notifies
# this server, and `second` for the secondary that follows this server and the first BIND. Both run
# in the network of the host, listen on loopback alone, have no control channel and send from
# 127.0.0.1, the address that this server and the first BIND know each other by.
write_conf() {
	local role=$1 file=$2 id name at
	{
		echo 'options {'
		echo '    directory "/var/cache/bind";'
		if [ "$role" = primary ]; then
			echo "    listen-on port $THEIRS { 127.0.0.1; };"
		else
			echo "    listen-on port $SECOND { 127.0.0.1; };"
		fi
		echo '    listen-on-v6 { none; };'
		echo '    query-source address 127.0.0.1;'
		echo '    transfer-source 127.0.0.1;'
		echo '    notify-source 127.0.0.1;'
		echo '    recursion no;'
		echo '    minimal-responses no-auth;'
		echo '    dnssec-validation no;'
		echo '    session-keyfile none;'
		echo '    allow-query { any; };'
		if [ "$role" = primary ]; then
			echo '    notify explicit;'
			echo '    allow-transfer { 127.0.0.1; };'
		else
			echo '    notify no;'
			echo '    request-ixfr no;'
			# BIND holds the refresh of a zone to 300 seconds and the retry to 500 by default, so
			# the zones with short timers would ask no sooner. These are the bounds of this server.
			echo '    min-refresh-time 60;'
			echo '    min-retry-time 10;'
		fi
		echo '};'
		echo 'controls { };'
		for at in "${!ids[@]}"; do
			id=${ids[$at]}
			name=${names[$at]}
			if [ "$role" = primary ]; then
				echo "zone \"$name\" {"
				echo '    type primary;'
				echo "    file \"/zones/$id/records.zone\";"
				echo '    allow-update { 127.0.0.1; };'
				# The first BIND tells this server of each change, and the second BIND too where it
				# follows the zone itself. The control of the refusal drops one transfer rule.
				if [ "$id" = "$DROPPED" ]; then
					echo "    also-notify { 127.0.0.1 port $OURS; 127.0.0.1 port $SECOND; };"
					[ "$BIND_RUN" != refused ] || echo '    allow-transfer { none; };'
				else
					echo "    also-notify { 127.0.0.1 port $OURS; };"
				fi
				echo '};'
			elif [ "$id" = "$DROPPED" ]; then
				echo "zone \"$name\" { type secondary; primaries { 127.0.0.1 port $THEIRS; }; };"
			else
				echo "zone \"$name\" { type secondary; primaries { 127.0.0.1 port $OURS; }; };"
			fi
		done
	} >"$file"
	chmod 644 "$file"
}

# Start a BIND in the container NAME, in the network of the host, on the file of its named.conf.
start_bind() {
	local container=$1 conf=$2
	shift 2
	docker run -d --name "$container" --network host --cap-add SYS_PTRACE \
		-v "$conf:/etc/bind/named.conf:ro" "$@" "$IMAGE" -4 >/dev/null ||
		die "the container $container did not start"
}

# One update of the first BIND, from the lines of standard input. BIND moves the serial itself where
# the lines hold no SOA record.
update_first() {
	local zone=$1
	{
		echo "server 127.0.0.1 $THEIRS"
		echo "zone $zone"
		cat
		echo send
	} | nsupdate || fail "BIND did not take the update of $zone"
}

# Add one record to a zone of the first BIND, and print the serial it has then.
add_record() {
	local zone=$1 owner=$2 address=$3
	ADDED_BEFORE=$(serial_of "$THEIRS" "$zone")
	echo "update add $owner.$zone. 300 IN A $address" | update_first "$zone"
	# The clock of the run starts here, where the update is done and BIND takes it.
	ADDED_AT=$(date +%s)
	wait_for 5 serial_not "$THEIRS" "$zone" "$ADDED_BEFORE" || fail "the update did not move the serial of $zone"
	ADDED_SERIAL=$(serial_of "$THEIRS" "$zone")
}
serial_not() { [ -n "$(serial_of "$1" "$2")" ] && [ "$(serial_of "$1" "$2")" != "$3" ]; }

# Wait for a server to hold SERIAL of a zone within NOTIFIED_WAIT seconds of the start of the wait,
# and say how many whole seconds it took.
reach() {
	local port=$1 zone=$2 serial=$3 end=$4 left
	left=$((end - $(date +%s)))
	[ "$left" -ge 1 ] || left=1
	wait_for "$left" serial_is "$port" "$zone" "$serial" || return 1
	echo $(($(date +%s) - ADDED_AT))
}

bind_primary() {
	local sh_id=$DROPPED ex_id=$NOTIFIED sh ex id name at compared build
	command -v nsupdate >/dev/null || die "nsupdate is needed to change the zones of BIND"
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	[ "$SECOND" != "$OURS" ] && [ "$SECOND" != "$THEIRS" ] ||
		die "--second is a port of the other servers of the run"
	answers "$SECOND" && die "something already answers on 127.0.0.1:$SECOND. Stop it, or move the port"
	[ "${#anames[@]}" -gt 0 ] || die "the fixture has no zone with an ANAME, which BIND must leave out"
	for at in "${!ids[@]}"; do
		[ "${ids[$at]}" != "$ex_id" ] || ex=${names[$at]}
		[ "${ids[$at]}" != "$sh_id" ] || sh=${names[$at]}
	done
	[ -n "${ex-}" ] && [ -n "${sh-}" ] || die "the zones $ex_id and $sh_id are not both in the fixture"

	# This server: the fixture configuration, and a secondary of each zone BIND serves. A copy of
	# the NOTIFY list sends from 127.0.0.1, the address that BIND names as a primary, so no socket
	# is bound beyond loopback. The control of the chain leaves the list out of example.test.
	mkdir -p "$SCRATCH/config" "$SCRATCH/state" "$SCRATCH/run" "$SCRATCH/first"
	cp -R "$here/config/." "$SCRATCH/config/"
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
	rm -f "$SCRATCH/config/node.toml.orig"
	grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
		die "the listen line of config/node.toml did not take the port"
	! grep -q '^outbound_addresses' "$SCRATCH/config/node.toml" ||
		die "config/node.toml names outbound_addresses already"
	echo 'outbound_addresses = ["127.0.0.1"]' >>"$SCRATCH/config/node.toml"
	for at in "${!ids[@]}"; do
		id=${ids[$at]}
		name=${names[$at]}
		mkdir -p "$SCRATCH/config/zones/$id"
		{
			echo "name = \"$name\""
			echo 'kind = "secondary"'
			echo "primaries = [\"127.0.0.1:$THEIRS\"]"
			[ "$id" != "$ex_id" ] || [ "$BIND_RUN" = notify ] ||
				echo "notify = [\"127.0.0.1:$SECOND\"]"
			# The timers of the SOA sit at the bounds that the server allows: a refresh of a
			# minute and a retry of ten seconds.
			[ "$id" != "$sh_id" ] || printf 'min_refresh = 60\nmin_retry = 10\n'
			echo
			echo '[[transfer.allow]]'
			echo 'from = ["127.0.0.1"]'
		} >"$SCRATCH/config/zones/$id/zone.toml"
	done

	# The files of the first BIND, a copy that it can write: a dynamic update keeps its journal
	# beside the file. The REFRESH of example.test is a day, and the timers of sub.example.test are
	# the short ones.
	for id in "${ids[@]}"; do
		mkdir -p "$SCRATCH/first/$id"
		cp "$here/zones/$id/records.zone" "$SCRATCH/first/$id/records.zone"
	done
	sed -i.orig -E "s/$SOA_RE/\1$REFRESH 600 604800/" "$SCRATCH/first/$ex_id/records.zone"
	sed -i.orig -E "s/$SOA_RE/\1$SHORT_TIMERS/" "$SCRATCH/first/$sh_id/records.zone"
	rm -f "$SCRATCH"/first/*/records.zone.orig
	grep -Eq "^@[[:space:]]+IN[[:space:]]+SOA[[:space:]].*\([[:space:]]*[0-9]+[[:space:]]+$REFRESH[[:space:]]" \
		"$SCRATCH/first/$ex_id/records.zone" || die "the SOA record of $ex did not take its REFRESH"
	grep -Eq "^@[[:space:]]+IN[[:space:]]+SOA[[:space:]].*\([[:space:]]*[0-9]+[[:space:]]+$SHORT_TIMERS[[:space:]]" \
		"$SCRATCH/first/$sh_id/records.zone" || die "the SOA record of $sh did not take its timers"
	chmod -R a+rwX "$SCRATCH/first"

	write_conf primary "$SCRATCH/named-first.conf"
	write_conf second "$SCRATCH/named-second.conf"
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

	# The first BIND serves the files. This server starts after it, so the first try finds it.
	start_bind "$CONTAINER" "$SCRATCH/named-first.conf" -v "$SCRATCH/first:/zones"
	for name in "${names[@]}"; do
		wait_for "$WAIT" holds "$THEIRS" "$name" || fail "the first BIND did not serve $name"
	done
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!

	# The first copy. The zones that BIND serves load by AXFR, in the time of the other modes, and
	# the zone with an ANAME is not here at all.
	if [ "$BIND_RUN" = refused ]; then
		refusal_control "$ex" "$ex_id" "$sh" "$sh_id"
		return
	fi
	for at in "${!ids[@]}"; do
		wait_for "$WAIT" holds "$OURS" "${names[$at]}" ||
			fail "this server did not load ${names[$at]} from the first BIND within $WAIT seconds"
		wait_for 5 state_is "${ids[$at]}" fresh || fail "the copy of ${names[$at]} is not fresh"
		[ "$(row_field "${ids[$at]}" secondary.last_try.transfer)" = axfr ] ||
			fail "the first copy of ${names[$at]} did not come by AXFR"
		[ "$(serial_of "$OURS" "${names[$at]}")" = "$(serial_of "$THEIRS" "${names[$at]}")" ] ||
			fail "this server and BIND hold two serials of ${names[$at]}"
		echo "this server: ${names[$at]} copied by AXFR at serial $(serial_of "$OURS" "${names[$at]}")"
	done
	only_loopback

	# The second BIND follows this server for example.test and the first BIND for sub.example.test.
	start_bind "$SECOND_CONTAINER" "$SCRATCH/named-second.conf"
	for name in "${names[@]}"; do
		wait_for "$WAIT" holds "$SECOND" "$name" || fail "the second BIND did not load $name"
	done
	only_loopback

	if [ "$BIND_RUN" = notify ]; then
		notify_control "$ex" "$ex_id"
		return
	fi

	step_ixfr "$ex" "$ex_id"

	# The answers of both servers to every question, now that each change has come over. The status
	# waits until the steps end, because the next steps move the zones apart on purpose.
	echo
	echo "BIND: $(docker exec "$CONTAINER" named -v)"
	echo "this server: $("$BINARY" --version 2>/dev/null || echo "$BINARY")"
	echo
	compared=0
	python3 "$here/compare.py" --ours "127.0.0.1:$OURS" --theirs "127.0.0.1:$THEIRS" \
		--questions "$here/questions.txt" ${leave[@]+"${leave[@]}"} || compared=$?
	echo

	step_stop "$sh" "$sh_id"
	step_expire_option "$sh" "$sh_id"
	step_behind "$sh" "$sh_id"

	kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/tadoru.log" >&2; die "this server stopped"; }
	exit "$compared"
}

# A change on BIND that arrives by IXFR, brought by its NOTIFY, and that goes on to the second BIND.
# The REFRESH of the zone is a day, so nothing else brings it within the time.
step_ixfr() {
	local zone=$1 id=$2 serial took
	add_record "$zone" ixfr-added 192.0.2.98
	serial=$ADDED_SERIAL
	took=$(reach "$OURS" "$zone" "$serial" $((ADDED_AT + NOTIFIED_WAIT))) ||
		fail "this server held serial '$(serial_of "$OURS" "$zone")' of $zone, not $serial, $NOTIFIED_WAIT seconds after the change"
	# The last try names the kind that it asked for, and a primary can answer an IXFR with the whole
	# zone. So the log of the first BIND says which it sent: a real IXFR, and not an AXFR-style one.
	wait_for 5 loaded_after "$id" "$serial" "$ADDED_AT" ||
		fail "this server did not write the row of the load of serial $serial of $zone: serial '$(row_field "$id" secondary.copy.serial)', outcome '$(row_field "$id" secondary.last_try.outcome)'"
	[ "$(row_field "$id" secondary.last_try.transfer)" = ixfr ] ||
		fail "this server did not ask for the change of $zone by IXFR: the last try says '$(row_field "$id" secondary.last_try.transfer)'"
	log_has "$CONTAINER" "transfer of '$zone/IN': IXFR started \\(serial $ADDED_BEFORE -> $serial\\)" ||
		fail "the first BIND logged no IXFR of $zone from serial $ADDED_BEFORE to $serial"
	! log_has "$CONTAINER" "transfer of '$zone/IN': AXFR-style IXFR started" ||
		fail "the first BIND answered the IXFR of $zone with the whole zone"
	log_has "$CONTAINER" "zone $zone/IN: sending notifies \\(serial $serial\\)" ||
		fail "the first BIND logged no NOTIFY of serial $serial of $zone"
	[ "$(dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$OURS" "ixfr-added.$zone" A || true)" = 192.0.2.98 ] ||
		fail "this server does not answer the record that the change added"
	echo "this server: $zone moved to serial $serial by IXFR ($took whole seconds after the change), and BIND logged an IXFR, not an AXFR-style one"
	# The chain: the same change reaches the second BIND through this server. The clock is the one of
	# the change, so the wait for this server and the wait for the second BIND are not added up: both
	# have the same 10 seconds from the update. Its REFRESH is a day, so only the
	# NOTIFY of this server brings it. One change alone, because this server spaces its NOTIFY to one
	# address: a burst of two, which its start and this change use, then one in 15 seconds.
	took=$(reach "$SECOND" "$zone" "$serial" $((ADDED_AT + NOTIFIED_WAIT))) ||
		fail "the second BIND held serial '$(serial_of "$SECOND" "$zone")' of $zone, not $serial, $NOTIFIED_WAIT seconds after the change"
	notifies_of "$SECOND_CONTAINER" "$zone" | grep -E ": serial $serial\$" ||
		fail "the second BIND logged no NOTIFY of serial $serial of $zone"
	[ "$(dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$SECOND" "ixfr-added.$zone" A || true)" = 192.0.2.98 ] ||
		fail "the second BIND does not answer the record that the change added"
	echo "BIND (second): $zone moved to serial $serial through this server, $took whole seconds after the change"
}

# The control of the chain: example.test of this server has no notify list, so the second BIND, whose
# refresh is a day, keeps its old serial while this server follows the first BIND.
notify_control() {
	local zone=$1 id=$2 before serial
	before=$(serial_of "$SECOND" "$zone")
	[ -n "$before" ] && [ "$before" = "$(serial_of "$OURS" "$zone")" ] ||
		fail "the second BIND and this server do not hold one serial of $zone before the change"
	add_record "$zone" chained 192.0.2.97
	serial=$ADDED_SERIAL
	reach "$OURS" "$zone" "$serial" $((ADDED_AT + NOTIFIED_WAIT)) >/dev/null ||
		fail "this server did not follow the first BIND to serial $serial of $zone"
	# The second BIND is watched for the 10 seconds that it would have had, counted from the update, and
	# for the same time again from the moment this server held the serial.
	while [ "$(date +%s)" -lt $((ADDED_AT + NOTIFIED_WAIT)) ]; do sleep 0.5; done
	sleep "$NOTIFIED_WAIT"
	if [ "$(serial_of "$SECOND" "$zone")" != "$before" ] || [ -n "$(notifies_of "$SECOND_CONTAINER" "$zone")" ]; then
		fail "the control failed: with no notify list, the second BIND moved to serial '$(serial_of "$SECOND" "$zone")' or logged a NOTIFY"
	fi
	[ -z "$(row_field "$id" replication.notify)" ] || fail "the zone $zone names a notify list in the control"
	echo "the control holds: with no notify list, this server followed $zone from serial $before to $serial,"
	echo "and the second BIND kept $before for $NOTIFIED_WAIT seconds and logged no NOTIFY."
}

# The control of the run: BIND does not let this server transfer sub.example.test. The copy stays
# unloaded, last_try names the refusal, and the zone that BIND does let transfer loads.
refusal_control() {
	local ex=$1 ex_id=$2 sh=$3 sh_id=$4
	wait_for "$WAIT" holds "$OURS" "$ex" || fail "this server did not load $ex from the first BIND"
	wait_for "$WAIT" last_try_names "$sh_id" 'code REFUSED' ||
		fail "the control failed: the last try of $sh does not name a refusal: '$(row_field "$sh_id" secondary.last_try.detail)'"
	[ "$(row_field "$sh_id" secondary.state)" = unloaded ] || fail "the copy of $sh is not unloaded"
	[ "$(row_field "$sh_id" serving)" = unloaded ] || fail "$sh does not say that it serves nothing"
	[ -z "$(row_field "$sh_id" secondary.copy.serial)" ] || fail "this server holds a copy of $sh"
	[ "$(status_of "$OURS" "$sh")" = SERVFAIL ] || fail "this server does not answer SERVFAIL for $sh"
	holds "$THEIRS" "$sh" || fail "BIND does not serve $sh itself"
	log_has "$CONTAINER" "zone transfer '$sh/(AXFR|IXFR)/IN' denied" ||
		fail "the first BIND logged no denial of the transfer of $sh"
	echo "the control holds: with no rule for this server, the copy of $sh stays unloaded, $ex loads,"
	echo "and the last try says: $(row_field "$sh_id" secondary.last_try.detail)"
}

# BIND stopped: the copy turns retrying, then expired, and the zone answers SERVFAIL. BIND started
# again: the copy serves.
step_stop() {
	local zone=$1 id=$2 seen="" now last end
	# The copy is fresh and answers, and the zone that BIND stopped is the one with the short timers.
	state_is "$id" fresh || fail "the copy of $zone is not fresh before BIND stops"
	docker stop -t 2 "$CONTAINER" >/dev/null || fail "BIND did not stop"
	end=$(($(date +%s) + 140))
	last=""
	while [ "$(date +%s)" -lt "$end" ]; do
		now=$(row_field "$id" secondary.state)
		if [ "$now" != "$last" ]; then
			seen="$seen $now"
			last=$now
		fi
		[ "$now" = expired ] && break
		sleep 1
	done
	case "$seen" in
	*retrying*expired*) ;;
	*) fail "the copy of $zone went through '$seen', not retrying and then expired" ;;
	esac
	serving_is "$id" expired || fail "the zone $zone does not say that it serves nothing"
	status_is "$OURS" "$zone" SERVFAIL || fail "this server did not answer SERVFAIL for $zone past its expire"
	[ "$(row_field "$id" secondary.state)" = expired ] || fail "the copy of $zone is not expired"
	echo "this server: BIND stopped, the copy of $zone went through:$seen, and SERVFAIL past its expire"
	docker start "$CONTAINER" >/dev/null || fail "BIND did not start again"
	wait_for 60 holds "$OURS" "$zone" || fail "the copy of $zone did not serve again within 60 seconds of BIND"
	wait_for 10 state_is "$id" fresh || fail "the copy of $zone is not fresh after BIND started"
	wait_for "$WAIT" holds "$SECOND" "$zone" || fail "the second BIND did not hold $zone after BIND started"
	echo "this server: BIND started again, and the copy of $zone serves at serial $(serial_of "$OURS" "$zone")"
}

# Set the EXPIRE field of the SOA record of a zone on the first BIND, and wait until this server holds
# the new serial. Print the serial.
set_expire() {
	local zone=$1 want=$2 id=$3 soa sent
	soa=$(dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$THEIRS" "$zone" SOA)
	# shellcheck disable=SC2086
	set -- $soa
	[ "$#" -eq 7 ] || fail "BIND answered the SOA of $zone as '$soa'"
	echo "update add $zone. 300 IN SOA $1 $2 $(($3 + 1)) $4 $5 $want $7" | update_first "$zone"
	sent=$(date +%s)
	# The copy is in place, and the try that loaded it has written its row: its outcome says loaded, the
	# row holds the new serial, and the try ended after the update.
	wait_for 10 loaded_after "$id" "$(($3 + 1))" "$sent" ||
		fail "this server did not load serial $(($3 + 1)) of $zone: the row says serial '$(row_field "$id" secondary.copy.serial)', outcome '$(row_field "$id" secondary.last_try.outcome)'"
	echo "$(($3 + 1))"
}
loaded_after() {
	[ "$(row_field "$1" secondary.copy.serial)" = "$2" ] &&
		[ "$(row_field "$1" secondary.last_try.outcome)" = loaded ] &&
		[ "$(row_field "$1" secondary.last_try.at)" -ge "$3" ] 2>/dev/null
}

# The seconds from the end of the last try of a zone to the deadline of its copy.
deadline_left() {
	local ended expires
	ended=$(row_field "$1" secondary.last_try.at)
	expires=$(row_field "$1" secondary.copy.expires)
	[ -n "$ended" ] && [ -n "$expires" ] || fail "the row of $1 holds no last_try.at or copy.expires"
	echo $((expires - ended))
}

# EDNS EXPIRE. BIND answers a check with the EXPIRE field of its SOA record, and its transfers carry
# no option, so a load takes the expire of the copy. The zone has a REFRESH of a minute and a RETRY of
# ten seconds, so this server holds that expire to 70 seconds at least, with an EXPIRE of 40 in the
# SOA of BIND. The first check after the load finds the same serial. With no option it would move the
# deadline to 70 seconds from the check. With the option of 40 it moves it to the larger of 40 and
# what is left, which is little by then, so to 40 seconds. Then the EXPIRE of BIND goes back to 100,
# so the copy is as before for the next step.
step_expire_option() {
	local zone=$1 id=$2 serial before left floor rf rt
	serial=$(set_expire "$zone" "$SHORT_EXPIRE" "$id")
	left=$(deadline_left "$id")
	read -r rf rt _ <<<"$SHORT_TIMERS"
	floor=$((rf + rt))
	[ "$left" -ge $((floor - SLACK)) ] && [ "$left" -le $((floor + SLACK)) ] ||
		fail "the load of $zone set its deadline $left seconds after the load, not the $floor of its bounds: a transfer carries no EDNS EXPIRE"
	before=$(row_field "$id" secondary.last_try.at)
	echo "this server: the load of serial $serial of $zone set its deadline $left seconds after the load, with no option in the transfer"
	wait_for 100 later_try "$id" "$before" || fail "no check of $zone ended within 100 seconds of the change"
	[ "$(row_field "$id" secondary.last_try.outcome)" = current ] ||
		fail "the next try of $zone is '$(row_field "$id" secondary.last_try.outcome)', not a check of the same serial"
	left=$(deadline_left "$id")
	[ "$left" -ge $((SHORT_EXPIRE - SLACK)) ] && [ "$left" -le $((SHORT_EXPIRE + SLACK)) ] ||
		fail "after a check, the deadline of $zone is $left seconds away, not $SHORT_EXPIRE, which BIND sent"
	echo "this server: with the EXPIRE of $SHORT_EXPIRE seconds in the answer of BIND, a check moved the deadline of $zone to $left seconds, not to 70"
	serial=$(set_expire "$zone" "${SHORT_TIMERS##* }" "$id")
	left=$(deadline_left "$id")
	[ "$left" -ge $((${SHORT_TIMERS##* } - SLACK)) ] && [ "$left" -le $((${SHORT_TIMERS##* } + SLACK)) ] ||
		fail "with the EXPIRE back at ${SHORT_TIMERS##* }, the deadline of $zone is $left seconds away"
}
later_try() { [ "$(row_field "$1" secondary.last_try.at)" != "$2" ] && [ -n "$(row_field "$1" secondary.last_try.at)" ]; }

# A primary behind the copy. BIND restarts with the zone at serial 1, behind the copy. This server
# fails the check with the reason `behind`, and keeps the copy, which still answers. The second BIND
# follows the same first BIND, and the step says what it does.
step_behind() {
	local zone=$1 id=$2 held from deadline since
	held=$(serial_of "$OURS" "$zone")
	deadline=$(row_field "$id" secondary.copy.expires)
	[ -n "$deadline" ] || fail "the copy of $zone has no deadline before BIND is set back"
	[ "$held" -gt 1 ] || fail "the copy of $zone is at serial $held, which is not above the serial 1 that BIND is set back to"
	docker stop -t 2 "$CONTAINER" >/dev/null || fail "BIND did not stop"
	# The zone as the fixture holds it, at serial 1 with the short timers, and no journal.
	rm -f "$SCRATCH/first/$id"/records.zone*
	cp "$here/zones/$id/records.zone" "$SCRATCH/first/$id/records.zone"
	sed -i.orig -E "s/$SOA_RE/\1$SHORT_TIMERS/" "$SCRATCH/first/$id/records.zone"
	rm -f "$SCRATCH/first/$id/records.zone.orig"
	chmod a+rw "$SCRATCH/first/$id/records.zone"
	from=$(date +%s)
	# Only the lines of the second BIND from here on count: the stop of BIND before left lines of its own.
	since=$from
	docker start "$CONTAINER" >/dev/null || fail "BIND did not start again"
	wait_for "$WAIT" serial_is "$THEIRS" "$zone" 1 || fail "BIND did not come back at serial 1 of $zone"
	wait_for 40 last_try_names "$id" "behind" ||
		fail "the last try of $zone does not say behind: '$(row_field "$id" secondary.last_try.detail)'"
	[ "$(row_field "$id" secondary.last_try.at)" -ge "$from" ] || fail "the last try of $zone is from before BIND started"
	[ "$(serial_of "$OURS" "$zone")" = "$held" ] || fail "this server dropped the copy of $zone"
	holds "$OURS" "$zone" || fail "this server does not serve the copy of $zone"
	# The check failed, so the state is retrying, and it moved no deadline.
	[ "$(row_field "$id" secondary.state)" = retrying ] ||
		fail "the copy of $zone is '$(row_field "$id" secondary.state)' after a primary behind, not retrying"
	[ "$(row_field "$id" secondary.copy.expires)" = "$deadline" ] ||
		fail "the check of a primary behind moved the deadline of $zone from $deadline to $(row_field "$id" secondary.copy.expires)"
	echo "this server: BIND at serial 1 behind the copy at $held: $(row_field "$id" secondary.last_try.detail)"
	echo "this server: the copy still serves at serial $(serial_of "$OURS" "$zone"), state $(row_field "$id" secondary.state)"
	# BIND ignores a NOTIFY whose serial is not ahead, and says so. It finds the primary behind at its
	# refresh, which the second BIND holds to a minute at the least (min-refresh-time in its options),
	# and logs it at the level info. The step waits for both lines, then holds BIND to its copy.
	wait_for 40 log_has_since "$SECOND_CONTAINER" "$since" "zone $zone/IN: notify from 127.0.0.1#[0-9]*: zone is up to date" ||
		fail "the second BIND did not take the NOTIFY of serial 1 as a zone that is up to date"
	wait_for 100 log_has_since "$SECOND_CONTAINER" "$since" "zone $zone/IN: serial number \\(1\\) received from primary 127.0.0.1#$THEIRS < ours \\($held\\)" ||
		fail "the second BIND did not log the primary behind its copy of $zone at its refresh"
	echo "BIND (second): $(docker logs --since "$since" "$SECOND_CONTAINER" 2>&1 | grep -E "zone $zone/IN: notify from .*up to date" | tail -1 | sed 's/^.*zone /zone /')"
	echo "BIND (second): $(docker logs --since "$since" "$SECOND_CONTAINER" 2>&1 | grep -E "zone $zone/IN: serial number .* < ours" | tail -1 | sed 's/^.*zone /zone /')"
	[ "$(serial_of "$SECOND" "$zone")" = "$held" ] || fail "the second BIND dropped the copy of $zone"
	holds "$SECOND" "$zone" || fail "the second BIND does not serve the copy of $zone"
	echo "BIND (second): the copy still serves at serial $(serial_of "$SECOND" "$zone")"
}
