# shellcheck shell=bash
# The checks of the --tsig run of run.sh after the loads: the tools of BIND against this server, the
# replay of a captured update, the NOTIFY both ways, and the wire name of the truncated forms.
# run.sh reads this file after tsig.sh, and its functions take the places that tsig.sh leaves
# empty. tools/differential/README.md says what each step checks.
#
# The relay and the replay are tsig/tool.py, in the container of BIND. The relay listens on
# 127.0.0.1:SECOND alone.

# The zone that notifies BIND, signed by its notify_key. This server spaces its NOTIFY to one
# address, so one zone alone notifies.
TSIG_NOTIFYING=hmac-sha512-256
# The key that nobody holds.
TSIG_UNKNOWN=unknown.key.test
# The words of dig for an answer that it does not take, as BIND 9.20 prints them. BIND checks the
# MAC and the time of an answer before its TSIG error, so the words of a signed error say that the
# MAC checked, and a MAC that fails gives TSIG_WORDS_FAILED, which fails the step. BADTRUNC alone
# differs: dig 9.20 prints TSIG_WORDS_FAILED for every BADTRUNC, also for the unsigned one of BIND.
# So for BADTRUNC those words are the ones asked for, and tool.py trunc checks its MAC.
TSIG_WORDS_BADSIG=";; Couldn't verify signature: tsig indicates error"
TSIG_WORDS_BADKEY=";; Couldn't verify signature: tsig indicates error"
TSIG_WORDS_BADTIME=";; Couldn't verify signature: clocks are unsynchronized"
TSIG_WORDS_BADTRUNC=";; Couldn't verify signature: tsig verify failure"
TSIG_WORDS_FAILED="tsig verify failure"
# What BIND answers a query signed under the name that dnspython gives a truncated form, such as
# hmac-sha256-128: %s is that name. The first run found it, and a change fails the run.
TSIG_PIN="rcode=NOTAUTH tsig=BADKEY alg=%s. mac=0 unsigned"
# What BIND answers a short MAC to its full key of the hash %s: a BADTRUNC with no MAC. The first
# run found it, and a change fails the run.
TSIG_PIN_BADTRUNC="rcode=NOTAUTH tsig=BADTRUNC alg=%s. mac=0 unsigned"
# The tool of the relay, the replay, the AXFR and the probe.
TSIG_VOLUMES=(-v "$here/tsig:/tsig:ro")

tsig_preflight() {
	[ "$SECOND" != "$OURS" ] && [ "$SECOND" != "$THEIRS" ] || die "--second is a port of the other servers of the run"
	if answers "$SECOND"; then
		die "something already answers on 127.0.0.1:$SECOND. Stop it, or move the port"
	fi
}

# The zone that notifies BIND, signed.
tsig_zone_notify() {
	[ "$1" = "$(tsig_ours "$TSIG_NOTIFYING")" ] || return 0
	echo "notify = [\"127.0.0.1:$THEIRS\"]"
	echo "notify_key = \"$(tsig_key "$TSIG_NOTIFYING")\""
}

# dig of BIND 9.20, in the container, with a bound on each wait. Its output, whatever its status.
tsig_dig() { in_bind dig +time=2 +tries=1 "$@" 2>&1 || true; }
tsig_dig_late() {
	local skew=$1
	shift
	timeout 30 docker exec -u "$TSIG_ME" -e FAKETIME_DONT_FAKE_MONOTONIC=1 "$CONTAINER" \
		faketime -f "$skew" dig +time=2 +tries=1 "$@" 2>&1 || true
}

# nsupdate of BIND 9.20 to a server and a port, with the lines of standard input, bounded.
tsig_nsupdate() {
	local port=$1 source=$2 zone=$3
	shift 3
	{
		echo "server 127.0.0.1 $port"
		echo "local $source"
		echo "zone $zone"
		cat
		echo send
	} | in_bind_input nsupdate -t 5 -u 2 -r 0 "$@" 2>&1
}

# The tool of tsig/, with the key of an algorithm on standard input: `NAME ALGORITHM SECRET`.
tsig_tool() {
	local key=$1
	shift
	printf '%s\n' "$key" | in_bind_input python3 -I /tsig/tool.py "$@" 2>&1 || true
}
tsig_key_line() { echo "$(tsig_key "$1") $2 ${TSIG_SECRET[$1]}"; }

# The fields of the TSIG record that dig printed: algorithm, time, fudge, MAC size, original ID,
# error, other length and other data, one per line. The MAC can take several words, so the error is
# found by its name.
tsig_fields() {
	awk '/[[:space:]]ANY[[:space:]]+TSIG[[:space:]]/ {
		for (i = 1; i <= NF; i++) if ($i == "TSIG") break
		for (e = i + 5; e <= NF; e++) if ($e ~ /^(NOERROR|BAD[A-Z]+)$/) break
		print $(i + 1); print $(i + 2); print $(i + 3); print $(i + 4)
		print $(e - 1); print $e; print $(e + 1); print (e + 2 <= NF ? $(e + 2) : "")
		exit
	}' <<<"$1"
}
tsig_status() { sed -n 's/^;; ->>HEADER<<- opcode: [A-Z]*, status: \([A-Z]*\),.*$/\1/p' <<<"$1"; }
tsig_aa() { grep -Eq '^;; flags:[a-z ]* aa[ ;]' <<<"$1"; }

# An answer that dig took: the status, AA where asked, and a TSIG record of the algorithm name, the
# MAC Size and NOERROR, with no word of a failure.
tsig_took() {
	local said=$1 what=$2 status=$3 algorithm=$4 size=$5 fields
	mapfile -t fields < <(tsig_fields "$said")
	[ "$(tsig_status "$said")" = "$status" ] || fail "$what: the status is '$(tsig_status "$said")', not $status: $said"
	[ "${fields[0]-}" = "$algorithm." ] && [ "${fields[3]-}" = "$size" ] && [ "${fields[5]-}" = NOERROR ] ||
		fail "$what: the TSIG record is '${fields[*]-}', not $algorithm. with $size octets and NOERROR: $said"
	! grep -Fq "Couldn't verify" <<<"$said" || fail "$what: dig did not take the signature: $said"
}

# An answer that dig did not take: the status, the TSIG error, the MAC Size, and the words of dig.
# A MAC that fails is never one of these.
tsig_refused() {
	local said=$1 what=$2 error=$3 size=$4 words=$5 fields
	mapfile -t fields < <(tsig_fields "$said")
	[ "$(tsig_status "$said")" = NOTAUTH ] || fail "$what: the status is '$(tsig_status "$said")', not NOTAUTH: $said"
	[ "${fields[5]-}" = "$error" ] && [ "${fields[3]-}" = "$size" ] ||
		fail "$what: the TSIG record is '${fields[*]-}', not $error with $size octets: $said"
	grep -Fxq "$words" <<<"$said" || fail "$what: dig did not say '$words': $said"
	[ "$error" = BADTRUNC ] || ! grep -Fq "$TSIG_WORDS_FAILED" <<<"$said" ||
		fail "$what: the MAC of the answer does not check: $said"
}

# The tools of BIND against this server, for one algorithm. The denials come first.
tsig_tools() {
	local algorithm=$1 zone key secret hash number source said fields before after next now
	zone=$(tsig_ours "$algorithm")
	key=$(tsig_key "$algorithm")
	secret=${TSIG_SECRET[$algorithm]}
	hash=$(tsig_hash "$algorithm")
	number=$(tsig_number "$algorithm")
	source="127.1.$number.1"
	# 1: a query.
	said=$(tsig_dig -b "$source" -p "$OURS" @127.0.0.1 -y "$algorithm:$key:$secret" +norec "$zone" SOA)
	tsig_took "$said" "$algorithm: the query" NOERROR "$hash" "$(tsig_mac_len "$algorithm")"
	tsig_aa "$said" || fail "$algorithm: the answer to the query has no AA: $said"
	# 2: the AXFR, refused unsigned and under another key, then signed.
	said=$(tsig_tool "" axfr "$zone" "127.0.0.1:$OURS" "$source")
	[ "$said" = "rcode=REFUSED tsig=none" ] || fail "$algorithm: an AXFR with no key got '$said', not a plain REFUSED"
	next=${TSIG_ALGORITHMS[$((number % ${#TSIG_ALGORITHMS[@]}))]}
	said=$(tsig_tool "$(tsig_key_line "$next" "$(tsig_hash "$next")")" axfr "$zone" "127.0.0.1:$OURS" "$source" signed)
	# The request carries the whole output of the hash, and an answer carries a MAC at least as long
	# as that of its request (RFC 8945 section 7), also for a truncated key.
	[ "$said" = "rcode=REFUSED tsig=NOERROR alg=$(tsig_hash "$next"). mac=$(tsig_output "$next") checked" ] ||
		fail "$algorithm: an AXFR under the key of $next got '$said', not a REFUSED signed by that key with $(tsig_output "$next") octets"
	said=$(tsig_dig -b "$source" -p "$OURS" @127.0.0.1 -y "$algorithm:$key:$secret" "$zone" AXFR)
	tsig_axfr "$said" "$algorithm" "$zone"
	# 3: an update, refused unsigned, then signed. The zone that notifies BIND checks its NOTIFY here.
	said=$(echo "update add added.$zone. 300 IN A 192.0.2.$number" | tsig_nsupdate "$OURS" "$source" "$zone" || true)
	grep -Fq 'update failed: REFUSED' <<<"$said" || fail "$algorithm: an unsigned update got '$said', not REFUSED"
	tsig_gone "added.$zone" "$algorithm: after the unsigned update"
	[ "$algorithm" != "$TSIG_NOTIFYING" ] || tsig_round_ended "$zone"
	before=$(serial_of "$OURS" "$zone")
	said=$(echo "update add added.$zone. 300 IN A 192.0.2.$number" |
		tsig_nsupdate "$OURS" "$source" "$zone" -y "$algorithm:$key:$secret") ||
		fail "$algorithm: the signed update failed: $said"
	now=$(date +%s)
	[ "$(tsig_dig -p "$OURS" @127.0.0.1 +short "added.$zone" A)" = "192.0.2.$number" ] ||
		fail "$algorithm: this server does not answer the record of the signed update"
	after=$(serial_of "$OURS" "$zone")
	[ -n "$after" ] && [ "$after" != "$before" ] || fail "$algorithm: the signed update did not move the serial of $zone"
	[ "$algorithm" != "$TSIG_NOTIFYING" ] || tsig_notify_out "$zone" "$key" "$after" "$now"
	# 4: BADSIG and BADKEY, unsigned.
	said=$(tsig_dig -b "$source" -p "$OURS" @127.0.0.1 -y "$algorithm:$key:${TSIG_OTHER[$algorithm]}" +norec "$zone" SOA)
	tsig_refused "$said" "$algorithm: another secret" BADSIG 0 "$TSIG_WORDS_BADSIG"
	said=$(tsig_dig -b "$source" -p "$OURS" @127.0.0.1 -y "$algorithm:$TSIG_UNKNOWN:$secret" +norec "$zone" SOA)
	tsig_refused "$said" "$algorithm: an unknown key" BADKEY 0 "$TSIG_WORDS_BADKEY"
	# 5: BADTIME. Inside the fudge the clock of dig moves and still signs, and an hour back is out.
	said=$(tsig_dig_late -200 -b "$source" -p "$OURS" @127.0.0.1 -y "$algorithm:$key:$secret" +norec "$zone" SOA)
	tsig_took "$said" "$algorithm: 200 seconds back" NOERROR "$hash" "$(tsig_mac_len "$algorithm")"
	said=$(tsig_dig_late -3600 -b "$source" -p "$OURS" @127.0.0.1 -y "$algorithm:$key:$secret" +norec "$zone" SOA)
	now=$(date +%s)
	tsig_refused "$said" "$algorithm: an hour back" BADTIME "$(tsig_mac_len "$algorithm")" "$TSIG_WORDS_BADTIME"
	mapfile -t fields < <(tsig_fields "$said")
	tsig_near "${fields[1]}" $((now - 3600)) || fail "$algorithm: the BADTIME is signed at ${fields[1]}, not an hour back"
	[ "${fields[6]}" = 6 ] && tsig_near "$(tsig_time_of "${fields[7]}")" "$now" ||
		fail "$algorithm: the Other Data of the BADTIME, '${fields[6]} ${fields[7]}', is not the time of this server"
	# 6: BADTRUNC: a short MAC to the full key of the same hash.
	if [ "$algorithm" != "$hash" ]; then
		said=$(tsig_dig -b "$source" -p "$OURS" @127.0.0.1 -y "$algorithm:$(tsig_key "$hash"):${TSIG_SECRET[$hash]}" +norec "$zone" SOA)
		now=$(date +%s)
		tsig_refused "$said" "$algorithm: a short MAC to $(tsig_key "$hash")" BADTRUNC "$(tsig_output "$hash")" "$TSIG_WORDS_BADTRUNC"
		mapfile -t fields < <(tsig_fields "$said")
		[ "${fields[0]}" = "$hash." ] && tsig_near "${fields[1]}" "$now" && [ "${fields[2]}" = 300 ] && [ "${fields[6]}" = 0 ] ||
			fail "$algorithm: the BADTRUNC record is '${fields[*]}', not $hash. at the time of this server, fudge 300, no Other Data"
		# dig takes no BADTRUNC, so tool.py checks the MAC of the one of this server.
		said=$(tsig_tool "$(tsig_key_line "$hash" "$hash")" trunc "$zone" "127.0.0.1:$OURS" "$(tsig_mac_len "$algorithm")")
		[ "$said" = "rcode=NOTAUTH tsig=BADTRUNC alg=$hash. mac=$(tsig_output "$hash") checked" ] ||
			fail "$algorithm: a MAC of $(tsig_mac_len "$algorithm") octets to $(tsig_key "$hash") got '$said', not a BADTRUNC signed by that key"
		# BIND answers the same short MAC with a BADTRUNC of its own, which it does not sign.
		said=$(tsig_tool "$(tsig_key_line "$hash" "$hash")" trunc "$(tsig_theirs "$hash")" "127.0.0.1:$THEIRS" "$(tsig_mac_len "$algorithm")")
		# shellcheck disable=SC2059
		[ -n "$said" ] && [ "$said" = "$(printf "$TSIG_PIN_BADTRUNC" "$hash")" ] ||
			fail "$algorithm: $(timeout 30 docker exec "$CONTAINER" named -v) answered a MAC of $(tsig_mac_len "$algorithm") octets to $(tsig_key "$hash") with '$said', not '$(printf "$TSIG_PIN_BADTRUNC" "$hash")'"
	fi
	echo "$algorithm: dig and nsupdate signed by $key: a query, an AXFR, an update, BADSIG, BADKEY, BADTIME$([ "$algorithm" = "$hash" ] || echo ", BADTRUNC, and the unsigned BADTRUNC of BIND")"
}

# Whether a time is within 5 seconds of another.
tsig_near() { [ -n "$1" ] && [ "$1" -ge $(($2 - 5)) ] 2>/dev/null && [ "$1" -le $(($2 + 5)) ]; }

# The 48 bits of a time in the Other Data that dig prints in base64.
tsig_time_of() {
	python3 -I -c 'import base64, sys; print(int.from_bytes(base64.b64decode(sys.argv[1]), "big"))' "$1" 2>/dev/null
}

# The AXFR of dig: the SOA first and last, every record of the zone, in two messages or more, and
# each message checked.
tsig_axfr() {
	local said=$1 algorithm=$2 zone=$3 records size messages first last
	records=$(grep -Ev '^(;|$)' <<<"$said" | awk '$4 != "TSIG"' || true)
	first=$(head -1 <<<"$records" | awk '{ print $4 }')
	last=$(tail -1 <<<"$records" | awk '{ print $4 }')
	size=$(sed -n 's/^;; XFR size: \([0-9]*\) records (messages \([0-9]*\), .*$/\1 \2/p' <<<"$said")
	messages=${size#* }
	[ "$first" = SOA ] && [ "$last" = SOA ] && [ "$(wc -l <<<"$records")" -eq $((TSIG_RECORDS + 1)) ] &&
		[ "${size% *}" = $((TSIG_RECORDS + 1)) ] && [ -n "$messages" ] && [ "$messages" -ge 2 ] ||
		fail "$algorithm: the AXFR of $zone is not $((TSIG_RECORDS + 1)) records from SOA to SOA in two messages or more: '$size': $(tail -5 <<<"$said")"
	! grep -Eq "Couldn't verify|Transfer failed" <<<"$said" || fail "$algorithm: dig did not take the AXFR of $zone: $said"
}

# The start round of the NOTIFY of a zone ended, by any of the lines that end a round: it was
# answered, refused or not answered, it heard only bad signatures, it was dropped, or it went with
# no key, before the keys came. A change waits behind a round that runs, for up to 122 seconds.
TSIG_ROUND_ENDS=("notified a secondary" "a secondary does not take NOTIFY" "a secondary refused a NOTIFY"
	"a secondary did not answer a NOTIFY" "a peer answered without a valid signature"
	"dropped a NOTIFY past the refresh time"
	"sent no NOTIFY: the zone names a TSIG key that this server does not hold")
tsig_round_ended() {
	local id=${1//./-} end
	wait_for 30 tsig_round_logged "zone=$id" || fail "this server logged no end of the first NOTIFY round of $1 within 30 seconds"
	for end in "${TSIG_ROUND_ENDS[@]}"; do
		tsig_ours_logged "zone=$id" "$end" && { echo "NOTIFY out: the first round of $1 ended: $end"; return; }
	done
}
tsig_round_logged() {
	local end
	for end in "${TSIG_ROUND_ENDS[@]}"; do
		tsig_ours_logged "$1" "$end" && return 0
	done
	return 1
}
tsig_ours_logged() {
	local lines
	lines=$({ grep -F "$1" "$SCRATCH/tadoru.log" || true; })
	[ -n "$lines" ] && grep -Fq "$2" <<<"$lines"
}

# The NOTIFY of this server to BIND, signed by notify_key, brings the serial within the time
# from the end of the update.
tsig_notify_out() {
	local zone=$1 key=$2 serial=$3 from=$4
	wait_for $((from + NOTIFIED_WAIT - $(date +%s))) serial_is "$THEIRS" "$zone" "$serial" ||
		fail "BIND held serial '$(serial_of "$THEIRS" "$zone")' of $zone, not $serial, $NOTIFIED_WAIT seconds after the update"
	wait_for 5 log_line_has "received notify for zone '$zone'" "/key $key" ||
		fail "BIND logged no NOTIFY of $zone signed by $key"
	echo "NOTIFY out: BIND took the NOTIFY of $zone signed by $key, and holds serial $serial, $(($(date +%s) - from)) whole seconds after the update"
}

# The relay of tool.py for one message of OPCODE, in the background. Its sockets are on loopback
# alone while it waits.
tsig_relay() {
	local opcode=$1 pid
	: >"$SCRATCH/relay.out"
	timeout 30 docker exec -u "$TSIG_ME" "$CONTAINER" python3 -I /tsig/tool.py relay "$SECOND" \
		"127.0.0.1:$OURS" "$opcode" >"$SCRATCH/relay.out" 2>&1 &
	RELAY_PID=$!
	wait_for 5 grep -q '^ready pid=' "$SCRATCH/relay.out" || fail "the relay did not start: $(cat "$SCRATCH/relay.out")"
	pid=$(sed -n 's/^ready pid=\([0-9]*\)$/\1/p' "$SCRATCH/relay.out")
	timeout 30 docker exec -u "$TSIG_ME" "$CONTAINER" sh -c "$snapshot" sh "$pid" |
		python3 "$here/sockets.py" --who relay --expect "$SECOND" --udp-only >/dev/null ||
		fail "the relay listens beyond loopback, or not on 127.0.0.1:$SECOND"
}

# The octets that the relay captured, in CAPTURED, once it ended. It runs in the shell of the run,
# not in a subshell, which could not wait for the relay.
tsig_captured() {
	wait "$RELAY_PID" || fail "the relay ended with a failure: $(cat "$SCRATCH/relay.out")"
	RELAY_PID=""
	CAPTURED=$(sed -n 's/^captured \([0-9a-f]*\)$/\1/p' "$SCRATCH/relay.out")
}

# The replay of a captured update, and the control of a captured query.
tsig_replay() {
	local algorithm=$1 zone key secret hash size query update said serial id
	zone=$(tsig_ours "$algorithm")
	key=$(tsig_key "$algorithm")
	secret=${TSIG_SECRET[$algorithm]}
	hash=$(tsig_hash "$algorithm")
	size=$(tsig_mac_len "$algorithm")
	# 1: the control query, captured first.
	tsig_relay query
	said=$(tsig_dig -b 127.0.0.1 -p "$SECOND" @127.0.0.1 -y "$algorithm:$key:$secret" +norec "$zone" SOA)
	tsig_took "$said" "$algorithm: the query through the relay" NOERROR "$hash" "$size"
	tsig_captured
	query=$CAPTURED
	[ -n "$query" ] || fail "$algorithm: the relay captured no query"
	# 2: the update, through the relay.
	tsig_relay update
	said=$(echo "update add replayed.$zone. 300 IN A 192.0.2.1" |
		tsig_nsupdate "$SECOND" 127.0.0.1 "$zone" -y "$algorithm:$key:$secret") ||
		fail "$algorithm: the update through the relay failed: $said"
	tsig_captured
	update=$CAPTURED
	[ -n "$update" ] || fail "$algorithm: the relay captured no update"
	[ "$(tsig_dig -p "$OURS" @127.0.0.1 +short "replayed.$zone" A)" = 192.0.2.1 ] ||
		fail "$algorithm: this server does not answer the record of the update"
	# 3: the record goes.
	said=$(echo "update delete replayed.$zone. A" | tsig_nsupdate "$OURS" 127.0.0.1 "$zone" -y "$algorithm:$key:$secret") ||
		fail "$algorithm: the delete failed: $said"
	tsig_gone "replayed.$zone" "$algorithm: after the delete"
	serial=$(serial_of "$OURS" "$zone")
	# 4: the captured update again, then with another header ID: BADTIME, and the record stays gone.
	id=$((16#${update:0:4}))
	said=$(tsig_tool "$(tsig_key_line "$algorithm" "$hash")" again "$update" "127.0.0.1:$OURS")
	[ "$said" = "id=$id rcode=NOTAUTH tsig=BADTIME alg=$hash. mac=$size checked" ] ||
		fail "$algorithm: the replay of the update got '$said', not a signed BADTIME"
	said=$(tsig_tool "$(tsig_key_line "$algorithm" "$hash")" again "$update" "127.0.0.1:$OURS" new-id)
	[[ $said == "id="*" rcode=NOTAUTH tsig=BADTIME alg=$hash. mac=$size checked" ]] && [ "${said%% *}" != "id=$id" ] ||
		fail "$algorithm: the replay of the update with another ID got '$said', not a signed BADTIME to another ID than $id"
	tsig_gone "replayed.$zone" "$algorithm: after the replay"
	[ "$(serial_of "$OURS" "$zone")" = "$serial" ] || fail "$algorithm: the replay moved the serial of $zone"
	# 5: the older query again passes: a query meets the window of its time alone.
	said=$(tsig_tool "$(tsig_key_line "$algorithm" "$hash")" again "$query" "127.0.0.1:$OURS")
	[ "$said" = "id=$((16#${query:0:4})) rcode=NOERROR tsig=NOERROR alg=$hash. mac=$size checked" ] ||
		fail "$algorithm: the query sent again got '$said', not a signed answer"
	echo "$algorithm: a replayed update gets BADTIME, also with another ID, and a replayed query is answered"
}

# A name that this server answers NXDOMAIN with AA.
tsig_gone() {
	local said
	said=$(tsig_dig -p "$OURS" @127.0.0.1 +norec "$1" A)
	[ "$(tsig_status "$said")" = NXDOMAIN ] && tsig_aa "$said" || fail "$2, $1 is not NXDOMAIN with AA: $said"
}

# NOTIFY in: a change of a zone of BIND comes here by its NOTIFY, signed by the key, and an IXFR.
tsig_notify_in() {
	local algorithm=$1 zone key id serial from said
	zone=$(tsig_theirs "$algorithm")
	key=$(tsig_key "$algorithm")
	id=${zone//./-}
	serial=$(serial_of "$THEIRS" "$zone")
	# The clock starts before the update, so a load in the same second counts as after it.
	from=$(date +%s)
	said=$(echo "update add notified.$zone. 300 IN A 192.0.2.7" | tsig_nsupdate "$THEIRS" 127.0.0.1 "$zone") ||
		fail "BIND did not take the update of $zone: $said"
	wait_for 5 serial_not "$THEIRS" "$zone" "$serial" || fail "the update did not move the serial of $zone on BIND"
	serial=$(serial_of "$THEIRS" "$zone")
	wait_for $((from + NOTIFIED_WAIT - $(date +%s))) serial_is "$OURS" "$zone" "$serial" ||
		fail "this server held serial '$(serial_of "$OURS" "$zone")' of $zone, not $serial, $NOTIFIED_WAIT seconds after the update"
	wait_for 5 loaded_after "$id" "$serial" "$from" || fail "this server wrote no row of the load of $zone at $serial"
	[ "$(row_field "$id" secondary.last_try.transfer)" = ixfr ] ||
		fail "the change of $zone came by '$(row_field "$id" secondary.last_try.transfer)', not IXFR"
	wait_for 5 log_line_has "transfer of '$zone/IN': IXFR started" "TSIG $key" ||
		fail "BIND logged no IXFR of $zone signed by $key"
	echo "$algorithm: the NOTIFY of BIND, signed by $key, brought $zone to serial $serial by IXFR, $(($(date +%s) - from)) whole seconds after the update"
}

# The wire name of a truncated form, at BIND and here.
tsig_wire_name() {
	local algorithm=$1 hash size said line
	hash=$(tsig_hash "$algorithm")
	size=$(tsig_mac_len "$algorithm")
	said=$(tsig_dig -p "$THEIRS" @127.0.0.1 -y "$algorithm:$(tsig_key "$algorithm"):${TSIG_SECRET[$algorithm]}" \
		+norec "$(tsig_theirs "$algorithm")" SOA)
	tsig_took "$said" "$algorithm: BIND signs" NOERROR "$hash" "$size"
	line="$algorithm: dig and BIND sign as $hash. with $size octets"
	# dnspython has no name of hmac-sha1-96, which is no name on the wire.
	if [ "$algorithm" != hmac-sha1-96 ]; then
		said=$(tsig_tool "$(tsig_key_line "$algorithm" "$algorithm")" probe "$(tsig_ours "$algorithm")" "127.0.0.1:$OURS")
		[ "$said" = "rcode=NOERROR tsig=NOERROR alg=$algorithm. mac=$size checked" ] ||
			fail "$algorithm: this server answered the name $algorithm with '$said'"
		said=$(tsig_tool "$(tsig_key_line "$algorithm" "$algorithm")" probe "$(tsig_theirs "$algorithm")" "127.0.0.1:$THEIRS")
		# shellcheck disable=SC2059
		[ -n "$said" ] && [ "$said" = "$(printf "$TSIG_PIN" "$algorithm")" ] ||
			fail "$algorithm: $(timeout 30 docker exec "$CONTAINER" named -v) answered the name $algorithm with '$said', not '$(printf "$TSIG_PIN" "$algorithm")'"
		line="$line; under the name $algorithm, this server answers and BIND says $said"
	fi
	echo "$line"
}

tsig_checks() {
	local algorithm
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		tsig_tools "$algorithm"
	done
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		tsig_replay "$algorithm"
	done
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		tsig_notify_in "$algorithm"
	done
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		[ "$algorithm" = "$(tsig_hash "$algorithm")" ] || tsig_wire_name "$algorithm"
	done
}
