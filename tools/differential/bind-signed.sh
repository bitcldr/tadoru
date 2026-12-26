# shellcheck shell=bash
# The --bind-signed run of run.sh: BIND signs two zones, one with NSEC and one with NSEC3, and is
# their primary. This server holds the parent of both with their DS records, is a secondary of both,
# and sends them on to a second BIND. run.sh reads this file after bind-primary.sh, whose helpers it
# takes, and calls bind_signed once the options are known. It needs the variables of run.sh: here,
# BINARY, OURS, THEIRS, SECOND, BASE, IMAGE, CONTAINER, SECOND_CONTAINER, SCRATCH, PID, WAIT,
# NOTIFIED_WAIT, and SIGNED_RUN: empty for the run, `torn` for its control.
# tools/differential/README.md says what each step checks.

# The image of BIND with its tools, which signs the zones and has delv. --tsig builds the same one.
SIGNED_TOOLS="tadoru-differential-tsig"
# The parent, which this server holds as primary, and its two signed children.
SIGNED_PARENT=signed.example
SIGNED_ZONES=(nsec.signed.example nsec3.signed.example)
# The serial of the first signed version, and of the one with new signatures alone.
SIGNED_FIRST=2026122601
SIGNED_NEXT=2026122602

# Run a tool of BIND in a container with no network, on the directory of the zones, as the user of
# the run. The container has the name of the second BIND, which starts after each such run, so stop() removes it
# where the run ends early.
signed_tool() {
	local tool=$1
	shift
	timeout -k 5 60 docker run --rm --init --name "$SECOND_CONTAINER" --network none \
		-u "$(id -u):$(id -g)" -v "$SCRATCH/signed:/zones" -w /zones \
		--entrypoint "$tool" "$SIGNED_TOOLS" "$@"
}

# Sign the zone ZONE at SERIAL into the file OUT, with signatures that end in DAYS days. The records
# and the keys stay, so two versions differ in the SOA record and in the signatures alone.
sign_zone() {
	local zone=$1 serial=$2 days=$3 out=$4 chain=()
	[ "$zone" != nsec3.signed.example ] || chain=(-3 - -H 0)
	{
		echo '$TTL 300'
		echo "@ IN SOA ns1 hostmaster $serial 86400 600 604800 300"
		cat "$here/signed/body.zone"
		cat "$SCRATCH/signed/$zone.keys"
	} >"$SCRATCH/signed/$zone.plain"
	signed_tool dnssec-signzone -q -z ${chain[@]+"${chain[@]}"} -s now-3600 -e "now+$((days * 86400))" \
		-o "$zone" -f "$out" "$zone.plain" >/dev/null || die "BIND did not sign $zone"
}

# The named.conf of a BIND of the run. ROLE is `primary` for the first, which serves the files and
# notifies this server, and `second` for the secondary that follows this server.
write_signed_conf() {
	local role=$1 file=$2 zone port=$THEIRS
	[ "$role" = primary ] || port=$SECOND
	{
		echo 'options {'
		echo '    directory "/var/cache/bind";'
		echo "    listen-on port $port { 127.0.0.1; };"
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
		if [ "$role" = primary ]; then
			echo '    notify explicit;'
			echo "    also-notify { 127.0.0.1 port $OURS; };"
			# A new file gives the differences to the one before it, so BIND answers IXFR.
			echo '    ixfr-from-differences yes;'
		else
			echo '    notify no;'
		fi
		echo '};'
		echo 'controls { };'
		for zone in "${SIGNED_ZONES[@]}"; do
			if [ "$role" = primary ]; then
				# The directory of the zones is read only there, so the journal stands elsewhere.
				echo "zone \"$zone\" { type primary; file \"/zones/$zone.zone\"; journal \"$zone.jnl\"; };"
			else
				echo "zone \"$zone\" { type secondary; primaries { 127.0.0.1 port $OURS; }; };"
			fi
		done
	} >"$file"
	chmod 644 "$file"
}

# Start this server on the roots of the run, and wait until it answers for the parent.
start_ours() {
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >>"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!
	wait_for "$WAIT" holds "$OURS" "$SIGNED_PARENT" || fail "this server does not serve $SIGNED_PARENT"
}

# The types of the records in the differences from the serial FROM of ZONE, which the server on PORT
# sends: each type once, on one line. A whole zone has other types too.
difference_types() {
	dig +noall +answer +onesoa +time=5 +tries=1 @127.0.0.1 -p "$1" "$2" "IXFR=$3" 2>/dev/null |
		awk 'NF > 4 && $0 !~ /^;/ { print $4 }' | sort -u | paste -sd ' ' -
}

# delv takes the answer of the server on PORT, with the key of ZONE as its one trust anchor. WANT is
# the first line of its report.
validates() {
	local port=$1 zone=$2 name=$3 rtype=$4 want=$5 said
	said=$(timeout -k 5 60 docker run --rm --init --network host -v "$SCRATCH/signed:/zones:ro" \
		--entrypoint delv "$SIGNED_TOOLS" -4 @127.0.0.1 -p "$port" -a "/zones/$zone.anchor" \
		"+root=$zone" "$name" "$rtype" 2>&1) || true
	grep -qx -- "$want" <<<"$said" || {
		echo "$said" >&2
		fail "delv does not take $name $rtype from 127.0.0.1:$port: no line '$want'"
	}
}

# A signed zone is loaded: it serves, its copy is fresh, and its row names the chain.
signed_loaded() {
	local zone=$1 id=${1//./-} chain=${1%%.*}
	wait_for "$WAIT" holds "$OURS" "$zone" ||
		fail "this server did not load $zone within $WAIT seconds: '$(row_field "$id" secondary.last_try.detail)'"
	wait_for 5 state_is "$id" fresh || fail "the copy of $zone is not fresh"
	[ "$(row_field "$id" secondary.copy.denial)" = "$chain" ] ||
		fail "the copy of $zone says the chain '$(row_field "$id" secondary.copy.denial)'"
}

# The answers of this server and of the BIND on PORT to each question of signed/questions.txt.
signed_compare() {
	local port=$1 zone
	for zone in "${SIGNED_ZONES[@]}"; do
		python3 "$here/compare.py" --ours "127.0.0.1:$OURS" --theirs "127.0.0.1:$port" \
			--questions "$here/signed/questions.txt" --origin "$zone" ||
			fail "the answers for $zone differ from those of the BIND on 127.0.0.1:$port"
	done
}

bind_signed() {
	local build zone id key ds port end nsec=${SIGNED_ZONES[0]} nsec3=${SIGNED_ZONES[1]}
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	[ "$SECOND" != "$OURS" ] && [ "$SECOND" != "$THEIRS" ] ||
		die "--second is a port of the other servers of the run"
	answers "$SECOND" && die "something already answers on 127.0.0.1:$SECOND. Stop it, or move the port"
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	# A build that pulls and installs gets 15 minutes.
	timeout 900 "${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
	timeout 900 docker build -q -t "$SIGNED_TOOLS" --build-arg "IMAGE=$IMAGE" "$here/tsig-record" >/dev/null ||
		die "the image of the tools did not build"

	# The keys, one for each zone, its DS record and its anchor for delv. Then the first version.
	mkdir -p "$SCRATCH/signed" "$SCRATCH/config" "$SCRATCH/state" "$SCRATCH/run"
	cp -R "$here/config/." "$SCRATCH/config/"
	mkdir -p "$SCRATCH/config/zones/${SIGNED_PARENT//./-}"
	{
		echo '$TTL 300'
		echo "@ IN SOA ns1 hostmaster 1 3600 600 604800 300"
		echo "@ IN NS ns1"
		echo "ns1 IN A 192.0.2.1"
	} >"$SCRATCH/config/zones/${SIGNED_PARENT//./-}/records.zone"
	echo "name = \"$SIGNED_PARENT\"" >"$SCRATCH/config/zones/${SIGNED_PARENT//./-}/zone.toml"
	for zone in "${SIGNED_ZONES[@]}"; do
		key=$(signed_tool dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$zone") || die "BIND made no key of $zone"
		grep -v '^;' "$SCRATCH/signed/$key.key" >"$SCRATCH/signed/$zone.keys"
		ds=$(signed_tool dnssec-dsfromkey -2 "$key") || die "BIND made no DS record of $zone"
		{
			echo "$zone. IN NS ns1.$zone."
			echo "ns1.$zone. IN A 192.0.2.10"
			echo "$ds"
		} >>"$SCRATCH/config/zones/${SIGNED_PARENT//./-}/records.zone"
		awk -v zone="$zone" '{ printf "trust-anchors { \"%s\" static-key %s %s %s \"", zone, $4, $5, $6
			for (at = 7; at <= NF; at++) printf "%s", $at; print "\"; };" }' \
			"$SCRATCH/signed/$zone.keys" >"$SCRATCH/signed/$zone.anchor"
		sign_zone "$zone" "$SIGNED_FIRST" 20 "$zone.zone"
		sign_zone "$zone" "$SIGNED_NEXT" 25 "$zone.next"
	done
	if [ "$SIGNED_RUN" = torn ]; then
		# One NSEC record goes, with its signature. The file has one record to a line.
		signed_tool named-checkzone -q -D -o "$nsec.flat" "$nsec" "$nsec.zone" ||
			die "named-checkzone does not read $nsec"
		awk -v owner="www.$nsec." '!($1 == owner && ($4 == "NSEC" || ($4 == "RRSIG" && $5 == "NSEC")))' \
			"$SCRATCH/signed/$nsec.flat" >"$SCRATCH/signed/$nsec.torn"
		[ $(($(wc -l <"$SCRATCH/signed/$nsec.flat") - $(wc -l <"$SCRATCH/signed/$nsec.torn"))) = 2 ] ||
			die "the control took out other than one NSEC record and its signature"
		mv "$SCRATCH/signed/$nsec.torn" "$SCRATCH/signed/$nsec.zone"
	fi
	chmod -R a+rX "$SCRATCH/signed"
	chmod go-rwx "$SCRATCH"/signed/*.private

	write_signed_conf primary "$SCRATCH/named-first.conf"
	write_signed_conf second "$SCRATCH/named-second.conf"
	start_bind "$CONTAINER" "$SCRATCH/named-first.conf" -v "$SCRATCH/signed:/zones:ro"
	for zone in "${SIGNED_ZONES[@]}"; do
		wait_for "$WAIT" holds "$THEIRS" "$zone" || fail "the first BIND did not serve $zone"
	done

	# This server: the fixture configuration, the parent, and a secondary of each zone with no key of
	# zonemd, so it asks the parent for the DS records. The clock counts as confirmed at once.
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
	rm -f "$SCRATCH/config/node.toml.orig"
	grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
		die "the listen line of config/node.toml did not take the port"
	printf 'outbound_addresses = ["127.0.0.1"]\nclock_grace_minutes = 0\n' >>"$SCRATCH/config/node.toml"
	for zone in "${SIGNED_ZONES[@]}"; do
		mkdir -p "$SCRATCH/config/zones/${zone//./-}"
		{
			echo "name = \"$zone\""
			echo 'kind = "secondary"'
			echo "primaries = [\"127.0.0.1:$THEIRS\"]"
			echo "notify = [\"127.0.0.1:$SECOND\"]"
			echo
			echo '[[transfer.allow]]'
			echo 'from = ["127.0.0.1"]'
		} >"$SCRATCH/config/zones/${zone//./-}/zone.toml"
	done
	start_ours

	signed_loaded "$nsec3"
	if [ "$SIGNED_RUN" = torn ]; then
		id=${nsec//./-}
		wait_for "$WAIT" last_try_names "$id" 'no whole chain of denial' ||
			fail "the control failed: the last try of $nsec says '$(row_field "$id" secondary.last_try.detail)'"
		[ "$(row_field "$id" secondary.state)" = unloaded ] || fail "the copy of $nsec is not unloaded"
		[ "$(status_of "$OURS" "$nsec")" = SERVFAIL ] || fail "this server does not answer SERVFAIL for $nsec"
		echo "the control holds: with one NSEC record less, $nsec stays unloaded, $nsec3 loads,"
		echo "and the last try says: $(row_field "$id" secondary.last_try.detail)"
		return
	fi
	signed_loaded "$nsec"
	start_bind "$SECOND_CONTAINER" "$SCRATCH/named-second.conf"
	for zone in "${SIGNED_ZONES[@]}"; do
		wait_for "$WAIT" holds "$SECOND" "$zone" || fail "the second BIND did not load $zone"
		for port in "$THEIRS" "$OURS" "$SECOND"; do
			serial_is "$port" "$zone" "$SIGNED_FIRST" || fail "127.0.0.1:$port does not hold serial $SIGNED_FIRST of $zone"
		done
		echo "$zone: serial $SIGNED_FIRST at BIND, at this server and at the second BIND"
	done
	only_loopback

	# New signatures alone. The REFRESH is a day, so only a NOTIFY brings them, over each leg. This
	# server sends one address two of them at once and then one in 15 seconds. The two zones used
	# the first two at the start, so the last one of the change can take 30 seconds.
	for zone in "${SIGNED_ZONES[@]}"; do mv "$SCRATCH/signed/$zone.next" "$SCRATCH/signed/$zone.zone"; done
	docker kill -s HUP "$CONTAINER" >/dev/null || fail "BIND took no signal"
	end=$(($(date +%s) + NOTIFIED_WAIT + 35))
	for zone in "${SIGNED_ZONES[@]}"; do
		id=${zone//./-}
		for port in "$THEIRS" "$OURS" "$SECOND"; do
			while ! serial_is "$port" "$zone" "$SIGNED_NEXT"; do
				[ "$(date +%s)" -lt "$end" ] ||
					fail "127.0.0.1:$port holds serial '$(serial_of "$port" "$zone")' of $zone, not $SIGNED_NEXT: '$(row_field "$id" secondary.last_try.detail)'"
				sleep 0.2
			done
		done
		# The logs say which kind each leg was, because a primary can answer IXFR with the whole zone.
		log_has "$CONTAINER" "transfer of '$zone/IN': IXFR started \\(serial $SIGNED_FIRST -> $SIGNED_NEXT\\)" ||
			fail "the first BIND logged no IXFR of $zone"
		! log_has "$CONTAINER" "transfer of '$zone/IN': AXFR-style IXFR started" ||
			fail "the first BIND answered the IXFR of $zone with the whole zone"
		grep -Eq "sent a zone transfer zone=$id .*kind=\"ixfr-incremental\" from=$SIGNED_FIRST" "$SCRATCH/tadoru.log" ||
			fail "this server logged no incremental IXFR of $zone to the second BIND"
		for port in "$THEIRS" "$OURS"; do
			[ "$(difference_types "$port" "$zone" "$SIGNED_FIRST")" = "RRSIG SOA" ] ||
				fail "the differences of $zone at 127.0.0.1:$port hold the types '$(difference_types "$port" "$zone" "$SIGNED_FIRST")', not RRSIG and SOA alone"
		done
		echo "$zone: serial $SIGNED_NEXT over both legs by IXFR, with SOA and RRSIG records alone"
	done

	# This server starts again and answers from its files: the first BIND is stopped for that time.
	kill "$PID"
	wait "$PID" || fail "this server did not stop well"
	docker stop -t 2 "$CONTAINER" >/dev/null || fail "BIND did not stop"
	start_ours
	for zone in "${SIGNED_ZONES[@]}"; do
		wait_for "$WAIT" serial_is "$OURS" "$zone" "$SIGNED_NEXT" ||
			fail "this server does not serve $zone after its restart"
		validates "$OURS" "$zone" "www.$zone" A "; fully validated"
		validates "$OURS" "$zone" "missing.$zone" A "; negative response, fully validated"
		validates "$OURS" "$zone" "www.$zone" TXT "; negative response, fully validated"
		validates "$OURS" "$zone" "any.wild.$zone" TXT "; fully validated"
		echo "$zone: delv takes the answers of this server after its restart, with BIND stopped"
	done
	docker start "$CONTAINER" >/dev/null || fail "BIND did not start again"
	for zone in "${SIGNED_ZONES[@]}"; do
		wait_for "$WAIT" serial_is "$THEIRS" "$zone" "$SIGNED_NEXT" || fail "BIND does not serve $zone again"
		validates "$THEIRS" "$zone" "missing.$zone" A "; negative response, fully validated"
	done
	signed_compare "$THEIRS"
	signed_compare "$SECOND"
	kill -0 "$PID" 2>/dev/null || fail "this server stopped"
}
