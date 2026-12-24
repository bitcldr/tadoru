# shellcheck shell=bash
# The --bind-zonemd run of run.sh: BIND is the primary of two small zones whose ZONEMD digest
# (RFC 8976) a tool that this server did not write makes, and this server is a secondary of both.
# run.sh reads this file after bind-primary.sh, whose helpers it takes, and calls bind_zonemd once
# the options are known. It needs the variables of run.sh: here, BINARY, OURS, THEIRS, BASE, IMAGE,
# CONTAINER, SECOND_CONTAINER, SCRATCH, PID, WAIT, and ZONEMD_RUN: empty for the run, `off` for its control.
# tools/differential/README.md says what each step checks.

# The image of BIND with its tools, which holds dnspython. --tsig builds the same one.
ZONEMD_TOOLS="tadoru-differential-tsig"
# The zones, by the file that zonemd/make.py writes for each, which is the id of the zone here.
ZONEMD_RIGHT=right.zonemd.test
ZONEMD_WRONG=wrong.zonemd.test

# The named.conf of BIND as the primary of the two zones, on loopback alone.
write_zonemd_conf() {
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
		echo "zone \"$ZONEMD_RIGHT\" { type primary; file \"/zones/right.zone\"; };"
		echo "zone \"$ZONEMD_WRONG\" { type primary; file \"/zones/wrong.zone\"; };"
	} >"$1"
	chmod 644 "$1"
}

# The copy of zone ID loaded, at the serial of BIND, with the outcome WANT of its verification.
zonemd_loaded() {
	local id=$1 zone=$2
	wait_for "$WAIT" holds "$OURS" "$zone" || fail "this server did not load $zone from BIND within $WAIT seconds"
	wait_for 5 state_is "$id" fresh || fail "the copy of $zone is not fresh"
	[ "$(serial_of "$OURS" "$zone")" = "$(serial_of "$THEIRS" "$zone")" ] ||
		fail "this server and BIND hold two serials of $zone"
}

bind_zonemd() {
	local build serial
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	# A build that pulls and installs gets 15 minutes.
	timeout 900 "${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
	timeout 900 docker build -q -t "$ZONEMD_TOOLS" --build-arg "IMAGE=$IMAGE" "$here/tsig-record" >/dev/null ||
		die "the image of the tools did not build"

	# The zones, written by the user of the run, in a container with no network.
	mkdir -p "$SCRATCH/zonemd"
	# python3 as the first process of a container takes no SIGTERM, so --init runs it below one that
	# passes the signal on. The container has the name of the second BIND, which this run does not
	# start, so stop() removes it where the run ends early.
	timeout -k 5 60 docker run --rm --init --name "$SECOND_CONTAINER" --network none -u "$(id -u):$(id -g)" \
		-v "$SCRATCH/zonemd:/zones" -v "$here/zonemd/make.py:/make.py:ro" \
		--entrypoint python3 "$ZONEMD_TOOLS" -I /make.py /zones ||
		die "dnspython did not make the two zones"
	chmod -R a+rX "$SCRATCH/zonemd"

	write_zonemd_conf "$SCRATCH/named-zonemd.conf"
	start_bind "$CONTAINER" "$SCRATCH/named-zonemd.conf" -v "$SCRATCH/zonemd:/zones:ro"
	for zone in "$ZONEMD_RIGHT" "$ZONEMD_WRONG"; do
		wait_for "$WAIT" holds "$THEIRS" "$zone" || fail "BIND did not serve $zone"
	done

	# This server: the fixture configuration, and a secondary of each zone, with no key of zonemd,
	# so the value of [zones] holds. The control turns the verification off.
	mkdir -p "$SCRATCH/config" "$SCRATCH/state" "$SCRATCH/run"
	cp -R "$here/config/." "$SCRATCH/config/"
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
	rm -f "$SCRATCH/config/node.toml.orig"
	grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
		die "the listen line of config/node.toml did not take the port"
	! grep -q '^outbound_addresses' "$SCRATCH/config/node.toml" ||
		die "config/node.toml names outbound_addresses already"
	echo 'outbound_addresses = ["127.0.0.1"]' >>"$SCRATCH/config/node.toml"
	for zone in "$ZONEMD_RIGHT" "$ZONEMD_WRONG"; do
		mkdir -p "$SCRATCH/config/zones/${zone//./-}"
		{
			echo "name = \"$zone\""
			echo 'kind = "secondary"'
			echo "primaries = [\"127.0.0.1:$THEIRS\"]"
			[ "$ZONEMD_RUN" != off ] || echo 'zonemd = "off"'
		} >"$SCRATCH/config/zones/${zone//./-}/zone.toml"
	done
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!

	docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who BIND --expect "$THEIRS" ||
		fail "BIND listens beyond loopback, or not on 127.0.0.1:$THEIRS"

	local right=${ZONEMD_RIGHT//./-} wrong=${ZONEMD_WRONG//./-}
	zonemd_loaded "$right" "$ZONEMD_RIGHT"
	sh -c "$snapshot" sh "$PID" | python3 "$here/sockets.py" --who "this server" --expect "$OURS" ||
		fail "this server listens beyond loopback, or not on 127.0.0.1:$OURS"

	if [ "$ZONEMD_RUN" = off ]; then
		zonemd_loaded "$wrong" "$ZONEMD_WRONG"
		[ -z "$(row_field "$wrong" secondary.verification.outcome)" ] ||
			fail "the control failed: with zonemd off, $ZONEMD_WRONG has a verification"
		echo "the control holds: with zonemd off, this server loaded $ZONEMD_WRONG, whose digest is wrong,"
		echo "at serial $(serial_of "$OURS" "$ZONEMD_WRONG"), and verified nothing."
		return
	fi

	[ "$(row_field "$right" secondary.verification.outcome)" = verified ] ||
		fail "the ZONEMD of $ZONEMD_RIGHT is '$(row_field "$right" secondary.verification.outcome)', not verified"
	serial=$(serial_of "$OURS" "$ZONEMD_RIGHT")
	echo "this server: $ZONEMD_RIGHT loaded at serial $serial, verification verified: $(row_field "$right" secondary.verification.detail)"

	wait_for "$WAIT" last_try_names "$wrong" 'zonemd: digest' ||
		fail "the last try of $ZONEMD_WRONG does not name its digest: '$(row_field "$wrong" secondary.last_try.detail)'"
	[ "$(row_field "$wrong" secondary.verification.outcome)" = refused ] &&
		[ "$(row_field "$wrong" secondary.verification.reason)" = digest ] ||
		fail "the verification of $ZONEMD_WRONG is '$(row_field "$wrong" secondary.verification.outcome)' with the reason '$(row_field "$wrong" secondary.verification.reason)', not refused for its digest"
	[ "$(row_field "$wrong" secondary.state)" = unloaded ] || fail "the copy of $ZONEMD_WRONG is not unloaded"
	[ -z "$(row_field "$wrong" secondary.copy.serial)" ] || fail "this server holds a copy of $ZONEMD_WRONG"
	[ "$(status_of "$OURS" "$ZONEMD_WRONG")" = SERVFAIL ] || fail "this server does not answer SERVFAIL for $ZONEMD_WRONG"
	# BIND sent the whole zone, so the refusal is that of its content.
	log_has "$CONTAINER" "transfer of '$ZONEMD_WRONG/IN': AXFR ended" ||
		fail "BIND logged no AXFR of $ZONEMD_WRONG that ended"
	echo "this server: $ZONEMD_WRONG stays unloaded and answers SERVFAIL, and the last try says: $(row_field "$wrong" secondary.last_try.detail)"
	kill -0 "$PID" 2>/dev/null || fail "this server stopped"
}
