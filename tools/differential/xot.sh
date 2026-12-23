# shellcheck shell=bash
# The --xot run of run.sh: zone transfers over TLS (XoT, RFC 9103) between this server and BIND 9.20,
# on loopback. run.sh reads this file after bind-primary.sh, whose helpers it takes, and calls
# xot_run once the options are known. It needs the variables of run.sh: here, BINARY, OURS, THEIRS,
# SECOND, TLS_OURS, TLS_THEIRS, IMAGE, CONTAINER, SECOND_CONTAINER, SCRATCH, PID, WAIT, ids, names,
# leave, DROPPED, NOTIFIED, NOTIFIED_WAIT. tools/differential/README.md says what each step checks.
#
# Every case is fixed here. BIND 9.20 has the `tls` block, the ALPN dot, the client certificate and
# the check of the primary, and the run asserts each, so a refusal of BIND fails the run (status 1)
# and no case is left out by what BIND does. BIND has no DoQ, so there is no QUIC case.
#
# Phase A: this server is the primary and BIND the secondary. Phase B: BIND is the primary and this
# server the secondary. One server of this kind runs in each phase, with a state root of its own.
#
# The certificate of this server is its own, from tls_self_signed, a leaf that signs itself. BIND
# trusts that file as its authority. The certificates of BIND, and the one that is wrong on
# purpose, come from openssl, into $SCRATCH/tls, which the container of BIND reads.

# The name of this server in its certificate, the names of the extra zones and of the keys.
XOT_NAME=ns1.xot.test
XOT_KEY=xot.key.test
XOT_BADKEY=xot.bad.test
XOT_KEY_ZONE=xotkey.test
XOT_BADKEY_ZONE=badkey.test
XOT_PIN_ZONE=wrongpin.test
XOT_CERT_ZONE=nocert.test
XOT_DOWN_ZONE=down.test
# The seconds a refusal gets to show, and the seconds a copy gets to follow a change.
XOT_DENY_WAIT=12
# The directory of the phase that runs, and its API socket.
XOT_DIR=""
XOT_PIN_BIND=""
XOT_PIN_WRONG=""
XOT_SECRET=""
XOT_SECRET_OTHER=""
XOT_OURS_PEM=""
XOT_NOTIFIED_NAME=""
XOT_DROPPED_NAME=""
XOT_TRIP_UDP_PID=""
XOT_TRIP_UDP_PID2=""
XOT_TRIP_TCP_PID=""

# The failure of the run: the logs of everything that runs, then the reason, with status 1.
fail() {
	echo "--- this server" >&2
	tail -40 "$XOT_DIR/tadoru.log" >&2 || true
	for name in "$CONTAINER" "$SECOND_CONTAINER"; do
		if docker inspect "$name" >/dev/null 2>&1; then
			echo "--- $name" >&2
			docker logs "$name" 2>&1 | grep -v 'built with' | tail -40 >&2 || true
		fi
	done
	echo "run.sh: $*" >&2
	exit 1
}

# The row of a zone is read from the socket of the phase that runs.
zone_row() {
	curl -s --max-time 5 --unix-socket "$XOT_DIR/run/api.sock" "http://localhost/api/zones/$1" || true
}

# This server, on the roots of the phase that runs.
xot_ours() {
	timeout 30 "$BINARY" --config-dir "$XOT_DIR/config" --state-dir "$XOT_DIR/state" \
		--runtime-dir "$XOT_DIR/run" "$@"
}

# The lines of the log of this server that match a pattern, as a number.
xot_logged() { grep -Ec -- "$1" "$XOT_DIR/tadoru.log" || true; }

# Whether the log of a container has a line, as a test for wait_for.
xot_bind_logged() { log_has "$1" "$2"; }

# The pin of a certificate or a key: the SHA-256 of its public key, in base64.
xot_pin() {
	openssl x509 -pubkey -noout -in "$1" | openssl pkey -pubin -outform der |
		openssl dgst -sha256 -binary | base64
}

# A certificate of BIND, or the wrong one, made here: a pair of keys of P-256 with the name in its
# SAN, for two days. The directory is read by the user of the container, and the scratch itself is
# not.
xot_make_certificate() {
	local file=$1 name=$2
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
		-keyout "$SCRATCH/tls/$file.key" -out "$SCRATCH/tls/$file.pem" -days 2 \
		-subj "/CN=$name" -addext "subjectAltName=DNS:$name,IP:127.0.0.1" 2>/dev/null ||
		die "openssl did not make the certificate $file"
	chmod 644 "$SCRATCH/tls/$file.key" "$SCRATCH/tls/$file.pem"
}

# The records of a zone that the fixture does not hold.
xot_zone_file() {
	local zone=$1 file=$2
	{
		echo '$TTL 300'
		echo "@ IN SOA ns.$zone. admin.$zone. ( 1 3600 600 604800 300 )"
		echo "@ IN NS ns.$zone."
		echo 'ns IN A 192.0.2.53'
		echo 'www IN A 192.0.2.80'
	} >"$file"
}

# Whether a TCP port of loopback has a listener.
xot_listening() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# The first lines of a config root of this server: the fixture configuration, on the ports of the
# run. With TLS, the certificate of its own, named $XOT_NAME.
xot_write_node() {
	local tls=$1
	mkdir -p "$XOT_DIR/config" "$XOT_DIR/state" "$XOT_DIR/run"
	cp -R "$here/config/." "$XOT_DIR/config/"
	{
		echo "listen = [\"127.0.0.1:$OURS\"]"
		[ -z "$tls" ] || echo "tls_listen = [\"127.0.0.1:$TLS_OURS\"]"
		[ -z "$tls" ] || echo 'tls_self_signed = true'
		[ -z "$tls" ] || echo "tls_server_name = \"$XOT_NAME\""
		echo 'allow_recursion = ["127.0.0.0/8", "::1/128"]'
		echo 'metrics_listen = ""'
		echo 'outbound_addresses = ["127.0.0.1"]'
	} >"$XOT_DIR/config/node.toml"
}

# Start this server on the config root of the phase, and wait for the socket of its API.
xot_start_ours() {
	"$BINARY" --config-dir "$XOT_DIR/config" --state-dir "$XOT_DIR/state" \
		--runtime-dir "$XOT_DIR/run" >"$XOT_DIR/tadoru.log" 2>&1 &
	PID=$!
	wait_for 20 test -S "$XOT_DIR/run/api.sock" || fail "this server did not open its API socket"
}

# Stop this server, and wait for it.
xot_stop_ours() {
	if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
		kill "$PID" 2>/dev/null || true
		wait "$PID" 2>/dev/null || true
	fi
	PID=""
}

# The key of TSIG in this server: its name, its secret and the algorithm of its default.
xot_add_key() {
	local said
	said=$(printf '%s\n' "$2" | xot_ours tsig add "$1" --algorithm hmac-sha256 --secret-file - 2>&1) ||
		fail "tadoru tsig add $1 failed: $said"
}

# The options of a named.conf: loopback alone, on the plain port PORT, the addresses of the
# transfers and the NOTIFY the one that this server knows, and no control channel. EXTRA lines go
# inside.
xot_bind_options() {
	local port=$1 extra=$2
	echo 'options {'
	echo '    directory "/var/cache/bind";'
	echo "    listen-on port $port { 127.0.0.1; };"
	[ -z "$extra" ] || printf '%s\n' "$extra"
	echo '    listen-on-v6 { none; };'
	echo '    query-source address 127.0.0.1;'
	echo '    transfer-source 127.0.0.1;'
	echo '    notify-source 127.0.0.1;'
	echo '    recursion no;'
	echo '    minimal-responses no-auth;'
	echo '    dnssec-validation no;'
	echo '    session-keyfile none;'
	echo '    allow-query { any; };'
	echo '    notify explicit;'
	echo '};'
	echo 'controls { };'
}

# The tls block of BIND as a client of this server: it trusts the certificate of this server as its
# authority, checks the name, and takes TLS 1.3 alone. A CERT file and a KEY file make it show a
# client certificate. The authority is a file ($1.pem of $SCRATCH/tls).
xot_tls_client() {
	local block=$1 authority=$2 name=$3 shown=$4
	echo "tls $block {"
	echo "    ca-file \"/tls/$authority.pem\";"
	echo "    remote-hostname \"$name\";"
	echo '    protocols { TLSv1.3; };'
	[ -z "$shown" ] || echo "    cert-file \"/tls/$shown.pem\"; key-file \"/tls/$shown.key\";"
	echo '};'
}

# Start a container of BIND on a named.conf, in the network of the host, with the certificates.
xot_start_bind() {
	local container=$1 conf=$2
	shift 2
	chmod 644 "$conf"
	docker run -d --name "$container" --network host --cap-add SYS_PTRACE \
		-v "$conf:/etc/bind/named.conf:ro" -v "$SCRATCH/tls:/tls:ro" "$@" "$IMAGE" -4 >/dev/null ||
		die "the container $container did not start"
}

# Remove a container of BIND, and wait for its listeners to go.
xot_remove_bind() {
	docker rm -f "$1" >/dev/null 2>&1 || true
}

# Both servers of the phase listen on loopback alone: BIND on its plain port and the TLS ports of
# XOT_BIND_TLS, this server on its plain port and the TLS ports of XOT_OURS_TLS, each as arguments
# of sockets.py.
XOT_BIND_TLS=()
XOT_OURS_TLS=()
xot_loopback() {
	docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who "BIND ($1)" --expect "$THEIRS" ${XOT_BIND_TLS[@]+"${XOT_BIND_TLS[@]}"} ||
		fail "BIND listens beyond loopback, or not on its ports"
	sh -c "$snapshot" sh "$PID" |
		python3 "$here/sockets.py" --who "this server" --expect "$OURS" ${XOT_OURS_TLS[@]+"${XOT_OURS_TLS[@]}"} ||
		fail "this server listens beyond loopback, or not on its ports"
}

# The answers of both servers to every question of the fixture agree.
xot_compare() {
	echo
	echo "BIND: $(docker exec "$CONTAINER" named -v)"
	echo "this server: $("$BINARY" --version 2>/dev/null || echo "$BINARY")"
	python3 "$here/compare.py" --ours "127.0.0.1:$OURS" --theirs "127.0.0.1:$THEIRS" \
		--questions "$here/questions.txt" ${leave[@]+"${leave[@]}"} ||
		fail "the answers of this server and of BIND to questions.txt differ ($1)"
	echo
}

# ---- Phase A: this server is the primary, BIND is the secondary --------------------------------

# The config root of phase A: the zones of the fixture and the zone with a key, from 127.0.0.0/8
# over TLS alone. The zone of DROPPED also needs the client certificate of BIND. NOTIFIED notifies
# BIND. Each zone is a revision of its own.
xot_a_zones() {
	local at id name
	for at in "${!ids[@]}"; do
		id=${ids[$at]}
		name=${names[$at]}
		mkdir -p "$XOT_DIR/config/zones/$id"
		cp "$here/zones/$id/records.zone" "$XOT_DIR/config/zones/$id/records.zone"
		{
			echo "name = \"$name\""
			echo 'kind = "primary"'
			[ "$id" != "$NOTIFIED" ] || echo "notify = [\"127.0.0.1:$THEIRS\"]"
			echo
			echo '[[transfer.allow]]'
			echo 'from = ["127.0.0.0/8"]'
			echo 'encrypted = true'
			[ "$id" != "$DROPPED" ] || echo "client_certificate = [\"$XOT_PIN_BIND\"]"
		} >"$XOT_DIR/config/zones/$id/zone.toml"
	done
}

# The zone with a key: the transfer needs TLS, an address of 127.0.0.0/8 and the key.
xot_a_key_zone() {
	local id=${XOT_KEY_ZONE//./-}
	mkdir -p "$XOT_DIR/config/zones/$id"
	xot_zone_file "$XOT_KEY_ZONE" "$XOT_DIR/config/zones/$id/records.zone"
	{
		echo "name = \"$XOT_KEY_ZONE\""
		echo 'kind = "primary"'
		echo
		echo '[[transfer.allow]]'
		echo 'from = ["127.0.0.0/8"]'
		echo "key = ['$XOT_KEY']"
		echo 'encrypted = true'
	} >"$XOT_DIR/config/zones/$id/zone.toml"
}

# The named.conf of the BIND of phase A. The zone of each name is a secondary of this server over
# TLS, from an address of its own: 127.0.1.1 and so on, because this server lets one address start
# 6 transfers a minute.
xot_a_conf() {
	local at name number=1 shown
	{
		xot_bind_options "$THEIRS" ''
		xot_tls_client tadoru ours "$XOT_NAME" ''
		xot_tls_client tadoru-client ours "$XOT_NAME" bind
		echo "key \"$XOT_KEY\" { algorithm hmac-sha256; secret \"$XOT_SECRET\"; };"
		for at in "${!ids[@]}"; do
			name=${names[$at]}
			shown=tadoru
			[ "${ids[$at]}" != "$DROPPED" ] || shown=tadoru-client
			echo "zone \"$name\" { type secondary; transfer-source 127.0.$number.1;" \
				"primaries { 127.0.0.1 port $TLS_OURS tls $shown; }; };"
			number=$((number + 1))
		done
		echo "zone \"$XOT_KEY_ZONE\" { type secondary; transfer-source 127.0.$number.1;" \
			"primaries { 127.0.0.1 port $TLS_OURS key \"$XOT_KEY\" tls tadoru; }; };"
	} >"$SCRATCH/named-a.conf"
}

# The named.conf of a BIND that must load nothing. Each zone is a secondary of this server that
# fails in its own way, from an address of its own. KIND names the group:
#   wrong: the certificate of this server is checked against the wrong authority, the zone of the
#          DROPPED client certificate shows none, and the zone with a key has another secret;
#   plain: the zone of NOTIFIED asks for plain TCP, and the zone with a key shows no key.
xot_a_deny_conf() {
	local kind=$1
	{
		xot_bind_options "$SECOND" ''
		xot_tls_client tadoru ours "$XOT_NAME" ''
		xot_tls_client tadoru-wrong wrong "$XOT_NAME" ''
		echo "key \"$XOT_KEY\" { algorithm hmac-sha256; secret \"$XOT_SECRET_OTHER\"; };"
		if [ "$kind" = wrong ]; then
			echo "zone \"$XOT_NOTIFIED_NAME\" { type secondary; transfer-source 127.0.11.1;" \
				"primaries { 127.0.0.1 port $TLS_OURS tls tadoru-wrong; }; };"
			echo "zone \"$XOT_DROPPED_NAME\" { type secondary; transfer-source 127.0.12.1;" \
				"primaries { 127.0.0.1 port $TLS_OURS tls tadoru; }; };"
			echo "zone \"$XOT_KEY_ZONE\" { type secondary; transfer-source 127.0.13.1;" \
				"primaries { 127.0.0.1 port $TLS_OURS key \"$XOT_KEY\" tls tadoru; }; };"
		else
			echo "zone \"$XOT_NOTIFIED_NAME\" { type secondary; transfer-source 127.0.14.1;" \
				"primaries { 127.0.0.1 port $OURS; }; };"
			echo "zone \"$XOT_KEY_ZONE\" { type secondary; transfer-source 127.0.15.1;" \
				"primaries { 127.0.0.1 port $TLS_OURS tls tadoru; }; };"
		fi
	} >"$SCRATCH/named-deny.conf"
}

# What the log of this server holds about the transfers of phase A: each one on TLS, none in clear.
xot_a_sent() {
	local all tls
	all=$(xot_logged 'sent a zone transfer')
	tls=$(xot_logged 'sent a zone transfer .*transport="tls"')
	[ "$all" -gt 0 ] || fail "this server logged no transfer"
	[ "$all" -eq "$tls" ] || fail "this server sent $((all - tls)) of its $all transfers over a transport that is not TLS"
}

# A BIND that must load nothing: every zone stays unloaded for the time of the wait, its log says
# why, and this server logs no transfer to the address that BIND sends from.
#   $1 the zone, $2 the pattern of the log of BIND, $3 the address of BIND, $4 the reason, in words.
xot_denied() {
	local zone=$1 pattern=$2 address=$3 reason=$4
	wait_for "$XOT_DENY_WAIT" xot_bind_logged "$SECOND_CONTAINER" "$pattern" ||
		fail "BIND did not log '$reason' for $zone: expected the pattern $pattern"
	! holds "$SECOND" "$zone" || fail "BIND loaded $zone, which must be refused ($reason)"
	[ "$(xot_logged "sent a zone transfer .*client=$address ")" -eq 0 ] ||
		fail "this server sent a transfer of $zone to $address, which must be refused ($reason)"
	echo "denied: $zone: $reason"
}

# A client of this server that asks for a zone over TLS with dig, shows the certificate that FILE
# names (or none), and the code of its answer to an IXFR.
xot_dig_code() {
	local zone=$1 shown=$2 args=()
	if [ -n "$shown" ]; then
		args=("+tls-certfile=$SCRATCH/tls/$shown.pem" "+tls-keyfile=$SCRATCH/tls/$shown.key")
	fi
	dig +tls "+tls-ca=$XOT_OURS_PEM" "+tls-hostname=$XOT_NAME" +noall +comments +time=3 +tries=1 \
		"${args[@]}" @127.0.0.1 -p "$TLS_OURS" "$zone" IXFR=0 2>&1 | sed -n 's/^.*status: \([A-Z]*\),.*$/\1/p'
}

xot_phase_a() {
	local at serial before after from took printed
	XOT_DIR="$SCRATCH/a"
	echo "== Phase A: this server is the primary over TLS, BIND is the secondary"
	xot_write_node tls
	xot_start_ours
	wait_for 20 test -f "$XOT_DIR/state/pki/self-signed/current" || fail "this server made no certificate of its own"
	# The state root is private, and the file `current` names the directory of the certificate. The
	# copy is what BIND, which runs as another user, reads as its authority.
	cp "$XOT_DIR/state/pki/self-signed/$(cat "$XOT_DIR/state/pki/self-signed/current")/chain.pem" "$SCRATCH/tls/ours.pem"
	chmod 644 "$SCRATCH/tls/ours.pem"
	XOT_OURS_PEM="$SCRATCH/tls/ours.pem"
	xot_add_key "$XOT_KEY" "$XOT_SECRET"
	xot_a_zones
	xot_a_key_zone
	for at in "${!ids[@]}"; do
		wait_for "$WAIT" holds "$OURS" "${names[$at]}" || fail "this server did not load ${names[$at]}"
	done
	wait_for "$WAIT" holds "$OURS" "$XOT_KEY_ZONE" || fail "this server did not load $XOT_KEY_ZONE"

	# Case 1, 3a and 4: BIND takes every zone over XoT. The zone of the client certificate needs
	# the certificate that BIND shows, and the zone with a key needs its key too.
	xot_a_conf
	xot_start_bind "$CONTAINER" "$SCRATCH/named-a.conf"
	for at in "${!names[@]}"; do
		wait_for "$WAIT" holds "$THEIRS" "${names[$at]}" || fail "BIND did not load ${names[$at]} over TLS from this server"
		serial=$(serial_of "$THEIRS" "${names[$at]}")
		[ -n "$serial" ] && [ "$serial" = "$(serial_of "$OURS" "${names[$at]}")" ] ||
			fail "BIND and this server hold two serials of ${names[$at]}"
		echo "BIND: ${names[$at]} copied over TLS at serial $serial"
	done
	wait_for "$WAIT" holds "$THEIRS" "$XOT_KEY_ZONE" || fail "BIND did not load $XOT_KEY_ZONE over TLS under its key"
	echo "BIND: $XOT_KEY_ZONE copied over TLS under the key $XOT_KEY"
	[ "$(grep -Fc "client_key=$XOT_PIN_BIND" "$XOT_DIR/tadoru.log" || true)" -ge 1 ] ||
		fail "this server logged no transfer to the client key of BIND, $XOT_PIN_BIND"
	xot_a_sent
	XOT_BIND_TLS=()
	XOT_OURS_TLS=(--expect-tcp "$TLS_OURS")
	xot_loopback secondary

	# Case 1: a change on this server reaches BIND by IXFR over TLS, brought by the NOTIFY. BIND
	# asks its SOA over TLS too, which the refresh of an hour shows: nothing else moves it.
	before=$(serial_of "$OURS" "$XOT_NOTIFIED_NAME")
	xot_ours zone change "$NOTIFIED" --add "xot-added.$XOT_NOTIFIED_NAME. $ADDED" >"$XOT_DIR/change.txt" 2>&1 ||
		{ cat "$XOT_DIR/change.txt" >&2; fail "this server did not take the change of $NOTIFIED"; }
	after=$(serial_of "$OURS" "$XOT_NOTIFIED_NAME")
	[ -n "$after" ] && [ "$after" != "$before" ] || fail "the change did not move the serial of $XOT_NOTIFIED_NAME"
	from=$(date +%s)
	wait_for "$NOTIFIED_WAIT" serial_is "$THEIRS" "$XOT_NOTIFIED_NAME" "$after" ||
		fail "BIND held serial '$(serial_of "$THEIRS" "$XOT_NOTIFIED_NAME")' of $XOT_NOTIFIED_NAME, not $after, $NOTIFIED_WAIT seconds after the change"
	took=$(($(date +%s) - from))
	wait_for 5 log_has "$CONTAINER" "zone $XOT_NOTIFIED_NAME/IN: notify from 127\\.0\\.0\\.1#[0-9]+: serial $after" ||
		fail "BIND logged no NOTIFY of serial $after of $XOT_NOTIFIED_NAME"
	[ "$(xot_logged "sent a zone transfer .*kind=\"ixfr-incremental\" from=$before")" -ge 1 ] ||
		fail "this server logged no IXFR over TLS from serial $before"
	[ "$(dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$THEIRS" "xot-added.$XOT_NOTIFIED_NAME" A || true)" = "${ADDED##* }" ] ||
		fail "BIND does not answer the record that the change added"
	xot_a_sent
	echo "BIND: $XOT_NOTIFIED_NAME moved from serial $before to $after by IXFR over TLS, $took whole seconds after the change"
	xot_compare "phase A"

	# Case 3a, the denials beside the pass: the client certificate that is wrong, or none, with dig.
	[ "$(xot_dig_code "$XOT_DROPPED_NAME" bind)" = NOERROR ] ||
		fail "dig over TLS with the certificate of BIND got no answer from $XOT_DROPPED_NAME"
	[ "$(xot_dig_code "$XOT_DROPPED_NAME" wrong)" = REFUSED ] ||
		fail "dig over TLS with the wrong certificate was not REFUSED for $XOT_DROPPED_NAME"
	[ "$(xot_dig_code "$XOT_DROPPED_NAME" '')" = REFUSED ] ||
		fail "dig over TLS with no certificate was not REFUSED for $XOT_DROPPED_NAME"
	echo "denied: $XOT_DROPPED_NAME: dig over TLS with the wrong certificate, and with none, got REFUSED beside NOERROR with the certificate of BIND"
	# Case 5a, the plain transfer: the same zone over plain TCP is refused with the reason in words.
	printed=$(dig +tcp +noall +comments +time=3 +tries=1 @127.0.0.1 -p "$OURS" "$XOT_NOTIFIED_NAME" IXFR=0 2>&1)
	grep -q 'status: REFUSED' <<<"$printed" && grep -Fq 'this zone transfers over TLS or QUIC alone' <<<"$printed" ||
		fail "a plain IXFR of $XOT_NOTIFIED_NAME was not REFUSED with the words of the rule: $printed"
	echo "denied: $XOT_NOTIFIED_NAME: a plain IXFR got REFUSED with 'this zone transfers over TLS or QUIC alone'"
	xot_remove_bind "$CONTAINER"

	# Case 1b, 3a and 4: BIND that fails in its own way loads nothing.
	xot_a_deny_conf wrong
	xot_start_bind "$SECOND_CONTAINER" "$SCRATCH/named-deny.conf"
	xot_denied "$XOT_NOTIFIED_NAME" "transfer of '$XOT_NOTIFIED_NAME/IN' from 127\\.0\\.0\\.1#$TLS_OURS: failed to connect: TLS peer certificate verification failed" \
		127.0.11.1 "BIND checks this server against the wrong authority"
	xot_denied "$XOT_DROPPED_NAME" "transfer of '$XOT_DROPPED_NAME/IN' from 127\\.0\\.0\\.1#$TLS_OURS: .*REFUSED" \
		127.0.12.1 "no client certificate, and the rule names one"
	xot_denied "$XOT_KEY_ZONE" "transfer of '$XOT_KEY_ZONE/IN' from 127\\.0\\.0\\.1#$TLS_OURS: .*(REFUSED|NOTAUTH|failed)" \
		127.0.13.1 "TLS is right and the secret of the key is not"
	xot_remove_bind "$SECOND_CONTAINER"
	xot_a_deny_conf plain
	xot_start_bind "$SECOND_CONTAINER" "$SCRATCH/named-deny.conf"
	xot_denied "$XOT_NOTIFIED_NAME" "transfer of '$XOT_NOTIFIED_NAME/IN' from 127\\.0\\.0\\.1#$OURS: .*REFUSED" \
		127.0.14.1 "a plain AXFR of a zone whose rules need TLS"
	xot_denied "$XOT_KEY_ZONE" "transfer of '$XOT_KEY_ZONE/IN' from 127\\.0\\.0\\.1#$TLS_OURS: .*REFUSED" \
		127.0.15.1 "TLS is right and the rule asks for a key that BIND does not sign with"
	xot_remove_bind "$SECOND_CONTAINER"
	xot_a_sent
	xot_stop_ours
}

# ---- Phase B: BIND is the primary, this server is the secondary --------------------------------

# The named.conf of the BIND of phase B: a plain listener for the questions and the updates, a TLS
# listener, and one that asks for the client certificate of this server. Its zones are the zones of
# the fixture and the extra ones. ALLOW names where each zone transfers: the TLS port, the port of
# mutual TLS, or the key on the first.
xot_b_conf() {
	local at name
	{
		xot_bind_options "$THEIRS" "    listen-on port $TLS_THEIRS tls bindtls { 127.0.0.1; };
    listen-on port $TLS_MTLS tls bindmtls { 127.0.0.1; };"
		echo 'tls bindtls { cert-file "/tls/bind.pem"; key-file "/tls/bind.key"; protocols { TLSv1.3; }; };'
		echo 'tls bindmtls { cert-file "/tls/bind.pem"; key-file "/tls/bind.key"; protocols { TLSv1.3; };'
		echo '    ca-file "/tls/ours-client.pem"; };'
		echo "key \"$XOT_KEY\" { algorithm hmac-sha256; secret \"$XOT_SECRET\"; };"
		echo "key \"$XOT_BADKEY\" { algorithm hmac-sha256; secret \"$XOT_SECRET_OTHER\"; };"
		for at in "${!ids[@]}"; do
			name=${names[$at]}
			if [ "${ids[$at]}" = "$DROPPED" ]; then
				xot_b_zone "$name" "${ids[$at]}" "port $TLS_MTLS transport tls { 127.0.0.1; }"
			else
				xot_b_zone "$name" "${ids[$at]}" "port $TLS_THEIRS transport tls { 127.0.0.1; }"
			fi
		done
		xot_b_zone "$XOT_KEY_ZONE" "$XOT_KEY_ZONE" "port $TLS_THEIRS transport tls { key \"$XOT_KEY\"; }"
		xot_b_zone "$XOT_BADKEY_ZONE" "$XOT_BADKEY_ZONE" "port $TLS_THEIRS transport tls { key \"$XOT_BADKEY\"; }"
		xot_b_zone "$XOT_PIN_ZONE" "$XOT_PIN_ZONE" "port $TLS_THEIRS transport tls { 127.0.0.1; }"
		xot_b_zone "$XOT_CERT_ZONE" "$XOT_CERT_ZONE" "port $TLS_MTLS transport tls { 127.0.0.1; }"
	} >"$SCRATCH/named-b.conf"
}

# One zone of the BIND of phase B: a primary that updates from 127.0.0.1, notifies this server and
# transfers where ALLOW says.
xot_b_zone() {
	echo "zone \"$1\" {"
	echo '    type primary;'
	echo "    file \"/zones/$2/records.zone\";"
	echo '    allow-update { 127.0.0.1; };'
	echo "    allow-transfer $3;"
	echo "    also-notify { 127.0.0.1 port $OURS; };"
	echo '};'
}

# A zone of this server that takes its copy from BIND over TLS: the entry, the pin, and the lines
# of ONE more key. The id of the zone is its name with dashes.
xot_b_zone_toml() {
	local zone=$1 port=$2 pin=$3 more=$4 id=${1//./-}
	mkdir -p "$XOT_DIR/config/zones/$id"
	{
		echo "name = \"$zone\""
		echo 'kind = "secondary"'
		echo "primaries = [\"tls://127.0.0.1:$port\"]"
		echo "primary_pins = [\"$pin\"]"
		[ -z "$more" ] || printf '%s\n' "$more"
	} >"$XOT_DIR/config/zones/$id/zone.toml"
}

# The last try of a zone names a reason, and the zone does not serve.
xot_b_refused() {
	local zone=$1 reason=$2 id=${1//./-}
	wait_for "$XOT_DENY_WAIT" last_try_names "$id" "$reason" ||
		fail "the last try of $zone says '$(row_field "$id" secondary.last_try.detail)', not $reason"
	[ "$(row_field "$id" secondary.last_try.outcome)" = failed ] ||
		fail "the last try of $zone is '$(row_field "$id" secondary.last_try.outcome)', not failed"
	! holds "$OURS" "$zone" || fail "this server serves $zone, which must be refused ($reason)"
	echo "denied: $zone: the last try says $(row_field "$id" secondary.last_try.detail)"
}

# The outcome of the last try of a zone, as a test for wait_for.
outcome_is() { [ "$(row_field "$1" secondary.last_try.outcome)" = "$2" ]; }

# What the tripwires saw: no datagram, and the first octet of each connection a TLS handshake.
xot_trip_read() {
	python3 -I -c '
import json, sys
seen = json.load(open(sys.argv[1]))
if seen["datagrams"]:
    sys.exit("%d datagrams of clear text" % seen["datagrams"])
bad = [octet for octet in seen["first_octets"] if octet != 0x16]
if bad:
    sys.exit("a connection began with %s, not a TLS handshake" % bad)
print("%d connections, every one a TLS handshake, %d datagrams" % (seen["connections"], seen["datagrams"]))
' "$1"
}

xot_phase_b() {
	local at id name before after took first printed row seen
	XOT_DIR="$SCRATCH/b"
	echo "== Phase B: BIND is the primary over TLS, this server is the secondary"
	xot_write_node ''
	xot_start_ours
	# The client identity of this node, and its certificate, which the listener of BIND with the
	# mutual TLS trusts as its authority.
	curl -s -X POST --unix-socket "$XOT_DIR/run/api.sock" -H 'content-type: application/json' -d '{}' \
		http://localhost/api/node/transfer-identity >/dev/null || fail "this server made no client identity"
	curl -s --unix-socket "$XOT_DIR/run/api.sock" http://localhost/api/node/transfer-identity |
		python3 -I -c 'import json, sys; sys.stdout.write(json.load(sys.stdin)["certificate"])' >"$SCRATCH/tls/ours-client.pem"
	chmod 644 "$SCRATCH/tls/ours-client.pem"
	grep -q 'BEGIN CERTIFICATE' "$SCRATCH/tls/ours-client.pem" || fail "the client identity route gave no certificate"
	xot_add_key "$XOT_KEY" "$XOT_SECRET"
	xot_add_key "$XOT_BADKEY" "$XOT_SECRET"

	# The files of BIND, a copy that it can write, and the zones that the fixture does not hold.
	for at in "${!ids[@]}"; do
		mkdir -p "$SCRATCH/first/${ids[$at]}"
		cp "$here/zones/${ids[$at]}/records.zone" "$SCRATCH/first/${ids[$at]}/records.zone"
	done
	for name in "$XOT_KEY_ZONE" "$XOT_BADKEY_ZONE" "$XOT_PIN_ZONE" "$XOT_CERT_ZONE"; do
		mkdir -p "$SCRATCH/first/$name"
		xot_zone_file "$name" "$SCRATCH/first/$name/records.zone"
	done
	chmod -R a+rwX "$SCRATCH/first"
	xot_b_conf
	# No datagram may reach a TLS port: a UDP tripwire waits on both, for the whole phase.
	python3 "$here/xot-tripwire.py" --port "$TLS_THEIRS" --udp-only --out "$SCRATCH/trip-udp-1.json" &
	XOT_TRIP_UDP_PID=$!
	python3 "$here/xot-tripwire.py" --port "$TLS_MTLS" --udp-only --out "$SCRATCH/trip-udp-2.json" &
	XOT_TRIP_UDP_PID2=$!
	xot_start_bind "$CONTAINER" "$SCRATCH/named-b.conf" -v "$SCRATCH/first:/zones"
	for at in "${!names[@]}"; do
		wait_for "$WAIT" holds "$THEIRS" "${names[$at]}" || fail "BIND did not serve ${names[$at]}"
	done

	# This server takes each zone. The zone of the client certificate shows the identity.
	for at in "${!ids[@]}"; do
		if [ "${ids[$at]}" = "$DROPPED" ]; then
			xot_b_zone_toml "${names[$at]}" "$TLS_MTLS" "$XOT_PIN_BIND" 'primary_client_certificate = true'
		else
			xot_b_zone_toml "${names[$at]}" "$TLS_THEIRS" "$XOT_PIN_BIND" ''
		fi
	done
	xot_b_zone_toml "$XOT_KEY_ZONE" "$TLS_THEIRS" "$XOT_PIN_BIND" "primary_key = \"$XOT_KEY\""
	xot_b_zone_toml "$XOT_BADKEY_ZONE" "$TLS_THEIRS" "$XOT_PIN_BIND" "primary_key = \"$XOT_BADKEY\""
	xot_b_zone_toml "$XOT_PIN_ZONE" "$TLS_THEIRS" "$XOT_PIN_WRONG" ''
	# The entry of mutual TLS, with the right pin and no client certificate.
	xot_b_zone_toml "$XOT_CERT_ZONE" "$TLS_MTLS" "$XOT_PIN_BIND" ''

	# Case 2, 3b and 4: the copies load by AXFR over TLS.
	for at in "${!ids[@]}"; do
		id=${ids[$at]}
		name=${names[$at]}
		wait_for "$WAIT" holds "$OURS" "$name" ||
			fail "this server did not load $name over TLS from BIND: $(row_field "$id" secondary.last_try.detail)"
		wait_for 5 state_is "$id" fresh || fail "the copy of $name is not fresh"
		[ "$(row_field "$id" secondary.last_try.transfer)" = axfr ] || fail "the first copy of $name did not come by AXFR"
		[ "$(serial_of "$OURS" "$name")" = "$(serial_of "$THEIRS" "$name")" ] || fail "this server and BIND hold two serials of $name"
		[ "$(xot_logged "loaded a copy of a zone zone=$id .*transport=\"tls\" transfer=Axfr")" -ge 1 ] ||
			fail "this server logged no copy of $name over TLS"
		echo "this server: $name copied by AXFR over TLS at serial $(serial_of "$OURS" "$name")"
	done
	wait_for "$WAIT" holds "$OURS" "$XOT_KEY_ZONE" ||
		fail "this server did not load $XOT_KEY_ZONE over TLS under its key: $(row_field "${XOT_KEY_ZONE//./-}" secondary.last_try.detail)"
	echo "this server: $XOT_KEY_ZONE copied over TLS under the key $XOT_KEY"
	wait_for 5 log_has "$CONTAINER" "/key $XOT_KEY \\($XOT_KEY_ZONE\\): transfer of '$XOT_KEY_ZONE/IN': AXFR ended" ||
		fail "BIND logged no transfer of $XOT_KEY_ZONE signed by $XOT_KEY"
	xot_loopback_b

	# Case 2: a change on BIND arrives by IXFR over TLS, brought by the NOTIFY within the time. The
	# refresh of the zone is an hour, so the NOTIFY did it.
	for at in "${!ids[@]}"; do
		[ "${ids[$at]}" != "$NOTIFIED" ] || { first=${names[$at]}; id=${ids[$at]}; }
	done
	before=$(serial_of "$THEIRS" "$first")
	echo "update add xot-ixfr.$first. 300 IN A 192.0.2.97" | update_first "$first"
	ADDED_AT=$(date +%s)
	wait_for 5 serial_not "$THEIRS" "$first" "$before" || fail "the update did not move the serial of $first"
	after=$(serial_of "$THEIRS" "$first")
	took=$(reach "$OURS" "$first" "$after" $((ADDED_AT + NOTIFIED_WAIT))) ||
		fail "this server held serial '$(serial_of "$OURS" "$first")' of $first, not $after, $NOTIFIED_WAIT seconds after the change"
	[ "$(row_field "$id" secondary.last_try.transfer)" = ixfr ] || fail "the change of $first did not come by IXFR"
	[ "$(xot_logged "loaded a copy of a zone zone=$id .*serial=Some\\($after\\) .*transport=\"tls\" transfer=Ixfr")" -ge 1 ] ||
		fail "this server logged no IXFR over TLS to serial $after"
	echo "this server: $first moved from serial $before to $after by IXFR over TLS, $took whole seconds after the change"
	xot_compare "phase B"

	# Case 5a: BIND does not give the zone over plain TCP when its rule says TLS.
	printed=$(dig +tcp +noall +comments +time=3 +tries=1 @127.0.0.1 -p "$THEIRS" "$first" IXFR=0 2>&1)
	grep -q 'status: REFUSED' <<<"$printed" || fail "a plain IXFR of $first from BIND was not REFUSED: $printed"
	echo "denied: $first: a plain IXFR from BIND got REFUSED, beside the copy over TLS"

	# Case 5b, 3b and 4: the zones that must not load, each with its reason.
	xot_b_refused "$XOT_PIN_ZONE" 'tls-pin'
	xot_b_refused "$XOT_CERT_ZONE" 'tls-client-certificate'
	xot_b_refused "$XOT_BADKEY_ZONE" 'tsig-badsig'
	wait_for 5 log_has "$CONTAINER" "request has invalid signature: TSIG $XOT_BADKEY: tsig verify failure \\(BADSIG\\)" ||
		fail "BIND logged no BADSIG of the key $XOT_BADKEY"
	[ "$(xot_logged "loaded a copy of a zone zone=${XOT_PIN_ZONE//./-}")" -eq 0 ] &&
		[ "$(xot_logged "loaded a copy of a zone zone=${XOT_CERT_ZONE//./-}")" -eq 0 ] &&
		[ "$(xot_logged "loaded a copy of a zone zone=${XOT_BADKEY_ZONE//./-}")" -eq 0 ] ||
		fail "this server loaded a copy that it must refuse"

	# Case 5c: BIND stopped. The tripwire takes its place, and a new zone starts a try at once. Every
	# connection must begin with a TLS handshake, also after the try failed and at the next one.
	xot_remove_bind "$CONTAINER"
	python3 "$here/xot-tripwire.py" --port "$TLS_THEIRS" --tcp-only --out "$SCRATCH/trip-tcp.json" &
	XOT_TRIP_TCP_PID=$!
	wait_for 10 test -s "$SCRATCH/trip-tcp.json" || fail "the tripwire did not listen on $TLS_THEIRS"
	xot_b_zone_toml "$XOT_DOWN_ZONE" "$TLS_THEIRS" "$XOT_PIN_BIND" ''
	wait_for "$XOT_DENY_WAIT" xot_trip_connected "$SCRATCH/trip-tcp.json" ||
		fail "this server tried no connection of TLS to the tripwire in $XOT_DENY_WAIT seconds"
	# The first connection is not the end: a fallback to plain DNS would come after a failed
	# handshake, or at the next try. So wait for the try to fail with a reason of TLS, then for a
	# second try or the time of one, and only then read the three files.
	down=${XOT_DOWN_ZONE//./-}
	wait_for "$XOT_DENY_WAIT" last_try_names "$down" 'tls-handshake|tls-connect' ||
		fail "the last try of $XOT_DOWN_ZONE says '$(row_field "$down" secondary.last_try.detail)', not a failure of TLS"
	first=$(row_field "$down" secondary.last_try.at)
	wait_for 12 later_try "$down" "$first" || true
	sleep 1
	for row in tcp udp-1 udp-2; do
		seen=$(xot_trip_read "$SCRATCH/trip-$row.json" 2>&1) || fail "the tripwire $row: $seen"
		echo "tripwire $row: $seen"
	done
	echo "port 53 is not used here: the tasks test that a plain listener on the same address sees no octet, and this run holds the TLS ports"
	xot_stop_ours
}

# A tripwire has seen a connection.
xot_trip_connected() {
	python3 -I -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1]))["connections"] else 1)' "$1" 2>/dev/null
}

# Phase B listens on loopback alone: BIND on its plain port and its two TLS ports.
xot_loopback_b() {
	XOT_BIND_TLS=(--expect-tcp "$TLS_THEIRS" --expect-tcp "$TLS_MTLS")
	XOT_OURS_TLS=()
	xot_loopback primary
}

xot_run() {
	local at port build
	command -v nsupdate >/dev/null || die "nsupdate is needed to change the zones of BIND"
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	command -v openssl >/dev/null || die "openssl is needed to make the certificates of BIND"
	dig -h 2>&1 | grep -q '+\[no\]tls' || die "a dig with +tls (BIND 9.18 or later) is needed"
	[ "$SECOND" != "$OURS" ] && [ "$SECOND" != "$THEIRS" ] || die "--second is a port of the other servers of the run"
	TLS_MTLS=$((TLS_THEIRS + 1))
	for port in "$TLS_OURS" "$TLS_THEIRS" "$TLS_MTLS"; do
		! xot_listening "$port" || die "something already listens on 127.0.0.1:$port. Stop it, or move the port"
	done
	answers "$SECOND" && die "something already answers on 127.0.0.1:$SECOND. Stop it, or move the port"
	[ "${#anames[@]}" -gt 0 ] || die "the fixture has no zone with an ANAME, which BIND must leave out"
	for at in "${!ids[@]}"; do
		[ "${ids[$at]}" != "$NOTIFIED" ] || XOT_NOTIFIED_NAME=${names[$at]}
		[ "${ids[$at]}" != "$DROPPED" ] || XOT_DROPPED_NAME=${names[$at]}
	done
	[ -n "${XOT_NOTIFIED_NAME-}" ] && [ -n "${XOT_DROPPED_NAME-}" ] ||
		die "the zones $NOTIFIED and $DROPPED are not both in the fixture"

	# $SCRATCH is private, and its directory of certificates is the one that BIND reads.
	chmod 700 "$SCRATCH"
	mkdir -p "$SCRATCH/tls"
	chmod 755 "$SCRATCH/tls"
	xot_make_certificate bind ns2.xot.test
	xot_make_certificate wrong ns1.xot.test
	XOT_PIN_BIND=$(xot_pin "$SCRATCH/tls/bind.pem")
	XOT_PIN_WRONG=$(xot_pin "$SCRATCH/tls/wrong.pem")
	[ "$XOT_PIN_BIND" != "$XOT_PIN_WRONG" ] || die "the two certificates of the run share a key"
	XOT_SECRET=$(openssl rand -base64 32)
	XOT_SECRET_OTHER=$(openssl rand -base64 32)

	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

	xot_phase_a
	xot_phase_b
	echo "BIND has no DoQ, so there is no case of QUIC here: both ends of QUIC are tested against each other by the tasks of the server."
	echo "every case of the run held"
}
