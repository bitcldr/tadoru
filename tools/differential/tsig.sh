# shellcheck shell=bash
# The --tsig run of run.sh: this server and BIND 9.20 sign their transfers with TSIG keys, one for
# each of the nine algorithms of this server. run.sh reads this file after bind-primary.sh, whose
# helpers it takes, and calls tsig_run once the options are known. It needs the variables of run.sh:
# here, BINARY, OURS, THEIRS, SECOND, BASE, IMAGE, CONTAINER, SCRATCH, PID and WAIT.
# tools/differential/README.md says what each step checks.
#
# BIND runs from the image of tsig-record/, which adds dig, nsupdate, faketime and dnspython of the
# same release to the image of bind/. So named and every tool of the run are one version of BIND.
# The tools run in the container of BIND, as the user of the run, so they end with it, and no file
# of root lands in the scratch.

# The image of BIND with its tools.
TOOLS="tadoru-differential-tsig"
# The algorithms of this server, as the API, named.conf and `dig -y` spell them.
TSIG_ALGORITHMS=(hmac-sha1 hmac-sha1-96 hmac-sha224 hmac-sha256 hmac-sha256-128 hmac-sha384
	hmac-sha384-192 hmac-sha512 hmac-sha512-256)
# The TXT records of each zone, of 200 octets each, so an AXFR takes several messages.
TSIG_TXT=200
# Two key names with an escape, made by `tadoru tsig add`, which prints their clause, and their zones.
TSIG_ESCAPED=('a\032b.key.test' 'a\"b.key.test')
TSIG_ESCAPED_ZONES=(escaped1.ours.test escaped2.ours.test)
# The key with one secret here and another in BIND, and its two zones.
TSIG_WRONG=wrong.key.test
TSIG_WRONG_OURS=wrong.ours.test
TSIG_WRONG_THEIRS=wrong.theirs.test
# The user of the run, for each tool in the container.
TSIG_ME="$(id -u):$(id -g)"
# The secrets of the keys, by algorithm, and the other secret of each, for BADSIG.
declare -A TSIG_SECRET TSIG_OTHER
TSIG_WRONG_HERE=""
TSIG_WRONG_THERE=""

# The name of the hash of an algorithm: hmac-sha256-128 and hmac-sha256 both give hmac-sha256.
tsig_hash() { echo "${1%-[0-9]*}"; }

# The octets of the output of the hash of an algorithm.
tsig_output() {
	case $(tsig_hash "$1") in
	hmac-sha1) echo 20 ;;
	hmac-sha224) echo 28 ;;
	hmac-sha256) echo 32 ;;
	hmac-sha384) echo 48 ;;
	hmac-sha512) echo 64 ;;
	*) die "no hash for $1" ;;
	esac
}

# The octets of the MAC that a key of an algorithm sends: the bits after the hash, or the output.
tsig_mac_len() {
	case $1 in
	*-sha*-[0-9]*) echo $((${1##*-} / 8)) ;;
	*) tsig_output "$1" ;;
	esac
}

# The key name and the zones of an algorithm, and the number of the algorithm from 1, which gives
# each its own sources on loopback.
tsig_key() { echo "$1.key.test"; }
tsig_ours() { echo "$1.ours.test"; }
tsig_theirs() { echo "$1.theirs.test"; }
tsig_number() {
	local at
	for at in "${!TSIG_ALGORITHMS[@]}"; do
		[ "${TSIG_ALGORITHMS[$at]}" != "$1" ] || { echo $((at + 1)); return; }
	done
	die "no algorithm $1"
}

# A tool in the container of BIND, as the user of the run, with a bound of 30 seconds.
in_bind() { timeout 30 docker exec -u "$TSIG_ME" "$CONTAINER" "$@"; }
in_bind_input() { timeout 30 docker exec -i -u "$TSIG_ME" "$CONTAINER" "$@"; }

# The lines of the log of BIND that name a zone, searched for a text as it is, with no pattern. A
# key name holds a backslash, which grep -E does not read as itself.
log_line_has() {
	local text lines
	text=$(timeout 30 docker logs "$CONTAINER" 2>&1) || return 1
	lines=$({ grep -F "$1" <<<"$text" || true; })
	[ -n "$lines" ] && grep -Fq "$2" <<<"$lines"
}

# A zone file of the scratch: the SOA with a REFRESH of a day, so only a NOTIFY brings a change
# soon, an NS record and its address, and TSIG_TXT records of 200 octets. Print the count of records.
tsig_zone_file() {
	local zone=$1 file=$2 at text
	text=$(printf '%0200d' 0 | tr 0 t)
	{
		echo '$TTL 300'
		echo "@ IN SOA ns.$zone. admin.$zone. ( 1 86400 600 604800 300 )"
		echo "@ IN NS ns.$zone."
		echo "ns IN A 192.0.2.53"
		for at in $(seq 1 "$TSIG_TXT"); do
			echo "t$at IN TXT \"$text\""
		done
	} >"$file"
	echo $((3 + TSIG_TXT))
}
TSIG_RECORDS=$((3 + TSIG_TXT))

# The secrets: tsig-keygen of the image, one per algorithm by its hash, one other secret per
# algorithm for BADSIG, and two for the wrong key. tsig-keygen takes no truncated name, so a
# truncated form takes the secret of its hash.
tsig_secrets() {
	local made algorithm hashes=() secrets=() at=0
	for algorithm in "${TSIG_ALGORITHMS[@]}" "${TSIG_ALGORITHMS[@]}" hmac-sha256 hmac-sha256; do
		hashes+=("$(tsig_hash "$algorithm")")
	done
	made=$(timeout 30 docker run --rm --network none --entrypoint sh "$TOOLS" -c \
		'for hash in "$@"; do tsig-keygen -a "$hash" made.key.test; done' sh "${hashes[@]}") ||
		die "tsig-keygen did not run in the image of BIND"
	mapfile -t secrets < <(sed -n 's/^[[:space:]]*secret "\(.*\)";$/\1/p' <<<"$made")
	[ "${#secrets[@]}" -eq "${#hashes[@]}" ] ||
		die "tsig-keygen made ${#secrets[@]} secrets, not ${#hashes[@]}"
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		TSIG_SECRET[$algorithm]=${secrets[$at]}
		TSIG_OTHER[$algorithm]=${secrets[$((at + ${#TSIG_ALGORITHMS[@]}))]}
		at=$((at + 1))
	done
	TSIG_WRONG_HERE=${secrets[$((2 * ${#TSIG_ALGORITHMS[@]}))]}
	TSIG_WRONG_THERE=${secrets[$((2 * ${#TSIG_ALGORITHMS[@]} + 1))]}
	# tsig-keygen writes base64 with its padding: 20 and 32 octets end in one =, 64 in two.
	[[ ${TSIG_SECRET[hmac-sha1]} == *[^=]= ]] && [[ ${TSIG_SECRET[hmac-sha256]} == *[^=]= ]] &&
		[[ ${TSIG_SECRET[hmac-sha512]} == *== ]] ||
		die "tsig-keygen wrote a secret with no padding: ${#TSIG_SECRET[hmac-sha1]}, ${#TSIG_SECRET[hmac-sha256]} and ${#TSIG_SECRET[hmac-sha512]} characters"
	echo "tsig-keygen: base64 with its padding, as in a secret of ${#TSIG_SECRET[hmac-sha512]} characters for hmac-sha512"
}

# The config root of this server: the fixture configuration, from 127.0.0.1 alone, a primary zone
# and a secondary zone per algorithm, the wrong zones and the escaped zones.
tsig_write_ours() {
	local algorithm key zone id at
	mkdir -p "$SCRATCH/config/zones" "$SCRATCH/state" "$SCRATCH/run"
	cp -R "$here/config/." "$SCRATCH/config/"
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
	rm -f "$SCRATCH/config/node.toml.orig"
	grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
		die "the listen line of config/node.toml did not take the port"
	! grep -q '^outbound_addresses' "$SCRATCH/config/node.toml" ||
		die "config/node.toml names outbound_addresses already"
	echo 'outbound_addresses = ["127.0.0.1"]' >>"$SCRATCH/config/node.toml"
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		tsig_primary_zone "$(tsig_ours "$algorithm")" "'$(tsig_key "$algorithm")'"
		tsig_secondary_zone "$(tsig_theirs "$algorithm")" "$(tsig_key "$algorithm")"
	done
	tsig_primary_zone "$TSIG_WRONG_OURS" "'$TSIG_WRONG'"
	tsig_secondary_zone "$TSIG_WRONG_THEIRS" "$TSIG_WRONG"
	for at in "${!TSIG_ESCAPED[@]}"; do
		tsig_primary_zone "${TSIG_ESCAPED_ZONES[$at]}" "'${TSIG_ESCAPED[$at]}'"
	done
}

# A primary zone of this server whose transfers and updates need the key, given as a TOML literal.
tsig_primary_zone() {
	local zone=$1 key=$2 id
	id=${zone//./-}
	mkdir -p "$SCRATCH/config/zones/$id"
	tsig_zone_file "$zone" "$SCRATCH/config/zones/$id/records.zone" >/dev/null
	{
		echo "name = \"$zone\""
		echo 'kind = "primary"'
		tsig_zone_notify "$zone"
		echo
		echo '[[update.allow]]'
		echo "key = [$key]"
		echo "names = [\"*.$zone\"]"
		echo 'types = ["A"]'
		echo
		# Every address of 127.0.0.0/8, because each client of a transfer has its own /24.
		echo '[[transfer.allow]]'
		echo 'from = ["127.0.0.0/8"]'
		echo "key = [$key]"
	} >"$SCRATCH/config/zones/$id/zone.toml"
}

# The lines of the NOTIFY of a zone, which the form of the checks gives. None by default.
tsig_zone_notify() { :; }

# A secondary zone of this server, copied from BIND under the key.
tsig_secondary_zone() {
	local zone=$1 key=$2 id
	id=${zone//./-}
	mkdir -p "$SCRATCH/config/zones/$id"
	{
		echo "name = \"$zone\""
		echo 'kind = "secondary"'
		echo "primaries = [\"127.0.0.1:$THEIRS\"]"
		echo "primary_key = \"$key\""
		echo 'min_retry = 10'
	} >"$SCRATCH/config/zones/$id/zone.toml"
}

# The command line of this server, on the roots of the run, with a bound of 30 seconds.
ours() { timeout 30 "$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" --runtime-dir "$SCRATCH/run" "$@"; }

# Whether this server answers a zone of its own.
tsig_up() { holds "$OURS" "$(tsig_ours hmac-sha256)"; }

# The keys of this server, over the socket of the running server: each secret of tsig-keygen, and
# the escaped keys, whose secret the server makes and prints in a clause, kept for BIND.
tsig_add_keys() {
	local algorithm said at listed
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		said=$(printf '%s\n' "${TSIG_SECRET[$algorithm]}" |
			ours tsig add "$(tsig_key "$algorithm")" --algorithm "$algorithm" --secret-file - 2>&1) ||
			fail "tadoru tsig add $(tsig_key "$algorithm") failed: $said"
		[ "$said" = "the key $(tsig_key "$algorithm") is added: $algorithm, $(tsig_output "$algorithm") octets" ] ||
			fail "tadoru tsig add $(tsig_key "$algorithm") said: $said"
	done
	said=$(printf '%s\n' "$TSIG_WRONG_HERE" | ours tsig add "$TSIG_WRONG" --secret-file - 2>&1) ||
		fail "tadoru tsig add $TSIG_WRONG failed: $said"
	[ "$said" = "the key $TSIG_WRONG is added: hmac-sha256, 32 octets" ] || fail "tadoru tsig add $TSIG_WRONG said: $said"
	for at in "${!TSIG_ESCAPED[@]}"; do
		ours tsig add "${TSIG_ESCAPED[$at]}" >"$SCRATCH/escaped$at.key" 2>"$SCRATCH/escaped$at.err" ||
			fail "tadoru tsig add ${TSIG_ESCAPED[$at]} failed: $(cat "$SCRATCH/escaped$at.err")"
		[ "$(tsig_clause_name "$SCRATCH/escaped$at.key")" = "${TSIG_ESCAPED[$at]}" ] ||
			fail "the clause of ${TSIG_ESCAPED[$at]} names '$(tsig_clause_name "$SCRATCH/escaped$at.key")'"
		echo "tadoru tsig add: the clause of ${TSIG_ESCAPED[$at]}: $(head -1 "$SCRATCH/escaped$at.key")"
	done
	listed=$(ours tsig list 2>&1) || fail "tadoru tsig list failed: $listed"
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		grep -Fq "$(tsig_key "$algorithm"): $algorithm, " <<<"$listed" ||
			fail "tadoru tsig list does not name $(tsig_key "$algorithm") with $algorithm: $listed"
	done
	[ "$(grep -c ': hmac-' <<<"$listed")" -eq $((${#TSIG_ALGORITHMS[@]} + 1 + ${#TSIG_ESCAPED[@]})) ] ||
		fail "tadoru tsig list names other keys: $listed"
}

# The name of the key of a clause, as its first line quotes it.
tsig_clause_name() { sed -n '1s/^key "\(.*\)" {$/\1/p' "$1"; }

# The named.conf of BIND, on loopback alone, with the clauses of each key and its zones. A
# secondary zone of BIND sends its queries and its transfers from an address of its own, in a /24
# of its own, because this server gives one address 6 starts of a transfer a minute.
tsig_write_bind() {
	local algorithm key at
	mkdir -p "$SCRATCH/bind"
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
		echo '    notify explicit;'
		echo '    transfer-message-size 4096;'
		echo '};'
		echo 'controls { };'
		for algorithm in "${TSIG_ALGORITHMS[@]}"; do
			echo "key \"$(tsig_key "$algorithm")\" { algorithm $algorithm; secret \"${TSIG_SECRET[$algorithm]}\"; };"
		done
		echo "key \"$TSIG_WRONG\" { algorithm hmac-sha256; secret \"$TSIG_WRONG_THERE\"; };"
		# The clauses that this server printed, byte for byte.
		for at in "${!TSIG_ESCAPED[@]}"; do
			cat "$SCRATCH/escaped$at.key"
		done
		for algorithm in "${TSIG_ALGORITHMS[@]}"; do
			tsig_bind_primary "$(tsig_theirs "$algorithm")" "$(tsig_key "$algorithm")"
			tsig_bind_secondary "$(tsig_ours "$algorithm")" "$(tsig_key "$algorithm")" "$(tsig_number "$algorithm")"
		done
		tsig_bind_primary "$TSIG_WRONG_THEIRS" "$TSIG_WRONG"
		tsig_bind_secondary "$TSIG_WRONG_OURS" "$TSIG_WRONG" $((${#TSIG_ALGORITHMS[@]} + 1))
		# The key name of each escaped zone is the one of its clause, so BIND reads one name in both.
		for at in "${!TSIG_ESCAPED_ZONES[@]}"; do
			tsig_bind_secondary "${TSIG_ESCAPED_ZONES[$at]}" "$(tsig_clause_name "$SCRATCH/escaped$at.key")" \
				$((${#TSIG_ALGORITHMS[@]} + 2 + at))
		done
	} >"$SCRATCH/named.conf"
	chmod 644 "$SCRATCH/named.conf"
	# The user bind of the container writes a journal beside each zone that an update changes.
	chmod -R a+rwX "$SCRATCH/bind"
}

# A primary zone of BIND, whose transfers need the key, and which notifies this server signed by it.
tsig_bind_primary() {
	local zone=$1 key=$2
	tsig_zone_file "$zone" "$SCRATCH/bind/$zone.zone" >/dev/null
	echo "zone \"$zone\" {"
	echo '    type primary;'
	echo "    file \"/zones/$zone.zone\";"
	echo "    allow-transfer { key \"$key\"; };"
	echo '    allow-update { 127.0.0.1; };'
	echo "    also-notify { 127.0.0.1 port $OURS key \"$key\"; };"
	echo '};'
}

# A secondary zone of BIND, copied from this server under the key, from 127.0.N.1.
tsig_bind_secondary() {
	local zone=$1 key=$2 number=$3
	echo "zone \"$zone\" {"
	echo '    type secondary;'
	echo "    transfer-source 127.0.$number.1;"
	echo "    primaries { 127.0.0.1 port $OURS key \"$key\"; };"
	echo '};'
}

# The volumes of the container of BIND that the checks after the loads add. None in this file.
TSIG_VOLUMES=()

# The loads: each zone loads both ways, within the time, signed by its key, and the wrong zones do not.
tsig_loads() {
	local algorithm zone key serial
	for algorithm in "${TSIG_ALGORITHMS[@]}"; do
		zone=$(tsig_ours "$algorithm")
		key=$(tsig_key "$algorithm")
		wait_for "$WAIT" holds "$THEIRS" "$zone" || fail "BIND did not load $zone from this server within $WAIT seconds"
		serial=$(serial_of "$OURS" "$zone")
		[ -n "$serial" ] && [ "$(serial_of "$THEIRS" "$zone")" = "$serial" ] ||
			fail "BIND and this server hold two serials of $zone"
		tsig_bind_took "$zone" "$key"
		zone=$(tsig_theirs "$algorithm")
		wait_for "$WAIT" holds "$OURS" "$zone" || fail "this server did not load $zone from BIND within $WAIT seconds: $(row_field "${zone//./-}" secondary.last_try.detail)"
		wait_for 5 state_is "${zone//./-}" fresh || fail "the copy of $zone is not fresh"
		[ "$(row_field "${zone//./-}" secondary.last_try.outcome)" = loaded ] ||
			fail "the last try of $zone is '$(row_field "${zone//./-}" secondary.last_try.outcome)', not loaded"
		[ "$(serial_of "$OURS" "$zone")" = "$(serial_of "$THEIRS" "$zone")" ] ||
			fail "this server and BIND hold two serials of $zone"
		tsig_bind_gave "$zone" "$key"
		echo "$algorithm: BIND copied $(tsig_ours "$algorithm") from this server, and this server copied $zone from BIND, both signed by $key"
	done
	for at in "${!TSIG_ESCAPED_ZONES[@]}"; do
		zone=${TSIG_ESCAPED_ZONES[$at]}
		wait_for "$WAIT" holds "$THEIRS" "$zone" ||
			fail "BIND did not load $zone, signed by the key of the clause of ${TSIG_ESCAPED[$at]}"
		tsig_bind_took "$zone" "${TSIG_ESCAPED[$at]}"
	done
	# Only now that every other zone is in: the wrong zones are not, and say why.
	holds "$THEIRS" "$TSIG_WRONG_OURS" && fail "BIND holds $TSIG_WRONG_OURS, under a secret that this server does not hold"
	wait_for "$WAIT" log_line_has "zone $TSIG_WRONG_OURS/IN: refresh: failure trying primary 127.0.0.1#$OURS " \
		": tsig indicates error" ||
		fail "BIND logged no TSIG failure of the refresh of $TSIG_WRONG_OURS: $(timeout 30 docker logs "$CONTAINER" 2>&1 | grep -F "$TSIG_WRONG_OURS" | tail -5)"
	holds "$OURS" "$TSIG_WRONG_THEIRS" && fail "this server holds $TSIG_WRONG_THEIRS, under a secret that BIND does not hold"
	wait_for "$WAIT" last_try_names "${TSIG_WRONG_THEIRS//./-}" 'tsig-badsig' ||
		fail "the last try of $TSIG_WRONG_THEIRS does not name tsig-badsig: '$(row_field "${TSIG_WRONG_THEIRS//./-}" secondary.last_try.detail)'"
	echo "the wrong key: BIND did not load $TSIG_WRONG_OURS, and this server did not load $TSIG_WRONG_THEIRS: $(row_field "${TSIG_WRONG_THEIRS//./-}" secondary.last_try.detail)"
	timeout 30 docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who BIND --expect "$THEIRS" ||
		fail "BIND listens beyond loopback, or not on 127.0.0.1:$THEIRS"
	sh -c "$snapshot" sh "$PID" | python3 "$here/sockets.py" --who "this server" --expect "$OURS" ||
		fail "this server listens beyond loopback, or not on 127.0.0.1:$OURS"
}

# BIND took a zone from this server: the transfer completed with several messages, signed by the key.
tsig_bind_took() {
	local zone=$1 key=$2 text line messages
	wait_for 5 log_line_has "transfer of '$zone/IN' from 127.0.0.1#$OURS: connected using" "TSIG $key" ||
		fail "BIND logged no transfer of $zone from this server signed by $key"
	text=$(timeout 30 docker logs "$CONTAINER" 2>&1)
	line=$({ grep -F "transfer of '$zone/IN' from 127.0.0.1#$OURS: Transfer completed: " <<<"$text" || true; } | tail -1)
	messages=$(sed -n 's/^.*Transfer completed: \([0-9]*\) messages, .*$/\1/p' <<<"$line")
	[ -n "$messages" ] && [ "$messages" -ge 2 ] ||
		fail "BIND logged no transfer of $zone in two messages or more: '$line'"
}

# BIND gave a zone to this server: an AXFR signed by the key, in several messages.
tsig_bind_gave() {
	local zone=$1 key=$2 text line messages
	wait_for 5 log_line_has "transfer of '$zone/IN': AXFR started" "TSIG $key" ||
		fail "BIND logged no AXFR of $zone to this server signed by $key"
	text=$(timeout 30 docker logs "$CONTAINER" 2>&1)
	line=$({ grep -F "transfer of '$zone/IN': AXFR ended: " <<<"$text" || true; } | tail -1)
	messages=$(sed -n 's/^.*AXFR ended: \([0-9]*\) messages, .*$/\1/p' <<<"$line")
	[ -n "$messages" ] && [ "$messages" -ge 2 ] ||
		fail "BIND logged no AXFR of $zone in two messages or more: '$line'"
}

# The escaped names. BIND read each clause of this server as the name that this server holds,
# since it signed the transfer of its zone with that name, and its log names it with its escape.
tsig_escapes() {
	local at
	for at in "${!TSIG_ESCAPED[@]}"; do
		log_line_has "transfer of '${TSIG_ESCAPED_ZONES[$at]}/IN' from 127.0.0.1#$OURS: connected using" \
			"TSIG ${TSIG_ESCAPED[$at]}" || fail "BIND does not name ${TSIG_ESCAPED[$at]} in the transfer of ${TSIG_ESCAPED_ZONES[$at]}"
		echo "the escaped name: BIND reads the clause '$(head -1 "$SCRATCH/escaped$at.key")' as the key that this server holds, and logs it as ${TSIG_ESCAPED[$at]}"
	done
}

# What the checks after the loads need before the run starts, and their steps. None in this file.
tsig_preflight() { :; }
tsig_checks() { :; }

tsig_run() {
	local build
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	tsig_preflight
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	# A build that pulls and installs gets 15 minutes.
	timeout 900 "${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
	timeout 900 docker build -q -t "$TOOLS" --build-arg "IMAGE=$IMAGE" "$here/tsig-record" >/dev/null ||
		die "the image of the tools did not build"

	# The setup: the secrets, this server, its keys, then BIND with the clauses of this server.
	tsig_secrets
	tsig_write_ours
	TADORU_LOG=info,tadoru::notify::task=debug "$BINARY" --config-dir "$SCRATCH/config" \
		--state-dir "$SCRATCH/state" --runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!
	wait_for 20 tsig_up || fail "this server did not answer"
	tsig_add_keys
	tsig_write_bind
	timeout 30 docker run -d --name "$CONTAINER" --network host --cap-add SYS_PTRACE \
		-v "$SCRATCH/named.conf:/etc/bind/named.conf:ro" -v "$SCRATCH/bind:/zones" \
		${TSIG_VOLUMES[@]+"${TSIG_VOLUMES[@]}"} \
		--entrypoint /usr/sbin/named "$TOOLS" -g -u bind -c /etc/bind/named.conf -4 >/dev/null ||
		die "BIND did not start"

	tsig_loads
	tsig_escapes
	tsig_checks

	kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/tadoru.log" >&2; die "this server stopped"; }
	[ "$(timeout 30 docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = true ] || fail "BIND stopped"
	echo
	echo "BIND: $(timeout 30 docker exec "$CONTAINER" named -v)"
	echo "this server: $("$BINARY" --version 2>/dev/null || echo "$BINARY")"
	echo "the TSIG run holds, for each of the ${#TSIG_ALGORITHMS[@]} algorithms"
}
