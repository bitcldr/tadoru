# shellcheck shell=bash
# The --catalog-consumer run of run.sh: this server is the producer of two catalog zones, and BIND
# is their consumer. BIND gets no member in named.conf, and makes each one from the catalogs. run.sh
# reads this file after bind-primary.sh, whose helpers it takes, and calls catalog_consumer once the
# options are known. It needs the variables of run.sh: here, BINARY, OURS, THEIRS, BASE, IMAGE,
# CONTAINER, SCRATCH, PID, ids, names, WAIT, and CATALOG_RUN: empty for the whole run, `refused`
# for the control. tools/differential/README.md says what each step checks.

# The two catalogs of this server, by id and by name. The members start in the first.
CAT_ID=catalog
CAT=catalog.invalid
CAT2_ID=catalog2
CAT2=catalog2.invalid
# The catalogs that this server makes, and the targets of their NOTIFY. --catalog-cross makes the
# first alone, and notifies both of its consumers.
CATALOG_IDS=("$CAT_ID" "$CAT2_ID")
CATALOG_NAMES=("$CAT" "$CAT2")
CATALOG_NOTIFY="\"127.0.0.1:$THEIRS\""
# The zone of the scratch that joins the first catalog and leaves it again.
JOINED_ID=joined-test
JOINED=joined.test
# How long BIND has to follow a change that its NOTIFY brings.
CATALOG_WAIT=10
# The seconds between two changes of the catalogs. This server gives an address two places at once,
# and a round that a reply ended holds one of them for 30 seconds, with a round each 15 seconds past
# a burst of two. A change 33 seconds after the one before finds both places free.
CATALOG_GAP=33
LAST_CHANGE=0

# Wait until CATALOG_GAP seconds have gone by since the last change, or since the start of BIND.
catalog_pace() {
	local left
	left=$((LAST_CHANGE + CATALOG_GAP - $(date +%s)))
	[ "$left" -le 0 ] || sleep "$left"
}

# Change a zone of this server with PATCH over its API socket, and mark the time of the change.
patch_zone() {
	local id=$1 body=$2 code
	code=$(curl -s -o "$SCRATCH/patch.json" -w '%{http_code}' --max-time 30 \
		--unix-socket "$SCRATCH/run/api.sock" -X PATCH -H 'content-type: application/json' \
		--data "$body" "http://localhost/api/zones/$id") || code=none
	[ "$code" = 200 ] || fail "PATCH /api/zones/$id $body answered $code: $(cat "$SCRATCH/patch.json" 2>/dev/null)"
	LAST_CHANGE=$(date +%s)
}

# A BIND whose container stopped would answer no zone, and that is not the absence of a zone.
bind_runs() {
	[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = true ] ||
		fail "BIND stopped"
}

# Whether BIND refuses the SOA of a zone: it holds no such zone, and it resolves nothing.
refuses() { bind_runs && status_is "$THEIRS" "$1" REFUSED; }

# Whether BIND, since a time, began to update a catalog to a serial, and ended that update: the
# line "updating catalog zone ... with serial N", and after it "CATALOG: reload done: success".
merged_since() {
	local text from to
	text=$(log_since "$1")
	from=$(line_of "$text" "catz: updating catalog zone '$2' with serial $3\$")
	[ -n "$from" ] || return 1
	to=$(line_of "$(tail -n "+$from" <<<"$text")" "catz: $2: reload done: success")
	[ -n "$to" ]
}

# BIND and this server listen on loopback alone. BIND is the first process of its container.
catalog_loopback() {
	docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who BIND --expect "$THEIRS" ||
		fail "BIND listens beyond loopback, or not on 127.0.0.1:$THEIRS"
	sh -c "$snapshot" sh "$PID" | python3 "$here/sockets.py" --who "this server" --expect "$OURS" ||
		fail "this server listens beyond loopback, or not on 127.0.0.1:$OURS"
}

# The text of the log of BIND since a time, in seconds since 1970.
log_since() { docker logs --since "$1" "$CONTAINER" 2>&1 || true; }

# The number of the first line of TEXT that matches a pattern, or nothing. A grep that finds no line
# is nothing too, rather than the end of the run under pipefail.
line_of() { { grep -En "$2" <<<"$1" || true; } | head -1 | cut -d: -f1; }

# The named.conf of BIND: a secondary of each catalog, and a consumer of both. It holds no member.
# It runs in the network of the host as in --secondary: it listens on loopback alone, sends from
# 127.0.0.1, sends no NOTIFY and has no control channel.
write_catalog_conf() {
	{
		echo 'options {'
		echo '    directory "/var/cache/bind";'
		echo "    listen-on port $THEIRS { 127.0.0.1; };"
		echo '    listen-on-v6 { none; };'
		echo '    query-source address 127.0.0.1;'
		echo '    transfer-source 127.0.0.1;'
		echo '    notify-source 127.0.0.1;'
		echo '    notify no;'
		echo '    recursion no;'
		echo '    minimal-responses no-auth;'
		echo '    dnssec-validation no;'
		echo '    session-keyfile none;'
		echo '    allow-query { any; };'
		echo '    allow-new-zones yes;'
		echo '    catalog-zones {'
		for name in "${CATALOG_NAMES[@]}"; do
			echo "        zone \"$name\" default-primaries { 127.0.0.1 port $OURS; } in-memory yes;"
		done
		echo '    };'
		echo '};'
		echo 'controls { };'
		for name in "${CATALOG_NAMES[@]}"; do
			echo "zone \"$name\" { type secondary; primaries { 127.0.0.1 port $OURS; }; };"
		done
	} >"$1"
	chmod 644 "$1"
}

# The configuration of this server: the fixture, two catalogs, the members in the first, and a zone
# outside both for the join. Each change of a catalog notifies BIND from 127.0.0.1.
write_catalog_config() {
	local id meta
	mkdir -p "$SCRATCH/config" "$SCRATCH/state" "$SCRATCH/run"
	cp -R "$here/config/." "$SCRATCH/config/"
	cp -R "$here/zones" "$SCRATCH/config/zones"
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
	rm -f "$SCRATCH/config/node.toml.orig"
	grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
		die "the listen line of config/node.toml did not take the port"
	! grep -q '^outbound_addresses' "$SCRATCH/config/node.toml" ||
		die "config/node.toml names outbound_addresses already"
	echo 'outbound_addresses = ["127.0.0.1"]' >>"$SCRATCH/config/node.toml"

	for id in "${CATALOG_IDS[@]}"; do
		mkdir -p "$SCRATCH/config/zones/$id"
		{
			[ "$id" = "$CAT_ID" ] && echo "name = \"$CAT\"" || echo "name = \"$CAT2\""
			echo 'kind = "catalog"'
			echo "notify = [$CATALOG_NOTIFY]"
			# The control gives the first catalog no rule, so BIND cannot transfer it.
			if [ "$id" != "$CAT_ID" ] || [ "$CATALOG_RUN" != refused ]; then
				echo
				echo '[[transfer.allow]]'
				echo 'from = ["127.0.0.1"]'
			fi
		} >"$SCRATCH/config/zones/$id/zone.toml"
	done

	# The members: a key of the zone, so above the first block, where the rule of a transfer starts.
	for id in "${ids[@]}"; do
		meta="$SCRATCH/config/zones/$id/zone.toml"
		awk -v line="catalog = \"$CAT_ID\"" \
			'!done && /^\[\[transfer\.allow\]\]$/ { print line; print ""; done = 1 } { print }' \
			"$meta" >"$meta.new" && mv "$meta.new" "$meta"
		grep -q "^catalog = \"$CAT_ID\"$" "$meta" || die "the zone $id did not join the catalog $CAT_ID"
	done

	mkdir -p "$SCRATCH/config/zones/$JOINED_ID"
	{
		echo "name = \"$JOINED\""
		echo 'kind = "primary"'
		echo
		echo '[[transfer.allow]]'
		echo 'from = ["127.0.0.1"]'
	} >"$SCRATCH/config/zones/$JOINED_ID/zone.toml"
	{
		echo '$TTL 300'
		echo '@    IN SOA ns1 admin ( 1 3600 600 604800 300 )'
		echo '@    IN NS  ns1'
		echo 'ns1  IN A   192.0.2.1'
		echo 'www  IN A   192.0.2.50'
	} >"$SCRATCH/config/zones/$JOINED_ID/records.zone"
}

# The control: with no rule for the transfer of the first catalog, BIND makes none of its members.
catalog_control() {
	local name
	wait_for "$WAIT" log_has "$CONTAINER" "transfer of '$CAT/IN' from 127\.0\.0\.1#$OURS: .*REFUSED" ||
		fail "the control failed: BIND logged no refusal of the transfer of $CAT"
	local end=$(($(date +%s) + WAIT))
	while [ "$(date +%s)" -lt "$end" ]; do
		for name in "${names[@]}"; do
			refuses "$name" || fail "the control failed: BIND answers $name with no copy of $CAT"
		done
		sleep 1
	done
	echo "the control holds: with no transfer rule on $CAT, BIND logged the refusal and made none of"
	echo "${names[*]} within $WAIT seconds."
}

# 1. Each member of the first catalog: BIND makes it, transfers it from this server, and answers its
# SOA with AA set.
step_members() {
	local name
	for name in "${names[@]}"; do
		wait_for "$WAIT" holds "$THEIRS" "$name" ||
			fail "BIND did not make the member $name of $CAT within $WAIT seconds"
		log_has "$CONTAINER" "transfer of '$name/IN' from 127\.0\.0\.1#$OURS: Transfer status: success" ||
			fail "BIND logged no transfer of $name from this server"
		echo "BIND: made $name from $CAT, and transferred it from this server"
	done
}

# 2. A zone joins the first catalog. The NOTIFY of the catalog brings it to BIND.
step_join() {
	local since serial before
	catalog_pace
	since=$(date +%s)
	before=$(serial_of "$OURS" "$CAT")
	patch_zone "$JOINED_ID" "{\"catalog\": \"$CAT_ID\"}"
	wait_for 5 serial_not "$OURS" "$CAT" "$before" || fail "the join did not move the serial of $CAT"
	serial=$(serial_of "$OURS" "$CAT")
	wait_for "$CATALOG_WAIT" holds "$THEIRS" "$JOINED" ||
		fail "BIND did not make $JOINED within $CATALOG_WAIT seconds of its join"
	echo "BIND: made $JOINED $(($(date +%s) - LAST_CHANGE)) whole seconds after the join"
	log_has_since "$CONTAINER" "$since" "zone $CAT/IN: notify from 127\.0\.0\.1#[0-9]+: serial $serial\$" ||
		fail "BIND logged no NOTIFY of serial $serial of $CAT"
}

# 3. The zone leaves the first catalog, and BIND deletes it.
step_leave() {
	local since
	catalog_pace
	since=$(date +%s)
	patch_zone "$JOINED_ID" '{"catalog": null}'
	wait_for "$CATALOG_WAIT" refuses "$JOINED" ||
		fail "BIND still holds $JOINED $CATALOG_WAIT seconds after it left $CAT"
	log_has_since "$CONTAINER" "$since" "catz: deleting zone '$JOINED' from catalog '$CAT'" ||
		fail "BIND logged no delete of $JOINED"
	echo "BIND: deleted $JOINED $(($(date +%s) - LAST_CHANGE)) whole seconds after it left"
}

# 4. A member moves to the second catalog with a coo. The second catalog notifies nobody until BIND
# has read the coo of the first, so BIND reads the two in that order.
step_coo() {
	local name=$1 id=$2 since serial before text owner deleted added moved
	catalog_pace
	since=$(date +%s)
	patch_zone "$CAT2_ID" '{"notify": []}'
	before=$(serial_of "$OURS" "$CAT")
	patch_zone "$id" "{\"catalog\": \"$CAT2_ID\", \"catalog_leaving\": \"$CAT_ID\"}"
	wait_for 5 serial_not "$OURS" "$CAT" "$before" || fail "the move did not move the serial of $CAT"
	serial=$(serial_of "$OURS" "$CAT")
	wait_for "$CATALOG_WAIT" merged_since "$since" "$CAT" "$serial" ||
		fail "BIND did not merge serial $serial of $CAT, which holds the coo of $name"
	patch_zone "$CAT2_ID" "{\"notify\": [\"127.0.0.1:$THEIRS\"]}"
	wait_for "$WAIT" log_has_since "$CONTAINER" "$since" \
		"catz: adding zone '$name' from catalog '$CAT2'" ||
		fail "BIND did not add $name from $CAT2 within $WAIT seconds"
	text=$(log_since "$since")
	owner=$(line_of "$text" "zone '$name' change of ownership from '$CAT' to '$CAT2'")
	deleted=$(line_of "$text" "catz: deleting zone '$name' from catalog '$CAT'")
	added=$(line_of "$text" "catz: adding zone '$name' from catalog '$CAT2'")
	[ -n "$owner" ] || {
		grep -E "catz: " <<<"$text" | sed 's/^.*catz: /BIND: catz: /' >&2
		fail "BIND logged no change of ownership of $name from $CAT to $CAT2"
	}
	[ -n "$deleted" ] && [ "$deleted" -gt "$owner" ] ||
		fail "BIND logged no delete of $name from $CAT after the change of ownership"
	[ "$added" -gt "$deleted" ] || fail "BIND added $name from $CAT2 before its delete from $CAT"
	# BIND 9.20 deletes the zone and adds it from the new catalog, so it holds no copy until a new
	# transfer: the step asks for that transfer, after the add, and then the answer.
	wait_for "$WAIT" log_has_since "$CONTAINER" "$since" \
		"transfer of '$name/IN' from 127\.0\.0\.1#$OURS: Transfer status: success" ||
		fail "BIND did not transfer $name after its move"
	text=$(log_since "$since")
	moved=$(line_of "$text" "transfer of '$name/IN' from 127\.0\.0\.1#$OURS: Transfer status: success")
	[ "$moved" -gt "$added" ] || fail "BIND transferred $name before it added it from $CAT2"
	wait_for "$WAIT" holds "$THEIRS" "$name" || fail "BIND does not answer $name after the move"
	grep -E "catz: .*'$name'|catz: updating catalog zone|catz: [^ ]+: reload done|transfer of '$name/IN' from .*Transfer status" <<<"$text" |
		sed -E 's/^.*(catz: |transfer of )/BIND: \1/'
}

# 5. A new epoch gives a member a new label, and BIND resets it: it deletes it, adds it again and
# transfers it again.
step_epoch() {
	local name=$1 id=$2 since text reset gone added made
	catalog_pace
	since=$(date +%s)
	patch_zone "$id" '{"catalog_epoch": 1}'
	wait_for "$WAIT" log_has_since "$CONTAINER" "$since" \
		"transfer of '$name/IN' from 127\.0\.0\.1#$OURS: Transfer status: success" ||
		fail "BIND did not transfer $name again within $WAIT seconds of the new epoch"
	text=$(log_since "$since")
	reset=$(line_of "$text" "catz: zone '$name' unique label has changed, reset state")
	gone=$(line_of "$text" "catz: deleting zone '$name' from catalog '$CAT'")
	added=$(line_of "$text" "catz: adding zone '$name' from catalog '$CAT'")
	made=$(line_of "$text" "transfer of '$name/IN' from 127\.0\.0\.1#$OURS: Transfer status: success")
	[ -n "$reset" ] || fail "BIND logged no reset of $name after its new epoch"
	[ -n "$gone" ] && [ "$gone" -gt "$reset" ] || fail "BIND logged no delete of $name after its reset"
	[ -n "$added" ] && [ "$added" -gt "$gone" ] || fail "BIND logged no add of $name after its delete"
	[ "$made" -gt "$added" ] || fail "BIND transferred $name before it added it again"
	wait_for "$WAIT" holds "$THEIRS" "$name" || fail "BIND does not answer $name after the new epoch"
	grep -E "catz: .*'$name'|catz: updating catalog zone|catz: [^ ]+: reload done|transfer of '$name/IN' from .*Transfer status" <<<"$text" |
		sed -E 's/^.*(catz: |transfer of )/BIND: \1/'
}

catalog_consumer() {
	local ex_id=$NOTIFIED sh_id=$DROPPED ex sh at build
	command -v curl >/dev/null || die "curl is needed to change this server over its socket"
	for at in "${!ids[@]}"; do
		[ "${ids[$at]}" != "$ex_id" ] || ex=${names[$at]}
		[ "${ids[$at]}" != "$sh_id" ] || sh=${names[$at]}
	done
	[ -n "${ex-}" ] && [ -n "${sh-}" ] || die "the zones $ex_id and $sh_id are not both in the fixture"
	write_catalog_config
	write_catalog_conf "$SCRATCH/named.conf"
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

	# This server starts first, and BIND when this server answers, so its first transfer finds it.
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!
	wait_for 20 holds "$OURS" "$CAT" || fail "this server did not serve $CAT"
	# BIND logs the change of ownership of a member at the debug level 3 alone.
	docker run -d --name "$CONTAINER" --network host --cap-add SYS_PTRACE \
		-v "$SCRATCH/named.conf:/etc/bind/named.conf:ro" "$IMAGE" -4 -d 3 >/dev/null ||
		die "BIND did not start"
	LAST_CHANGE=$(date +%s)

	if [ "$CATALOG_RUN" = refused ]; then
		catalog_control
		return
	fi
	step_members
	catalog_loopback
	step_join
	step_leave
	step_coo "$ex" "$ex_id"
	step_epoch "$sh" "$sh_id"
	catalog_loopback
	kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/tadoru.log" >&2; die "this server stopped"; }
	echo "BIND: $(docker exec "$CONTAINER" named -v)"
	echo "this server: $("$BINARY" --version 2>/dev/null || echo "$BINARY")"
	echo "BIND consumed both catalogs of this server: the members, a join, a leave, a coo and a new epoch."
}
