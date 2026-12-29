# shellcheck shell=bash
# The --rollover-gate run of run.sh and its control: this server replaces the ZSK of a signed zone by its age,
# with a secondary of BIND that is late once, and two validating resolvers of BIND are asked each second.
# No answer may fail. Then the signing ends, once the DS record is gone for long enough. run.sh reads this file
# after bind-primary.sh, local-root.sh and signing-gate.sh, whose helpers it takes, and calls rollover_gate once
# the options are known. It needs their variables, and GATE_RUN: empty for the run, `control` for its control.
# tools/differential/README.md says what each step checks.
#
# A look of this server asks port 53 alone, at an address that is not loopback. So each program has an
# address of its own on an internal Docker network, with no port published and no route out.
#
# A wait of days is one of seconds here: a switch of the tests makes a day 10 seconds. The lifetime of a
# record is real time, and that of a DNSKEY set is an hour. So each cache of the run has a bound below the
# shortest wait, and the control has none.

# The addresses of the network, from local-root.sh: the parent and the root above it, this server, and BIND as
# its secondary, as a resolver that validates, as a cache that does not, and as a resolver behind that cache.
ROLL_ROOT=192.0.2.1
ROLL_OURS=192.0.2.3
ROLL_LATE=192.0.2.4
ROLL_FULL=192.0.2.10
ROLL_PLAIN=192.0.2.11
ROLL_BELOW=192.0.2.12
ROLL_ASKER=192.0.2.20
# Where nobody answers.
ROLL_NOBODY=192.0.2.99
ROLL_NAMES="${TADORU_GATE_NAMES:-tadoru-differential-rollover}"
# The zone, which gate_write_keys looks for too.
GATE_ZONES=(split)
ROLL_ZONE=split.$GATE_PARENT
ROLL_ID=$(gate_id split)
# The lifetime that a cache keeps, at most, in seconds. The control keeps what this server gives.
ROLL_CACHE=25
[ "$GATE_RUN" != control ] || ROLL_CACHE=3600
# The waits in seconds: before the first DS, for the DNSKEY set, for the signatures, for a server that no
# parent names any more, and the age of a ZSK.
ROLL_FIRST=70
ROLL_DNSKEY=31
ROLL_SIGNATURE=70
ROLL_HISTORY=70
ROLL_AGE=300
# The wait after the parent dropped the DS record, whose lifetime is below it here.
ROLL_DS=70
# What this server says to the end of the signing while the parent has the DS record. The change of the ZSK made a
# new key file, and no wait of that file stands, because the record was there all the time.
ROLL_NOT_SEEN='Remove each DS record of the zone at its parent. A look then sees that no DS is there'
# How much later than its wait a step can come: a few looks, each 10 seconds after the last one where no wait
# runs, the start that fails three times, and a busy host. With its true length no wait ends this soon.
ROLL_SLACK=90
# How long the secondary is late, twice the wait for the DNSKEY set.
ROLL_LATENESS=62
# What a time that the run saw can differ from the true one, in milliseconds.
ROLL_SEEN=1500
ROLL_STAGES=()
CONTAINER="$ROLL_NAMES-late-$$"
SECOND_CONTAINER="$ROLL_NAMES-below-$$"
ROOT_CONTAINERS+=("$ROLL_NAMES"-{root,ours,full,plain,asker}-"$$")

roll_name() { echo "$ROLL_NAMES-$1-$$"; }
roll_now() { date +%s%3N; }
roll_since() { echo $((($(roll_now) - $1) / 1000)); }

# Run a container of the image and with the arguments given, as HOST at ADDRESS.
roll_start() {
	local host=$1 address=$2
	shift 2
	docker run -d --name "$(roll_name "$host")" --network "$ROOT_NETWORK" --ip "$address" "$@" >/dev/null ||
		fail "the container of $host did not start"
	[ -z "$(docker port "$(roll_name "$host")")" ] || fail "the container of $host publishes a port"
}
roll_bind() {
	local host=$1 address=$2
	shift 2
	chmod 644 "$SCRATCH/$host.conf"
	roll_start "$host" "$address" -v "$SCRATCH/$host.conf:/etc/bind/named.conf:ro" "$@" "$IMAGE" -4
}

# What this server says of the zone, on one line: the stage of the change of the ZSK, the active ZSK, the
# other one, the state of the DS record, why it waits, how long, each server that did not confirm at the last look
# with its origin, and the time of that look. A dash stands for nothing.
roll_say='import json, sys
try:
    zone = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
zsks = {key["state"]: str(key["tag"]) for key in zone.get("keys", []) if key["role"] == "zsk"}
stage = "published" if "incoming" in zsks else "replaced" if "outgoing" in zsks else "idle"
ds = (zone.get("ds") or [{}])[0]
wait = ds.get("wait", {})
servers = wait.get("last_look", {}).get("unconfirmed", [])
print(stage, zsks.get("active", "-"), zsks.get("incoming", zsks.get("outgoing", "-")), ds.get("state", "-"),
      wait.get("reason", "-"), wait.get("needed_seconds", "-"),
      ",".join(one["server"] + "/" + one["origin"] for one in servers) or "-",
      zone.get("parent", {}).get("at", "-"))'
roll_read() {
	local said
	said=$(curl -s --max-time 5 --unix-socket "$SCRATCH/run/api.sock" "http://localhost/api/zones/$ROLL_ID/signing" |
		python3 -I -c "$roll_say") || true
	read -r STAGE ACTIVE OTHER DS_STATE DS_WAITS DS_NEEDS UNCONFIRMED LOOKED <<<"${said:-- - - - - - - -}"
}
roll_stage_is() { roll_read && [ "$STAGE" = "$1" ]; }
roll_ready() { roll_read && [ "$DS_STATE" = add_now ]; }
roll_misses() { roll_read && [ "$UNCONFIRMED" = "$1" ]; }
roll_waits_for_caches() { roll_read && [ "$DS_WAITS" = caches ]; }
roll_looked() { roll_read && [ "$LOOKED" != - ]; }

# The serial of ZONE at the server at ADDRESS.
roll_serial() {
	{ dig +short +norec +time=1 +tries=1 @"$1" "$2" SOA 2>/dev/null || true; } | awk 'NF == 7 { print $3 }'
}
roll_serial_is() { [ "$(roll_serial "$1" "$2")" = "$3" ]; }
# BIND, the secondary, has the version that this server has.
roll_is_current() {
	local ours
	ours=$(roll_serial "$ROLL_OURS" "$ROLL_ZONE")
	[ -n "$ours" ] && roll_serial_is "$ROLL_LATE" "$ROLL_ZONE" "$ours"
}
# The resolver at ADDRESS gives a validated answer of the zone.
roll_validates() {
	local printed
	printed=$(dig +adflag +time=2 +tries=1 @"$1" "www.$ROLL_ZONE" A 2>/dev/null) || return 1
	grep -Eq '^;; flags:[a-z ]* ad[ ;]' <<<"$printed" && grep -q '192\.0\.2\.80$' <<<"$printed"
}

# The configuration of this server: one zone with a KSK and a ZSK. The looks walk from the root of the run,
# which alone is trusted.
roll_write_config() {
	local dir="$SCRATCH/config/zones/$ROLL_ID"
	mkdir -p "$dir" "$SCRATCH/state" "$SCRATCH/run"
	touch "$SCRATCH/synchronized"
	{
		echo "listen = [\"$ROLL_OURS:53\"]"
		echo 'allow_recursion = ["127.0.0.0/8"]'
		echo 'metrics_listen = ""'
		echo 'clock_grace_minutes = 0'
		echo "clock_synchronized_file = \"$SCRATCH/synchronized\""
	} >"$SCRATCH/config/node.toml"
	{
		echo 'resolution = "recurse"'
		echo "root_hints = [\"$ROLL_ROOT\"]"
		echo 'ipv6 = "disabled"'
		# The run and the resolvers ask from few addresses.
		echo 'rate_queries_per_minute = 0'
		echo 'rate_resolutions_per_minute = 0'
		echo 'rate_resolutions_in_flight = 0'
	} >"$SCRATCH/config/server.toml"
	cat >"$dir/zone.toml" <<-END
		name = "$ROLL_ZONE"
		notify = ["$ROLL_LATE:53"]
		query_from = ["$ROOT_SUBNET"]

		[signing]
		enabled = true
		algorithm = "ed25519"
		split_keys = true
		zsk_days = 30

		[[transfer.allow]]
		from = ["$ROLL_LATE", "$ROOT_GATEWAY"]
	END
	# The refresh is short, because this server sends one address one NOTIFY in 15 seconds.
	cat >"$dir/records.zone" <<-END
		\$TTL 300
		@ IN SOA ns admin 1 5 5 432000 300
		@ IN NS ns
		@ IN NS late
		ns IN A $ROLL_OURS
		late IN A $ROLL_LATE
		www IN A 192.0.2.80
		*.wild IN TXT "w"
	END
	python3 -I "$here/unbound/anchors.py" --keys "$SCRATCH/parent/$ROLL_ROOT_KEY.key" \
		--removed "$here/unbound/root-anchors.txt" --out "$SCRATCH/state/trust-anchors.toml" >/dev/null ||
		die "the root key does not read"
}

# Sign ZONE with its one key KEY into FILE.zone, from its records on standard input.
roll_sign() {
	local zone=$1 key=$2 file=$3
	{
		echo '$TTL 300'
		cat
		grep -v '^;' "$SCRATCH/parent/$key.key"
	} >"$SCRATCH/parent/$file.plain"
	gate_tool dnssec-signzone -q -z -o "$zone" -f "$file.zone" "$file.plain" >/dev/null || die "BIND did not sign $zone"
	chmod a+r "$SCRATCH/parent/$file.zone"
}

# The keys of the root and of the parent, and the zone of the root.
roll_make_root() {
	mkdir -p "$SCRATCH/parent"
	ROLL_ROOT_KEY=$(gate_tool dnssec-keygen -q -a ECDSAP256SHA256 -f KSK .) || die "BIND made no key of the root"
	ROLL_PARENT_KEY=$(gate_tool dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$GATE_PARENT") || die "BIND made no key of $GATE_PARENT"
	{
		echo '. IN SOA a.root. host.root. 1 3600 600 604800 300'
		echo '. IN NS a.root.'
		echo "a.root. IN A $ROLL_ROOT"
		echo "$GATE_PARENT. IN NS ns.$GATE_PARENT."
		echo "ns.$GATE_PARENT. IN A $ROLL_ROOT"
		gate_tool dnssec-dsfromkey -2 "$ROLL_PARENT_KEY"
	} | roll_sign . "$ROLL_ROOT_KEY" root
	chmod a+rX "$SCRATCH/parent"
}

# Sign the parent at SERIAL, with the delegation of the zone to this server and to its secondary, and with the
# lines of standard input: a DS record, or another server.
roll_sign_parent() {
	{
		echo "@ IN SOA ns host $1 3600 600 604800 300"
		echo '@ IN NS ns'
		echo "ns IN A $ROLL_ROOT"
		echo 'split IN NS ns.split'
		echo 'split IN NS late.split'
		echo "ns.split IN A $ROLL_OURS"
		echo "late.split IN A $ROLL_LATE"
		cat
	} | roll_sign "$GATE_PARENT" "$ROLL_PARENT_KEY" parent
}
# The same at a parent that runs, which then has to serve SERIAL.
roll_change_parent() {
	roll_sign_parent "$1"
	docker kill -s HUP "$(roll_name root)" >/dev/null || fail "BIND of the parent did not take the signal"
	wait_for "$WAIT" roll_serial_is "$ROLL_ROOT" "$GATE_PARENT" "$1" || fail "BIND does not serve $GATE_PARENT at serial $1"
}

# The named.conf of the BIND that holds the root and the parent.
roll_root_conf() {
	{
		echo 'options {'
		gate_options 53 "$ROLL_ROOT"
		echo '    recursion no;'
		echo '};'
		echo 'controls { };'
		echo 'zone "." { type primary; file "/zones/root.zone"; };'
		echo "zone \"$GATE_PARENT\" { type primary; file \"/zones/parent.zone\"; };"
	} >"$SCRATCH/root.conf"
}

# The named.conf of the secondary, whose primary is at ADDRESS. A new address goes into the same file, which
# the container of a BIND that runs holds.
roll_late_conf() {
	{
		echo 'options {'
		gate_options 53 "$ROLL_LATE"
		echo '    recursion no;'
		echo "    transfer-source $ROLL_LATE;"
		echo '    min-refresh-time 2; max-refresh-time 5;'
		echo '    min-retry-time 2; max-retry-time 5;'
		echo "    allow-transfer { $ROOT_GATEWAY; };"
		echo '};'
		echo 'controls { };'
		echo "zone \"$ROLL_ZONE\" { type secondary; primaries { $1; }; file \"/var/cache/bind/split.db\"; };"
	} >"$SCRATCH/late.conf"
}
roll_move_primary() {
	roll_late_conf "$1"
	docker kill -s HUP "$CONTAINER" >/dev/null || fail "the secondary did not take the signal"
}

# The named.conf of the resolver HOST at ADDRESS, whose cache keeps a record for CACHE seconds at most. It
# validates by the key of the root, unless it is `plain`. With a server in FORWARD it asks that one alone. It
# makes no answer from an earlier denial, so each new name needs a signature of now.
roll_resolver_conf() {
	local host=$1 address=$2 cache=$3 forward=${4:-} validation=yes
	[ "$host" != plain ] || validation=no
	{
		echo 'options {'
		gate_options 53 "$address" "$validation"
		echo '    recursion yes;'
		echo "    allow-recursion { $ROOT_SUBNET; };"
		echo "    max-cache-ttl $cache; max-ncache-ttl $cache;"
		echo '    prefetch 0; stale-answer-enable no; stale-cache-enable no;'
		echo '    servfail-ttl 0; synth-from-dnssec no;'
		[ -z "$forward" ] || echo "    forward only; forwarders { $forward; };"
		echo '};'
		echo 'controls { };'
		[ -n "$forward" ] || echo 'zone "." { type hint; file "/zones/hints"; };'
		[ "$validation" = no ] || gate_anchor "$ROLL_ROOT_KEY" .
	} >"$SCRATCH/$host.conf"
}

# The three resolvers. `below` keeps nothing, so it gets what `plain` keeps: an old signature with a new DNSKEY
# set, or the reverse.
roll_start_resolvers() {
	local at
	printf '. 3600 IN NS a.root.\na.root. 3600 IN A %s\n' "$ROLL_ROOT" >"$SCRATCH/parent/hints"
	chmod a+r "$SCRATCH/parent/hints"
	roll_resolver_conf full "$ROLL_FULL" "$ROLL_CACHE"
	roll_resolver_conf plain "$ROLL_PLAIN" "$ROLL_CACHE"
	roll_resolver_conf below "$ROLL_BELOW" 1 "$ROLL_PLAIN"
	roll_bind full "$ROLL_FULL" -v "$SCRATCH/parent:/zones:ro"
	roll_bind plain "$ROLL_PLAIN" -v "$SCRATCH/parent:/zones:ro"
	roll_bind below "$ROLL_BELOW" -v "$SCRATCH/parent:/zones:ro"
	for at in "$ROLL_FULL" "$ROLL_BELOW"; do
		wait_for "$WAIT" roll_validates "$at" || fail "the resolver at $at does not validate $ROLL_ZONE"
	done
}

# This server in its container, on the roots of the run, as the user of the run.
roll_start_ours() {
	roll_start ours "$ROLL_OURS" --init -u "$(id -u):$(id -g)" -e TADORU_TEST_SIGNING=1 -e TADORU_TEST_SIGNING_PACE=1 \
		-v "$SCRATCH:$SCRATCH" -v "$BINARY:/tadoru:ro" --entrypoint sh "$GATE_TOOLS" \
		-c "exec /tadoru --config-dir '$SCRATCH/config' --state-dir '$SCRATCH/state' --runtime-dir '$SCRATCH/run' >>'$SCRATCH/tadoru.log' 2>&1"
	wait_for "$WAIT" roll_serves_signed || {
		! grep -q 'this build signs a zone with one key alone' "$SCRATCH/tadoru.log" ||
			die "$BINARY does not open the switches of the tests. Run cargo build -p tadoru --features config/test-support"
		fail "this server does not serve $ROLL_ZONE signed"
	}
}
roll_serves_signed() {
	{ dig +short +norec +time=1 +tries=1 @"$ROLL_OURS" "$ROLL_ZONE" DNSKEY 2>/dev/null || true; } | grep -q '^257 '
}

# The change of the ZSK comes to STAGE, FIRST seconds after SINCE at the earliest, and not much later. The
# judge gets the time.
roll_step() {
	local stage=$1 since=$2 first=$3 took
	wait_for $((first + ROLL_SLACK - $(roll_since "$since"))) roll_stage_is "$stage" ||
		fail "the change of the ZSK is '$STAGE' and not '$stage' $(roll_since "$since") seconds later"
	STEPPED=$(roll_now)
	took=$((STEPPED - since))
	[ "$took" -ge $((first * 1000 - ROLL_SEEN)) ] ||
		fail "the change of the ZSK was '$stage' after $took ms, before its wait of $first seconds"
	ROLL_STAGES+=(--stage "$stage=$STEPPED")
	echo "$ROLL_ZONE: '$stage' after $((took / 1000)) seconds, where the wait is $first"
}

# The secondary has the version of now, since CURRENT. A wait counts from there.
roll_follow() {
	wait_for "$WAIT" roll_is_current || fail "the secondary does not follow this server"
	CURRENT=$(roll_now)
}

# Keep the zone of both servers under NAME for dnssec-verify, and compare them.
roll_keep() {
	local at address
	for at in ours late; do
		address=$ROLL_OURS
		[ "$at" = ours ] || address=$ROLL_LATE
		dig +noall +answer +onesoa +time=10 +tries=1 @"$address" "$ROLL_ZONE" AXFR |
			awk 'NF > 4 && $0 !~ /^;/' >"$SCRATCH/parent/updates/split-$1-$at"
	done
	diff <(gate_sorted "$SCRATCH/parent/updates/split-$1-ours") <(gate_sorted "$SCRATCH/parent/updates/split-$1-late") >&2 ||
		fail "BIND and this server differ in $ROLL_ZONE at the stage $1"
	COPIES=$((COPIES + 2))
}

# The parent names a server that does not have the zone. That holds the DS record back, also for a time after
# the parent dropped the server.
roll_first_ds() {
	local lame="$ROLL_ROOT:53" since
	wait_for "$WAIT" roll_misses "$lame/delegation" ||
		fail "the look does not name the server that has no zone, but '$UNCONFIRMED'"
	roll_change_parent 2 </dev/null
	since=$(roll_now)
	wait_for "$WAIT" roll_misses "$lame/history" ||
		fail "the look does not keep the server that the parent dropped, but '$UNCONFIRMED'"
	wait_for $((ROLL_HISTORY + ROLL_SLACK)) roll_waits_for_caches ||
		fail "the server that the parent dropped still holds the DS record back: '$DS_WAITS' '$UNCONFIRMED'"
	[ "$(roll_since "$since")" -ge $((ROLL_HISTORY - 5)) ] ||
		fail "the server that the parent dropped was forgotten after $(roll_since "$since") seconds"
	echo "$ROLL_ZONE: a server that the parent dropped held the DS record back for $(roll_since "$since") seconds"
	[ "$DS_NEEDS" = "$ROLL_FIRST" ] || die "the first DS waits for $DS_NEEDS seconds and not $ROLL_FIRST"
	since=$(roll_now)
	wait_for $((ROLL_FIRST + ROLL_SLACK)) roll_ready ||
		fail "the DS record is not ready: '$DS_STATE' '$DS_WAITS' '$UNCONFIRMED'"
	[ "$(roll_since "$since")" -ge $((ROLL_FIRST - 5)) ] || fail "the DS record was ready after $(roll_since "$since") seconds"
	echo "$ROLL_ZONE: the DS record is ready after $(roll_since "$since") seconds"
}

# An old key file has the last number that a key file can have, so nothing can get the next one, and the start
# fails, again and again. The zone keeps its keys. The later tries wait for longer, which the switch of the
# tests makes short too.
roll_fail_start() {
	local last="$SCRATCH/state/secrets/dnssec/$ROLL_ID/keys.retired-9223372036854775807.toml"
	(umask 077 && : >"$last")
	wait_for $((ROLL_AGE + ROLL_SLACK - $(roll_since "$FIRST_LOOK"))) roll_failed 3 ||
		fail "the start of the change did not fail three times with no number for its key file"
	roll_stage_is idle || fail "the change of the ZSK goes on with no number for its key file"
	rm "$last"
	echo "$ROLL_ZONE: the start failed three times with no number for its key file, and is tried again"
}
roll_failed() {
	[ "$(grep -c 'a step of the rollover of a key of a signed zone failed' "$SCRATCH/tadoru.log" || true)" -ge "$1" ]
}

# The asker stops, and its lines are judged.
roll_judge() {
	docker stop -t 20 "$(roll_name asker)" >/dev/null || fail "the asker did not stop"
	python3 -I "$here/rollover-asker.py" judge --log "$SCRATCH/asker/log" --resolver full --resolver below \
		"${ROLL_STAGES[@]}" --end "$(roll_now)" --old "$OLD" --new "$NEW" --most-ttl 25 "$@"
}

# The asker starts again, with an empty log, and gets ten rounds and a few more.
roll_ask_again() {
	ROLL_ASKED=$(roll_now)
	docker start "$(roll_name asker)" >/dev/null || fail "the asker did not start again"
	sleep 15
}
roll_judge_off() {
	docker stop -t 20 "$(roll_name asker)" >/dev/null || fail "the asker did not stop"
	python3 -I "$here/rollover-asker.py" judge-off --log "$SCRATCH/asker/log" --resolver full --resolver below \
		--stage "signed=$ROLL_ASKED" "$@" --end "$(roll_now)"
}

# The change that turns the signing off, and what this server says to it.
roll_turn_off() {
	SAID=$(curl -s --max-time 30 --unix-socket "$SCRATCH/run/api.sock" -X PATCH -H 'content-type: application/json' \
		-d '{"signing.enabled": false}' -w ' status %{http_code}' "http://localhost/api/zones/$ROLL_ID" | tr '\n' ' ') || true
	[[ $SAID == *' status 200' ]]
}

# The zone at the server at ADDRESS has no record of DNSSEC.
roll_is_unsigned() {
	local records
	records=$(dig +noall +answer +onesoa +time=10 +tries=1 @"$1" "$ROLL_ZONE" AXFR | awk 'NF > 4 && $0 !~ /^;/ { print $4 }')
	grep -qx SOA <<<"$records" && ! grep -Eqx 'DNSKEY|RRSIG|NSEC|NSEC3|NSEC3PARAM' <<<"$records"
}

# The signing ends by a change of zone.toml. This server refuses that while the parent has the DS record, and then
# until the wait is over, each time for that reason. No resolver may fail at any time, and BIND takes the
# unsigned zone.
roll_end_signing() {
	local before after dropped off='' runs=0 took said=0 needed
	roll_ask_again
	before=$(roll_serial "$ROLL_OURS" "$ROLL_ZONE")
	! roll_turn_off || fail "this server turned the signing off with the DS record at the parent"
	[[ $SAID == *"$ROLL_NOT_SEEN"* ]] ||
		fail "with the DS record at the parent, this server refuses the end of the signing for another reason: $SAID"
	roll_serial_is "$ROLL_OURS" "$ROLL_ZONE" "$before" && roll_serves_signed || fail "the refused change changed the zone"
	echo "$ROLL_ZONE: the end of the signing is refused, because no look showed that the DS record is gone"

	roll_change_parent 4 </dev/null
	dropped=$(roll_now)
	while [ "$(roll_since "$dropped")" -lt $((ROLL_DS + ROLL_SLACK)) ]; do
		if roll_turn_off; then
			off=$(roll_now)
			break
		fi
		case $SAID in
		*'The server saw no DS record at the parent, and the wait for it has '*' left.'*) runs=$((runs + 1)) ;;
		# No look came since the parent changed.
		*"$ROLL_NOT_SEEN"*) [ "$runs" = 0 ] || fail "the wait began again: $SAID" ;;
		*) fail "this server refuses the end of the signing for another reason: $SAID" ;;
		esac
		if [ "$runs" = 1 ]; then
			needed=$(curl -s --max-time 5 --unix-socket "$SCRATCH/run/api.sock" "http://localhost/api/zones/$ROLL_ID/signing" |
				python3 -I -c 'import json, sys; print(json.load(sys.stdin)["stop_wait"].get("needed_seconds"))') || true
			[ "$needed" = "$ROLL_DS" ] || die "the end of the signing waits for '$needed' seconds and not $ROLL_DS"
		fi
		sleep 2
	done
	[ -n "$off" ] || fail "this server still refuses the end of the signing $(roll_since "$dropped") seconds after the DS record went: $SAID"
	took=$((off - dropped))
	[ "$took" -ge $((ROLL_DS * 1000 - ROLL_SEEN)) ] ||
		fail "this server turned the signing off $took ms after the DS record went, before its wait of $ROLL_DS seconds"
	[ "$runs" -ge 10 ] || die "the wait for the DS record refused the change $runs times, and not 10"
	echo "$ROLL_ZONE: the wait refused the end of the signing $runs times, and it came after $((took / 1000)) seconds, where the wait is $ROLL_DS"

	roll_follow
	after=$(roll_serial "$ROLL_OURS" "$ROLL_ZONE")
	[ "$after" -gt "$before" ] || fail "the unsigned zone has serial $after, not past $before"
	roll_is_unsigned "$ROLL_OURS" || fail "this server still gives records of DNSSEC in $ROLL_ZONE"
	roll_is_unsigned "$ROLL_LATE" || fail "BIND still gives records of DNSSEC in $ROLL_ZONE"
	# Until no cache has a record of before, and ten rounds after that.
	sleep $((ROLL_CACHE + 15))
	roll_judge_off --stage "dropped=$dropped" --stage "off=$off" --cache "$ROLL_CACHE" || said=$?
	[ "$said" -ne 2 ] || die "the end of the signing says nothing"
	[ "$said" -eq 0 ] || fail "an answer failed while the signing ended"

	# Without its table the zone stays as it is, as the way back to an older build needs it.
	[ ! -e "$SCRATCH/state/secrets/dnssec/$ROLL_ID/keys.toml" ] || fail "the key file is still in its place"
	docker stop -t 10 "$(roll_name ours)" >/dev/null || fail "this server did not stop"
	sed -i.orig '/^\[signing\]$/,/^$/d' "$SCRATCH/config/zones/$ROLL_ID/zone.toml"
	rm "$SCRATCH/config/zones/$ROLL_ID/zone.toml.orig"
	! grep -q 'signing\|split_keys' "$SCRATCH/config/zones/$ROLL_ID/zone.toml" || die "the table [signing] did not go"
	docker start "$(roll_name ours)" >/dev/null || fail "this server did not start again"
	wait_for "$WAIT" roll_serial_is "$ROLL_OURS" "$ROLL_ZONE" "$after" ||
		fail "after a start with no table [signing], this server gives serial '$(roll_serial "$ROLL_OURS" "$ROLL_ZONE")' and not $after"
	roll_is_unsigned "$ROLL_OURS" || fail "after a start with no table [signing], the zone is signed"
	echo "$ROLL_ZONE: BIND has the unsigned zone at serial $after, and this server keeps that serial with no table [signing]"
}

# The control of roll_end_signing: a person ends the signing with the DS record at the parent, so what the guard
# refuses goes through. Each resolver has to fail then. They start again first, with nothing in their caches.
roll_end_signing_early() {
	local at off said=0
	docker restart -t 2 "$(roll_name full)" "$(roll_name plain)" "$(roll_name below)" >/dev/null ||
		fail "the resolvers did not start again"
	for at in "$ROLL_FULL" "$ROLL_BELOW"; do
		wait_for "$WAIT" roll_validates "$at" || fail "the resolver at $at does not validate $ROLL_ZONE"
	done
	roll_ask_again
	off=$(roll_now)
	docker exec "$(roll_name ours)" /tadoru --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" zone signing override "$ROLL_ZONE" --leave --confirm "$ROLL_ZONE" >"$SCRATCH/leave.log" 2>&1 || {
		cat "$SCRATCH/leave.log" >&2
		fail "this server did not end the signing"
	}
	wait_for "$WAIT" roll_is_unsigned "$ROLL_OURS" || fail "the signing of $ROLL_ZONE did not end"
	sleep 15
	roll_judge_off --stage "off=$off" --control || said=$?
	[ "$said" -ne 2 ] || die "the control of the end of the signing says nothing"
	[ "$said" -eq 0 ] || fail "the control failed: the signing ended with the DS record at the parent, and the resolvers do not fail as they have to"
}

rollover_gate() {
	local over taken said=0
	command -v cargo >/dev/null || die "cargo is needed to write the key file"
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	COPIES=0
	gate_images
	over=$(overlapping_networks)
	[ -z "$over" ] || die "a Docker network already holds addresses of $ROOT_SUBNET, which the run needs: $over. Remove it, then run again"
	ROOT_NETWORK="$ROLL_NAMES-$$"
	docker network create --internal --subnet "$ROOT_SUBNET" --gateway "$ROOT_GATEWAY" "$ROOT_NETWORK" >/dev/null ||
		die "the network $ROOT_NETWORK did not start"

	roll_make_root
	mkdir -p "$SCRATCH/parent/updates" "$SCRATCH/asker"
	echo 'split IN NS ns' | roll_sign_parent 1
	roll_write_config
	gate_write_keys a_key_file_is_written_for_the_rollover_gate
	roll_root_conf
	roll_late_conf "$ROLL_OURS"
	roll_bind root "$ROLL_ROOT" -v "$SCRATCH/parent:/zones:ro"
	# Before the start, so no look can come earlier than this time.
	FIRST_LOOK=$(roll_now)
	roll_start_ours
	roll_bind late "$ROLL_LATE"
	echo "BIND: $(docker exec "$CONTAINER" named -v), on the internal network $ROOT_NETWORK"
	roll_follow
	wait_for 20 roll_looked ||
		die "this server did not look at the servers of $ROLL_ZONE in 20 seconds, so $BINARY does not make the waits short"
	OLD=$ACTIVE
	roll_first_ds
	gate_ds split | sed 's/^/split 5 IN DS /' | roll_change_parent 3
	roll_start_resolvers
	roll_start asker "$ROLL_ASKER" --init -u "$(id -u):$(id -g)" -v "$here/rollover-asker.py:/asker.py:ro" \
		-v "$SCRATCH/asker:/asker" --entrypoint python3 "$GATE_TOOLS" -I /asker.py ask --zone "$ROLL_ZONE" \
		--log /asker/log --resolver "full=$ROLL_FULL" --resolver "below=$ROLL_BELOW"
	ROLL_STAGES+=(--stage "before=$(roll_now)")
	roll_follow
	roll_keep before
	if [ "$GATE_RUN" != control ]; then
		roll_move_primary "$ROLL_NOBODY"
		roll_fail_start
	fi
	roll_step published "$FIRST_LOOK" "$ROLL_AGE"
	NEW=$OTHER
	if [ "$GATE_RUN" != control ]; then
		while [ "$(roll_since "$STEPPED")" -lt "$ROLL_LATENESS" ]; do
			roll_stage_is published || fail "the change of the ZSK went on to '$STAGE' while the secondary is late"
			! roll_is_current || die "the secondary is not late"
			sleep 0.5
		done
		echo "$ROLL_ZONE: the change stood still for $ROLL_LATENESS seconds, while the secondary was late"
		roll_move_primary "$ROLL_OURS"
	fi
	roll_follow
	roll_keep published
	roll_step replaced "$CURRENT" "$ROLL_DNSKEY"
	[ "$ACTIVE $OTHER" = "$NEW $OLD" ] || fail "the ZSKs are '$ACTIVE' and '$OTHER', not $NEW and $OLD"
	roll_follow
	if [ "$GATE_RUN" = control ]; then
		sleep 15
		roll_judge --control "$STEPPED" --seen "$ROLL_SEEN" || said=$?
		[ "$said" -ne 2 ] || die "the control says nothing"
		[ "$said" -eq 0 ] || fail "the control failed: a cache that keeps the DNSKEY set past its wait does not fail as it has to"
		echo "the control holds: the run sees a wait that is shorter than the time of a cache"
		roll_end_signing_early
		echo "the control holds: the run sees a signing that ends with the DS record at the parent"
		return
	fi
	roll_keep replaced
	roll_step idle "$CURRENT" "$ROLL_SIGNATURE"
	[ "$ACTIVE $OTHER" = "$NEW -" ] || fail "the ZSKs are '$ACTIVE' and '$OTHER', not $NEW alone"
	roll_follow
	roll_keep after
	# Until no cache has a record of before.
	sleep $((ROLL_CACHE + 10))
	roll_judge || said=$?
	[ "$said" -ne 2 ] || die "the run says nothing"
	[ "$said" -eq 0 ] || fail "an answer failed while the ZSK changed"
	taken=$(gate_verified split "$ROLL_ZONE") || fail "dnssec-verify refuses a copy of $ROLL_ZONE"
	[ "$taken" = "$COPIES" ] || die "dnssec-verify judged $taken copies, not $COPIES"
	echo "dnssec-verify takes all $taken copies, of this server and of its secondary at each stage"
	roll_end_signing
	docker stop -t 10 "$(roll_name ours)" >/dev/null || fail "this server did not stop"
	[ "$(docker inspect -f '{{.State.ExitCode}}' "$(roll_name ours)")" = 0 ] || fail "this server did not stop well"
}
