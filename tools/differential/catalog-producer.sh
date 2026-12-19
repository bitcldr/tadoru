# shellcheck shell=bash
# The --catalog-producer run of run.sh: BIND is the primary of two catalog zone files and of their
# members, and this server is their consumer, with two zones of the kind secondary_catalog. run.sh
# reads this file after bind-primary.sh and catalog-consumer.sh, whose helpers it takes, and calls
# catalog_producer once the options are known. It needs the variables of run.sh: here, BINARY,
# OURS, THEIRS, SECOND, BASE, IMAGE, CONTAINER, SCRATCH, PID, SECOND_PID, names, leave, WAIT, and
# PRODUCER_RUN: empty for the whole run, `scope` for the control, `cross` for the cross-check.
# tools/differential/README.md says what each step checks.

# The two catalogs of BIND, by name, and the zones of this server that consume them.
PC_CAT=catalog.invalid
PC_CAT2=catalog2.invalid
PC_ID=catalog-bind
PC_ID2=catalog2-bind
# How long this server has to follow a change that the NOTIFY of BIND brings.
PC_WAIT=10
# The least time between two syncs of one catalog on this server, SYNC_GAP, and one second more.
PC_GAP=61
# The members at the start, as `fixture-or-scratch-id name label`. The first two are zones of the
# fixture. added.test joins in step 2, and moved.test moves to the second catalog in step 7.
PC_MEMBERS=("example-test example.test ex1" "sub-example-test sub.example.test sub1" "moved-test moved.test mv1")
PC_SCOPE='["example.test", "added.test", "moved.test", "bulk.test"]'

# The JSON of a zone of this server over its API socket, and a value of it found by a script of
# python that reads the JSON on standard input and prints its answer.
pc_json() {
	local id=$1 script=$2
	shift 2
	zone_row "$id" | python3 -I -c "$script" "$@"
}

# The ids and the labels of the members of a secondary catalog zone, one `id name label` a line,
# sorted, or nothing.
members_script='import json, sys
try:
    row = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
catalog = row.get("catalog") if isinstance(row, dict) else None
members = catalog.get("members", []) if isinstance(catalog, dict) else []
for member in sorted(members, key=lambda m: m.get("zone", "")):
    print(member.get("zone"), (member.get("name") or "").rstrip("."), member.get("label"))'
members_of() { pc_json "$1" "$members_script"; }

# The ids of the zones of this server whose made_by is a catalog, sorted.
made_script='import json, sys
try:
    rows = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for row in sorted(rows, key=lambda r: r.get("id", "")):
    if row.get("made_by") == sys.argv[1]:
        print(row.get("id"), (row.get("name") or "").rstrip("."))'
made_by() {
	curl -s --max-time 5 --unix-socket "$SCRATCH/run/api.sock" "http://localhost/api/zones" |
		python3 -I -c "$made_script" "$1" || true
}

# The value of a dotted path of the entry of a member in the report of its catalog.
member_script='import json, sys
try:
    row = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for member in (row.get("catalog") or {}).get("members", []):
    if (member.get("name") or "").rstrip(".") == sys.argv[1]:
        value = member.get(sys.argv[2])
        print("" if value is None else value)'
member_field() { pc_json "$1" "$member_script" "$2" "$3"; }

# The names that a catalog refused, one `name reason` a line.
refused_script='import json, sys
try:
    row = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for entry in (row.get("catalog") or {}).get("refused", []):
    print((entry.get("name") or "").rstrip("."), entry.get("reason"))'
refused_of() { pc_json "$1" "$refused_script"; }

# Wait before a change of a catalog, so its sync meets no SYNC_GAP: until PC_GAP seconds after the
# last sync of the consumer where that sync applied or its outcome is not known. With no sync, or
# another outcome, no wait.
pc_pace() {
	local id=$1 outcome at left
	outcome=$(row_field "$id" catalog.last_sync.outcome)
	case "$outcome" in
	applied | unknown) ;;
	*) return 0 ;;
	esac
	at=$(row_field "$id" catalog.last_sync.at)
	[ -n "$at" ] || return 0
	left=$((at + PC_GAP - $(date +%s)))
	[ "$left" -le 0 ] || sleep "$left"
}

# One update of a zone of BIND from the lines given after the zone, and the serial of the zone after
# it. The lines are arguments, not a pipe, so UPDATED_AT and UPDATED stay in this shell.
pc_update() {
	local zone=$1 before
	shift
	before=$(serial_of "$THEIRS" "$zone")
	printf '%s\n' "$@" | update_first "$zone"
	UPDATED_AT=$(date +%s)
	wait_for 5 serial_not "$THEIRS" "$zone" "$before" || fail "the update did not move the serial of $zone"
	UPDATED=$(serial_of "$THEIRS" "$zone")
}

# The HTTP status of the read of a zone of this server over its API socket.
pc_status() {
	curl -s -o /dev/null -w '%{http_code}' --max-time 5 --unix-socket "$SCRATCH/run/api.sock" \
		"http://localhost/api/zones/$1" || true
}

# The tests that wait_for runs.
pc_made() { made_by "$1" | grep -q " $2\$"; }
pc_appears() { pc_made "$1" "$2" && holds "$OURS" "$2"; }
# A member that went answers with no AA, while the process of this server runs. The names are under
# test., which this server answers itself with NXDOMAIN as a name of special use (RFC 6761), so the
# answer is not REFUSED as from a server that holds no such zone.
pc_gone() {
	kill -0 "$PID" 2>/dev/null || fail "this server stopped"
	! pc_made "$1" "$2" && status_is "$OURS" "$2" NXDOMAIN && ! holds "$OURS" "$2"
}
pc_state() { [ "$(row_field "$1" catalog.state)" = "$2" ]; }
pc_serial() { [ "$(row_field "$1" catalog.serial)" = "$2" ]; }
pc_copy() { [ "$(row_field "$1" secondary.copy.serial)" = "$2" ]; }
pc_label() { [ "$(member_field "$1" "$2" label)" = "$3" ]; }
pc_leaving() { [ "$(member_field "$1" "$2" leaving_to)" = "$3" ]; }
pc_reason() { row_field "$1" catalog.reason | grep -Fq "$2"; }

# What a failure prints of a catalog of this server: its state, its last sync, its members and the
# answer of this server to the SOA of a name.
pc_report() {
	echo "--- $1: state $(row_field "$1" catalog.state) ($(row_field "$1" catalog.reason)), serial $(row_field "$1" catalog.serial), copy $(row_field "$1" secondary.copy.serial)" >&2
	echo "--- $1: last sync $(row_field "$1" catalog.last_sync.outcome) at $(row_field "$1" catalog.last_sync.at), held $(row_field "$1" catalog.held)" >&2
	made_by "$1" | sed "s/^/--- made by $1: /" >&2
	[ -z "${2-}" ] || echo "--- the answer of this server to $2 SOA: $(status_of "$OURS" "$2")" >&2
}

# Each member of the catalog serves on this server.
pc_all_serve() {
	local entry name
	for entry in "$@"; do
		name=$(cut -d' ' -f2 <<<"$entry")
		holds "$OURS" "$name" || return 1
	done
}

# The configuration of this server, a copy of config/. alone as bind_primary makes it, so it holds
# none of the zones of the fixture: two secondary catalog zones of the catalogs of BIND.
write_producer_config() {
	local id name scope
	mkdir -p "$SCRATCH/config/zones" "$SCRATCH/state" "$SCRATCH/run"
	cp -R "$here/config/." "$SCRATCH/config/"
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
	rm -f "$SCRATCH/config/node.toml.orig"
	grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
		die "the listen line of config/node.toml did not take the port"
	! grep -Eq '^(outbound_addresses|clock_grace_minutes)' "$SCRATCH/config/node.toml" ||
		die "config/node.toml names outbound_addresses or clock_grace_minutes already"
	# No time client runs here, and no sync runs before the clock gate trusts the clock.
	printf 'outbound_addresses = ["127.0.0.1"]\nclock_grace_minutes = 0\n' >>"$SCRATCH/config/node.toml"
	scope=$PC_SCOPE
	for id in "$PC_ID" "$PC_ID2"; do
		[ "$id" = "$PC_ID" ] && name=$PC_CAT || name=$PC_CAT2
		mkdir -p "$SCRATCH/config/zones/$id"
		{
			echo "name = \"$name\""
			echo 'kind = "secondary_catalog"'
			echo "primaries = [\"127.0.0.1:$THEIRS\"]"
			echo "member_names = $scope"
		} >"$SCRATCH/config/zones/$id/zone.toml"
	done
}

# A small zone of the scratch, which BIND serves.
small_zone() {
	mkdir -p "$SCRATCH/first/$1"
	{
		echo '$TTL 300'
		echo '@    IN SOA ns1 admin ( 1 3600 600 604800 300 )'
		echo '@    IN NS  ns1'
		echo 'ns1  IN A   192.0.2.1'
		echo 'www  IN A   192.0.2.60'
	} >"$SCRATCH/first/$1/records.zone"
}

# A catalog zone file of BIND, with a REFRESH of a day, so only a NOTIFY brings a change soon, and a
# PTR for each `id name label` given.
catalog_file() {
	local file=$1 entry name label
	shift
	{
		echo '$TTL 0'
		echo "@        IN SOA invalid. invalid. ( 1 $REFRESH 600 2419200 0 )"
		echo '@        IN NS  invalid.'
		echo 'version  IN TXT "2"'
		for entry in "$@"; do
			name=$(cut -d' ' -f2 <<<"$entry")
			label=$(cut -d' ' -f3 <<<"$entry")
			echo "$label.zones IN PTR $name."
		done
	} >"$file"
}

# The files and the named.conf of BIND: the members and the two catalogs, each a primary. BIND
# notifies this server of a change of a catalog at once, and takes the updates of 127.0.0.1.
write_producer_bind() {
	local entry id name start=("${PC_MEMBERS[@]}")
	mkdir -p "$SCRATCH/first"
	for id in example-test sub-example-test; do
		mkdir -p "$SCRATCH/first/$id"
		cp "$here/zones/$id/records.zone" "$SCRATCH/first/$id/records.zone"
	done
	small_zone added-test
	small_zone moved-test
	[ "$PRODUCER_RUN" != scope ] || start+=("outside-test outside.test out1")
	catalog_file "$SCRATCH/first/$PC_CAT" "${start[@]}"
	catalog_file "$SCRATCH/first/$PC_CAT2"
	# BIND writes the journal of each update beside the file.
	chmod -R a+rwX "$SCRATCH/first"
	{
		echo 'options {'
		echo '    directory "/var/cache/bind";'
		echo "    listen-on port $THEIRS { 127.0.0.1; };"
		echo '    listen-on-v6 { none; };'
		echo '    query-source address 127.0.0.1;'
		echo '    transfer-source 127.0.0.1;'
		echo '    notify-source 127.0.0.1;'
		echo '    notify explicit;'
		echo '    notify-delay 0;'
		echo '    recursion no;'
		echo '    minimal-responses no-auth;'
		echo '    dnssec-validation no;'
		echo '    session-keyfile none;'
		echo '    allow-query { any; };'
		echo '    allow-transfer { 127.0.0.1; };'
		echo '};'
		echo 'controls { };'
		for entry in "example-test example.test" "sub-example-test sub.example.test" \
			"added-test added.test" "moved-test moved.test"; do
			id=${entry%% *}
			name=${entry#* }
			echo "zone \"$name\" { type primary; file \"/zones/$id/records.zone\"; };"
		done
		for name in "$PC_CAT" "$PC_CAT2"; do
			echo "zone \"$name\" {"
			echo '    type primary;'
			echo "    file \"/zones/$name\";"
			echo '    allow-update { 127.0.0.1; };'
			echo "    also-notify { 127.0.0.1 port $OURS; };"
			echo '};'
		done
	} >"$SCRATCH/named-first.conf"
	chmod 644 "$SCRATCH/named-first.conf"
}

# 1. The members: each one appears here and serves, with the label of the catalog of BIND, and the
# answers of both servers agree.
pc_members() {
	local entry name label compared=0
	for entry in "${PC_MEMBERS[@]}"; do
		name=$(cut -d' ' -f2 <<<"$entry")
		label=$(cut -d' ' -f3 <<<"$entry")
		wait_for "$WAIT" pc_appears "$PC_ID" "$name" ||
			fail "$name did not appear here and serve within $WAIT seconds"
		pc_label "$PC_ID" "$name" "$label" || fail "$name has not the label $label of the catalog of BIND"
		echo "this server: made $name from $PC_CAT, at the label $label"
	done
	echo
	python3 "$here/compare.py" --ours "127.0.0.1:$OURS" --theirs "127.0.0.1:$THEIRS" \
		--questions "$here/questions.txt" ${leave[@]+"${leave[@]}"} || compared=$?
	[ "$compared" -eq 0 ] || fail "the answers of the members do not agree with those of BIND"
	echo
}

# 2. A member that BIND adds to its catalog, with a NOTIFY, appears here within PC_WAIT seconds.
pc_add() {
	local since
	pc_pace "$PC_ID"
	since=$(date +%s)
	pc_update "$PC_CAT" "update add add1.zones.$PC_CAT. 0 IN PTR added.test."
	wait_for "$PC_WAIT" pc_appears "$PC_ID" added.test ||
		fail "added.test did not appear here within $PC_WAIT seconds of the update"
	echo "this server: made added.test $(($(date +%s) - UPDATED_AT)) whole seconds after the update"
	log_has_since "$CONTAINER" "$since" "zone $PC_CAT/IN: sending notifies \\(serial $UPDATED\\)" ||
		fail "BIND logged no NOTIFY of serial $UPDATED of $PC_CAT"
}

# 3. A member that BIND removes goes from here within PC_WAIT seconds.
pc_remove() {
	local id
	id=$(member_field "$PC_ID" added.test zone)
	[ -n "$id" ] || fail "added.test is not a member before its removal"
	pc_pace "$PC_ID"
	pc_update "$PC_CAT" "update delete add1.zones.$PC_CAT. PTR"
	wait_for "$PC_WAIT" pc_gone "$PC_ID" added.test || {
		pc_report "$PC_ID" added.test
		fail "added.test is still here $PC_WAIT seconds after BIND removed it"
	}
	[ "$(pc_status "$id")" = 404 ] || fail "the read of $id, the id of added.test, answers $(pc_status "$id") and not 404"
	echo "this server: deleted added.test $(($(date +%s) - UPDATED_AT)) whole seconds after the update"
}

# 4. A new label makes the member again: a new id, and the row of the old id goes.
pc_relabel() {
	local old new rows
	old=$(member_field "$PC_ID" sub.example.test zone)
	[ -n "$old" ] || fail "sub.example.test is not a member before its new label"
	pc_pace "$PC_ID"
	pc_update "$PC_CAT" "update delete sub1.zones.$PC_CAT. PTR" \
		"update add sub2.zones.$PC_CAT. 0 IN PTR sub.example.test."
	wait_for "$PC_WAIT" pc_label "$PC_ID" sub.example.test sub2 ||
		fail "sub.example.test did not take the label sub2 within $PC_WAIT seconds"
	new=$(member_field "$PC_ID" sub.example.test zone)
	[ "$new" != "$old" ] || fail "the new label of sub.example.test kept the id $old"
	rows=$(made_by "$PC_ID")
	[ -n "$rows" ] || fail "no row of this server is made by $PC_ID after the new label"
	! grep -q "^$old " <<<"$rows" || fail "the row of the old id $old of sub.example.test stays"
	wait_for "$PC_WAIT" holds "$OURS" sub.example.test || fail "sub.example.test does not serve after its new label"
	echo "this server: made sub.example.test again as $new, in place of $old"
}

# 5. Two version records break the catalog. Nothing changes here, and every member serves. A
# broken catalog makes no plan, so the serial of the report stays: the copy holds the new serial.
pc_versions() {
	local before
	before=$(members_of "$PC_ID")
	[ -n "$before" ] || fail "$PC_ID has no member before the step"
	pc_pace "$PC_ID"
	pc_update "$PC_CAT" "update add version.$PC_CAT. 0 IN TXT \"1\""
	wait_for "$PC_WAIT" pc_copy "$PC_ID" "$UPDATED" || fail "the copy of $PC_CAT did not take serial $UPDATED"
	wait_for "$PC_WAIT" pc_state "$PC_ID" broken || fail "$PC_CAT with two versions is not broken"
	pc_reason "$PC_ID" "the catalog has 2 TXT records at version.$PC_CAT." ||
		fail "the reason of the broken catalog is not its two versions: $(row_field "$PC_ID" catalog.reason)"
	[ "$(members_of "$PC_ID")" = "$before" ] || fail "the members moved while $PC_CAT was broken"
	pc_all_serve "${PC_MEMBERS[@]}" || fail "a member stopped serving while $PC_CAT was broken"
	echo "this server: $PC_CAT broken at serial $UPDATED, and the members kept"
	pc_update "$PC_CAT" "update delete version.$PC_CAT. TXT \"1\""
	wait_for "$PC_WAIT" pc_serial "$PC_ID" "$UPDATED" || fail "the plan of $PC_CAT did not read serial $UPDATED"
	pc_state "$PC_ID" valid || fail "$PC_CAT is not valid after the second version went"
	[ "$(members_of "$PC_ID")" = "$before" ] || fail "the members moved when $PC_CAT became valid again"
}

# 6. A catalog of more members than max_members: nothing changes here.
pc_too_many() {
	local before at lines=()
	before=$(members_of "$PC_ID")
	[ -n "$before" ] || fail "$PC_ID has no member before the step"
	pc_pace "$PC_ID"
	for at in $(seq 1 "${PC_BULK:-60}"); do
		lines+=("update add bulk$at.zones.$PC_CAT. 0 IN PTR m$at.bulk.test.")
	done
	pc_update "$PC_CAT" "${lines[@]}"
	wait_for "$PC_WAIT" pc_serial "$PC_ID" "$UPDATED" || fail "the plan of $PC_CAT did not read serial $UPDATED"
	pc_state "$PC_ID" over-limit || fail "$PC_CAT of ${PC_BULK:-60} more members is not over-limit"
	[ "$(members_of "$PC_ID")" = "$before" ] || fail "the members moved while $PC_CAT was over its limit"
	pc_all_serve "${PC_MEMBERS[@]}" || fail "a member stopped serving while $PC_CAT was over its limit"
	echo "this server: $PC_CAT over-limit at serial $UPDATED, and the members kept"
	lines=()
	for at in $(seq 1 "${PC_BULK:-60}"); do
		lines+=("update delete bulk$at.zones.$PC_CAT. PTR")
	done
	pc_update "$PC_CAT" "${lines[@]}"
	wait_for "$PC_WAIT" pc_serial "$PC_ID" "$UPDATED" || fail "the plan of $PC_CAT did not read serial $UPDATED"
	pc_state "$PC_ID" valid || fail "$PC_CAT is not valid after the bulk went"
	[ "$(members_of "$PC_ID")" = "$before" ] || fail "the members moved when $PC_CAT became valid again"
}

# 7. A coo of BIND moves moved.test to the second catalog with the same label: it keeps its id and
# its copy, and it serves through the move.
pc_coo() {
	local id serial transferred end
	id=$(member_field "$PC_ID" moved.test zone)
	serial=$(row_field "$id" secondary.copy.serial)
	transferred=$(row_field "$id" secondary.copy.transferred)
	[ -n "$id" ] && [ -n "$serial" ] && [ -n "$transferred" ] || fail "moved.test holds no copy before its move"
	pc_pace "$PC_ID"
	pc_update "$PC_CAT" "update add coo.mv1.zones.$PC_CAT. 0 IN PTR $PC_CAT2."
	wait_for "$PC_WAIT" pc_leaving "$PC_ID" moved.test "$PC_CAT2." || {
		refused_of "$PC_ID2" | sed 's/^/this server refused in catalog2: /' >&2
		fail "moved.test is not leaving to $PC_CAT2. within $PC_WAIT seconds of the coo"
	}
	pc_pace "$PC_ID2"
	pc_update "$PC_CAT2" "update add mv1.zones.$PC_CAT2. 0 IN PTR moved.test."
	end=$(($(date +%s) + WAIT))
	until made_by "$PC_ID2" | grep -q "^$id moved.test\$"; do
		holds "$OURS" moved.test || fail "moved.test stopped serving during its move"
		[ "$(date +%s)" -lt "$end" ] || fail "moved.test did not move to $PC_ID2 within $WAIT seconds"
		sleep 0.5
	done
	[ "$(row_field "$id" secondary.copy.serial)" = "$serial" ] &&
		[ "$(row_field "$id" secondary.copy.transferred)" = "$transferred" ] ||
		fail "moved.test did not keep its copy: serial $serial, transferred $transferred before the move"
	echo "this server: moved moved.test to $PC_CAT2 as $id, with its copy of serial $serial"
	pc_pace "$PC_ID"
	pc_update "$PC_CAT" "update delete coo.mv1.zones.$PC_CAT. PTR" "update delete mv1.zones.$PC_CAT. PTR"
	wait_for "$PC_WAIT" pc_serial "$PC_ID" "$UPDATED" || fail "the plan of $PC_CAT did not read serial $UPDATED"
	made_by "$PC_ID2" | grep -q "^$id moved.test\$" || fail "moved.test left $PC_ID2 when the old PTR went"
	holds "$OURS" moved.test || fail "moved.test does not serve after the old PTR went"
	[ -z "$(refused_of "$PC_ID")" ] || fail "$PC_ID refuses $(refused_of "$PC_ID")"
}

# The control: a member outside member_names is refused, and named in refused.
pc_scope_control() {
	local entry name
	for entry in "${PC_MEMBERS[@]}"; do
		name=$(cut -d' ' -f2 <<<"$entry")
		wait_for "$WAIT" pc_appears "$PC_ID" "$name" || fail "the control failed: $name did not appear here"
	done
	pc_made "$PC_ID" outside.test && fail "the control failed: this server made outside.test"
	refused_of "$PC_ID" | grep -qx "outside.test out-of-scope" ||
		fail "the control failed: $PC_ID does not refuse outside.test as out-of-scope: $(refused_of "$PC_ID")"
	echo "the control holds: this server made the three members in scope, refused outside.test as"
	echo "out-of-scope, and named it in refused."
}

# The cross-check: this server is the producer of catalog.invalid, as in --catalog-consumer, and
# BIND and a second scratch server both consume it. Both must make the same members.

# The JSON of a zone of the second server, and a value of a dotted path of it.
second_row() {
	curl -s --max-time 5 --unix-socket "$SCRATCH/second/run/api.sock" "http://localhost/api/zones/$1" || true
}
second_field() { second_row "$1" | python3 -I -c "$pick" "$2"; }

# The configuration of the second server: config/. alone, so it holds no zone of the fixture, with
# one secondary catalog zone of the catalog of this server.
write_second_config() {
	local root=$SCRATCH/second node
	mkdir -p "$root/config/zones/catalog-ours" "$root/state" "$root/run"
	cp -R "$here/config/." "$root/config/"
	node=$root/config/node.toml
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$SECOND\"]/" "$node"
	rm -f "$node.orig"
	grep -q "^listen = \[\"127.0.0.1:$SECOND\"\]$" "$node" || die "the listen line of the second server did not take the port"
	printf 'outbound_addresses = ["127.0.0.1"]\nclock_grace_minutes = 0\n' >>"$node"
	{
		echo "name = \"$CAT\""
		echo 'kind = "secondary_catalog"'
		echo "primaries = [\"127.0.0.1:$OURS\"]"
		# Not ".": the names are under test., which this server answers as a name of special use,
		# and "." takes no name that this server covers already.
		echo "member_names = ${CROSS_SCOPE:-[\"example.test\", \"joined.test\"]}"
	} >"$root/config/zones/catalog-ours/zone.toml"
}

# What a failure prints of the second server: its log, and the report of its catalog.
second_failure() {
	echo "--- the second server" >&2
	tail -30 "$SCRATCH/second.log" >&2 || true
	echo "--- catalog-ours: state $(second_field catalog-ours catalog.state) ($(second_field catalog-ours catalog.reason)), last sync $(second_field catalog-ours catalog.last_sync.outcome)" >&2
}

# Whether both consumers answer the SOA of a zone with AA set.
both_hold() { holds "$THEIRS" "$1" && holds "$SECOND" "$1"; }

# Whether neither consumer holds a zone: BIND refuses it, and the second server answers it with no
# AA. The names are under test., which the second server answers itself with NXDOMAIN.
neither_holds() {
	bind_runs
	kill -0 "$SECOND_PID" 2>/dev/null || fail "the second server stopped"
	status_is "$THEIRS" "$1" REFUSED && status_is "$SECOND" "$1" NXDOMAIN && ! holds "$SECOND" "$1"
}

# Wait before the join: 33 seconds after the last round of NOTIFY of this server, and 61 seconds
# after the last sync of the second server where it applied or its outcome is not known.
cross_pace() {
	local outcome at left
	catalog_pace
	outcome=$(second_field catalog-ours catalog.last_sync.outcome)
	case "$outcome" in
	applied | unknown) ;;
	*) return 0 ;;
	esac
	at=$(second_field catalog-ours catalog.last_sync.at)
	[ -n "$at" ] || return 0
	left=$((at + PC_GAP - $(date +%s)))
	[ "$left" -le 0 ] || sleep "$left"
}

catalog_cross() {
	local name build
	command -v curl >/dev/null || die "curl is needed to change this server over its socket"
	[ "$SECOND" != "$OURS" ] && [ "$SECOND" != "$THEIRS" ] || die "--second is a port of the other servers of the run"
	answers "$SECOND" && die "something already answers on 127.0.0.1:$SECOND. Stop it, or move the port"
	# One catalog alone, which notifies both consumers.
	CATALOG_IDS=("$CAT_ID")
	CATALOG_NAMES=("$CAT")
	CATALOG_NOTIFY="\"127.0.0.1:$THEIRS\", \"127.0.0.1:$SECOND\""
	write_catalog_config
	write_catalog_conf "$SCRATCH/named.conf"
	write_second_config
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

	# This server first, then both consumers, so their first transfers find it.
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!
	wait_for 20 holds "$OURS" "$CAT" || fail "this server did not serve $CAT"
	docker run -d --name "$CONTAINER" --network host --cap-add SYS_PTRACE \
		-v "$SCRATCH/named.conf:/etc/bind/named.conf:ro" "$IMAGE" -4 >/dev/null ||
		die "BIND did not start"
	"$BINARY" --config-dir "$SCRATCH/second/config" --state-dir "$SCRATCH/second/state" \
		--runtime-dir "$SCRATCH/second/run" >"$SCRATCH/second.log" 2>&1 &
	SECOND_PID=$!
	LAST_CHANGE=$(date +%s)

	for name in "${names[@]}"; do
		wait_for "$WAIT" both_hold "$name" || {
			second_failure
			fail "BIND and the second server did not both make $name within $WAIT seconds"
		}
		echo "BIND and the second server: made $name from $CAT"
	done
	wait_for 5 neither_holds "$JOINED" || fail "a consumer holds $JOINED before its join"
	cross_pace
	patch_zone "$JOINED_ID" "{\"catalog\": \"$CAT_ID\"}"
	wait_for "$CATALOG_WAIT" both_hold "$JOINED" || {
		second_failure
		fail "BIND and the second server did not both make $JOINED within $CATALOG_WAIT seconds of the join"
	}
	echo "BIND and the second server: made $JOINED $(($(date +%s) - LAST_CHANGE)) whole seconds after the join"
	catalog_loopback
	sh -c "$snapshot" sh "$SECOND_PID" | python3 "$here/sockets.py" --who "the second server" --expect "$SECOND" ||
		fail "the second server listens beyond loopback, or not on 127.0.0.1:$SECOND"
	kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/tadoru.log" >&2; die "this server stopped"; }
	echo "BIND and the second server made the same members from the catalog of this server."
}

catalog_producer() {
	local build
	if [ "$PRODUCER_RUN" = cross ]; then
		catalog_cross
		return
	fi
	command -v nsupdate >/dev/null || die "nsupdate is needed to change the catalogs of BIND"
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	write_producer_config
	write_producer_bind
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

	# BIND first, so the first try of this server finds the catalogs.
	start_bind "$CONTAINER" "$SCRATCH/named-first.conf" -v "$SCRATCH/first:/zones"
	wait_for "$WAIT" holds "$THEIRS" "$PC_CAT" || fail "BIND did not serve $PC_CAT"
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!

	if [ "$PRODUCER_RUN" = scope ]; then
		pc_scope_control
		return
	fi
	pc_members
	catalog_loopback
	pc_add
	pc_remove
	pc_relabel
	pc_versions
	pc_too_many
	pc_coo
	catalog_loopback
	kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/tadoru.log" >&2; die "this server stopped"; }
	echo "BIND: $(docker exec "$CONTAINER" named -v)"
	echo "this server: $("$BINARY" --version 2>/dev/null || echo "$BINARY")"
	echo "This server consumed both catalogs of BIND: the members, an add, a removal, a new label, two"
	echo "versions, too many members and a coo."
}
