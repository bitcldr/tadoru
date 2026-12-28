# shellcheck shell=bash
# The --signing-gate run of run.sh and its control: this server signs six zones, one for each pair of
# an algorithm and a chain of denial, and BIND holds their parent, gate.example, with the DS records
# that `tadoru zone signing show` prints. delv has the key of that parent as its one trust anchor, so
# each answer of a child is taken only through the delegation. run.sh reads this file after
# bind-primary.sh, whose helpers it takes, and calls signing_gate once the options are known. It needs
# the variables of run.sh: here, repo, BINARY, OURS, THEIRS, SECOND, BASE, IMAGE, CONTAINER,
# SECOND_CONTAINER, ROOT_CONTAINERS, SCRATCH, PID, WAIT, and GATE_RUN: empty for the run, `control`
# for its control. tools/differential/README.md says what each step checks.
#
# After the zones, the run has the same BIND, a secondary of two of them, take 100 updates of each, and
# dnssec-verify judges the zone at each serial. Then BIND, a secondary of two others, follows a renewal of their
# signatures and nothing else. A signature is due when half of its days are over, so the run moves the
# clock of each program that reads it forward, with faketime in the container of the tools. It cannot
# go back: the server refuses to sign where its clock reads earlier than its build.

# The image of BIND with its tools, which signs the parent and has delv. --tsig builds the same one.
GATE_TOOLS="tadoru-differential-tsig"
# The start of the name of each container of this run.
GATE_NAMES="${TADORU_GATE_NAMES:-tadoru-differential-gate}"
CONTAINER="$GATE_NAMES-parent-$$"
SECOND_CONTAINER="$GATE_NAMES-resolver-$$"
GATE_TOOL="$GATE_NAMES-tool-$$"
# stop() of run.sh removes each of these, where a tool of BIND is left.
ROOT_CONTAINERS+=("$GATE_TOOL")
# The parent, which BIND signs, and its children, which this server signs. gate_keys.rs of `signer`
# writes a key file for each child.
GATE_PARENT=gate.example
# Which clock delv reads: empty for the true one.
GATE_CLOCK=""
GATE_ZONES=(rsa-nsec rsa-nsec3 p256-nsec p256-nsec3 ed-nsec ed-nsec3)
# How many zones the run must judge, so a zone that leaves the list is noticed.
GATE_COUNT=6
# The zone whose DS record the control changes.
GATE_TORN=ed-nsec
# The children that BIND takes as a secondary. Their signatures hold GATE_DAYS days, the least a zone
# can ask for, and the renewal comes with the clock GATE_LATER days forward, past half of them.
GATE_COPIED=(p256-nsec ed-nsec3)
GATE_DAYS=14
GATE_LATER=10
# The copied zone of the restore, and the roots of the server that a command of gate_ours takes.
GATE_RESTORED=p256-nsec
GATE_ROOTS=""
# The children that take GATE_UPDATES updates each, one for each chain, with BIND as a secondary. No other
# step uses their serial or their files.
GATE_UPDATED=(ed-nsec p256-nsec3)
# The key of the client that sends them.
GATE_KEY=client.gate.test
GATE_UPDATES=100
# This server with its clock forward, in a container.
GATE_OURS="$GATE_NAMES-ours-$$"
ROOT_CONTAINERS+=("$GATE_OURS")

# The number of the algorithm of the child ZONE in DNSSEC, and its word in zone.toml.
gate_number() {
	case "$1" in rsa-*) echo 8 ;; p256-*) echo 13 ;; ed-*) echo 15 ;; esac
}
gate_word() {
	case "$1" in rsa-*) echo rsasha256 ;; p256-*) echo ecdsap256sha256 ;; ed-*) echo ed25519 ;; esac
}
# The chain of denial of the child ZONE, as zone.toml names it.
gate_denial() {
	case "$1" in *-nsec3) echo nsec3 ;; *) echo nsec ;; esac
}
gate_id() { echo "$1-${GATE_PARENT//./-}"; }
# What makes a program in a container, and each program that it starts, read a wall clock GATE_LATER
# days forward. The monotonic clock stays: a timed wait of a thread would otherwise end days later.
gate_faked() {
	# shellcheck disable=SC2016
	echo 'export LD_PRELOAD=$(echo /usr/lib/*/faketime/libfaketime.so.1) FAKETIME=+'"$GATE_LATER"'d FAKETIME_DONT_FAKE_MONOTONIC=1; exec "$@"'
}
gate_is_copied() { [[ " ${GATE_COPIED[*]} " == *" $1 "* ]]; }
gate_is_updated() { [[ " ${GATE_UPDATED[*]} " == *" $1 "* ]]; }

# Run a tool of BIND in a container with no network, on the directory of the parent, as the user of
# the run.
gate_tool() {
	local tool=$1
	shift
	timeout -k 5 180 docker run --rm --init --name "$GATE_TOOL" --network none \
		-u "$(id -u):$(id -g)" -v "$SCRATCH/parent:/zones" -w /zones \
		--entrypoint "$tool" "$GATE_TOOLS" "$@"
}

# A command of this server, on the roots below GATE_ROOTS: those of the run, or those of the new
# machine of the restore.
gate_ours() {
	local roots=${GATE_ROOTS:-$SCRATCH}
	TADORU_TEST_SIGNING=1 "$BINARY" --config-dir "$roots/config" --state-dir "$roots/state" \
		--runtime-dir "$roots/run" "$@"
}

# The configuration of this server: the six children, each signed, with a name for each kind of
# answer that the run asks for.
gate_write_config() {
	local zone dir part parts
	mkdir -p "$SCRATCH/config/zones" "$SCRATCH/state" "$SCRATCH/run"
	cp -R "$here/config/." "$SCRATCH/config/"
	sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
	rm -f "$SCRATCH/config/node.toml.orig"
	grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
		die "the listen line of config/node.toml did not take the port"
	# The clock counts as confirmed at once, by a file and not by the host.
	touch "$SCRATCH/synchronized"
	printf 'outbound_addresses = ["127.0.0.1"]\nclock_grace_minutes = 0\nclock_synchronized_file = "%s"\n' \
		"$SCRATCH/synchronized" >>"$SCRATCH/config/node.toml"
	for zone in "${GATE_ZONES[@]}"; do
		dir="$SCRATCH/config/zones/$(gate_id "$zone")"
		mkdir -p "$dir"
		{
			echo "name = \"$zone.$GATE_PARENT\""
			echo
			echo '[signing]'
			echo 'enabled = true'
			echo "algorithm = \"$(gate_word "$zone")\""
			echo "denial = \"$(gate_denial "$zone")\""
			if gate_is_copied "$zone"; then
				echo "signature_days = $GATE_DAYS"
				echo
				echo '[[transfer.allow]]'
				echo 'from = ["127.0.0.1"]'
			fi
			if gate_is_updated "$zone"; then
				echo
				echo '[[transfer.allow]]'
				echo 'from = ["127.0.0.0/8"]'
				echo
				echo '[[update.allow]]'
				echo "key = [\"$GATE_KEY\"]"
				echo "names = [\"$zone.$GATE_PARENT\", \"*.$zone.$GATE_PARENT\"]"
				echo 'types = ["*"]'
			fi
		} >"$dir/zone.toml"
		# notify is a key of the zone, so it stands before the first table.
		! gate_is_copied "$zone" || sed -i "1a notify = [\"127.0.0.1:$THEIRS\"]" "$dir/zone.toml"
		cat >"$dir/records.zone" <<-'END'
			$TTL 300
			@ IN SOA ns admin 1 3600 600 432000 300
			@ IN NS ns
			ns IN A 192.0.2.1
			www IN A 192.0.2.80
			*.wild IN TXT "w"
			leaf.deep IN A 192.0.2.4
			alias IN CNAME www
			tree IN DNAME sub
			x.sub IN A 192.0.2.7
			child IN NS ns.child
			ns.child IN A 192.0.2.5
		END
		# A renewal changes each signature, and the server keeps a difference only where it is smaller
		# than the whole zone (RFC 1995 section 5). So a zone that BIND copies has more data than signatures.
		# An updated zone has room for the differences of a group.
		parts=0
		! gate_is_copied "$zone" || parts=40
		! gate_is_updated "$zone" || parts=240
		for part in $(seq "$parts"); do
			# BIND takes 100 records in one set.
			printf 'bulk%s IN TXT "%s %0200d"\n' $((part / 60)) "$part" 0
		done >>"$dir/records.zone"
	done
}

# The key file of each child, from the ignored test TEST of `signer`. Its keys are test keys.
gate_write_keys() {
	local test=$1 zone
	(cd "$repo" && TADORU_GATE_KEYS="$SCRATCH/state/secrets/dnssec" cargo test -q -p signer --test gate_keys \
		-- --ignored --exact "$test") >"$SCRATCH/signer.log" 2>&1 || {
		cat "$SCRATCH/signer.log" >&2
		die "the test of signer wrote no key files"
	}
	for zone in "${GATE_ZONES[@]}"; do
		[ -f "$SCRATCH/state/secrets/dnssec/$(gate_id "$zone")/keys.toml" ] ||
			die "the test of signer wrote no key file of $zone"
	done
	chmod -R go-rwx "$SCRATCH/state"
}

# Whether this server serves the child ZONE with its key.
gate_signed() {
	{ dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$OURS" "$1.$GATE_PARENT" DNSKEY 2>/dev/null || true; } |
		grep -q '^257 '
}

gate_started_or_ended() { gate_signed "${GATE_ZONES[0]}" || ! kill -0 "$PID" 2>/dev/null; }

# Start this server, and wait until it serves each child signed. The switch that opens signing works
# in a debug build with the hooks of the tests alone, so any other binary ends here.
gate_start_ours() {
	local zone
	# The binary itself and no function, so PID is the server: run.sh stops it by that.
	TADORU_TEST_SIGNING=1 "$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >>"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!
	wait_for "$WAIT" gate_started_or_ended || fail "this server does not serve ${GATE_ZONES[0]}.$GATE_PARENT signed"
	if ! kill -0 "$PID" 2>/dev/null; then
		! grep -q 'signing a zone is not open in this build' "$SCRATCH/tadoru.log" ||
			die "$BINARY does not open TADORU_TEST_SIGNING, so it signs no zone. Run cargo build -p tadoru --features settings/test-support, and pass target/debug/tadoru"
		fail "this server ended at its start"
	fi
	for zone in "${GATE_ZONES[@]}"; do
		wait_for "$WAIT" gate_signed "$zone" || fail "this server does not serve $zone.$GATE_PARENT signed"
	done
}

# The DS records of the child ZONE, as data alone, one to a line.
gate_ds() {
	gate_ours zone signing show "$(gate_id "$1")" --json |
		python3 -I -c 'import json, sys
for ds in json.load(sys.stdin)["ds"]:
    print(ds["record"])'
}

# The trust anchor of delv or named from the key file KEY of BIND: the key of ZONE, or of the parent.
gate_anchor() {
	grep -v '^;' "$SCRATCH/parent/$1.key" | awk -v zone="${2:-$GATE_PARENT}" '{
		printf "trust-anchors { \"%s\" static-key %s %s %s \"", zone, $4, $5, $6
		for (at = 7; at <= NF; at++) printf "%s", $at
		print "\"; };"
	}'
}

# Sign the parent: a key of BIND, the delegation of each child with its DS records from this server,
# and the anchor of delv. In the control, the digest of one DS record has one digit changed.
gate_sign_parent() {
	local zone key ds last
	mkdir -p "$SCRATCH/parent"
	key=$(gate_tool dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$GATE_PARENT") || die "BIND made no key of $GATE_PARENT"
	{
		echo '$TTL 300'
		echo '@ IN SOA ns1 hostmaster 1 3600 600 604800 300'
		echo '@ IN NS ns1'
		echo 'ns1 IN A 192.0.2.1'
		grep -v '^;' "$SCRATCH/parent/$key.key"
	} >"$SCRATCH/parent/plain"
	for zone in "${GATE_ZONES[@]}"; do
		ds=$(gate_ds "$zone") || fail "this server shows no signing of $zone.$GATE_PARENT"
		[ -n "$ds" ] || fail "this server shows no DS record of $zone.$GATE_PARENT"
		if [ "$GATE_RUN" = control ] && [ "$zone" = "$GATE_TORN" ]; then
			[ "$(wc -l <<<"$ds")" = 1 ] || die "the control expects one DS record of $zone"
			last=${ds: -1}
			if [ "$last" = 0 ]; then ds="${ds%?}1"; else ds="${ds%?}0"; fi
		fi
		echo "$zone IN NS ns.$zone" >>"$SCRATCH/parent/plain"
		echo "ns.$zone IN A 192.0.2.1" >>"$SCRATCH/parent/plain"
		sed "s/^/$zone IN DS /" <<<"$ds" >>"$SCRATCH/parent/plain"
	done
	# The signatures hold past the days that a later step moves the clock.
	gate_tool dnssec-signzone -q -z -e now+2592000 -o "$GATE_PARENT" -f parent.zone plain >/dev/null ||
		die "BIND did not sign $GATE_PARENT"
	gate_anchor "$key" >"$SCRATCH/parent/anchor"
	chmod -R a+rX "$SCRATCH/parent"
	chmod go-rwx "$SCRATCH"/parent/*.private
}

# The options that each BIND of a gate has, on PORT of ADDRESS, or of 127.0.0.1. VALIDATION is `no` or `yes`.
gate_options() {
	local port=$1 address=${2:-127.0.0.1} validation=${3:-no}
	echo '    directory "/var/cache/bind";'
	echo "    listen-on port $port { $address; };"
	echo '    listen-on-v6 { none; };'
	echo "    query-source address $address;"
	echo "    dnssec-validation $validation;"
	echo '    session-keyfile none;'
	echo '    allow-query { any; };'
	echo '    notify no;'
}

# The named.conf of the BIND that holds the parent, and that is a secondary of the copied children. It
# keeps each copy in a file, which a BIND that starts again loads.
gate_parent_conf() {
	local zone
	mkdir -p "$SCRATCH/copies"
	# The user of BIND in the container writes here.
	chmod 777 "$SCRATCH/copies"
	{
		echo 'options {'
		gate_options "$THEIRS"
		echo '    recursion no;'
		echo '    transfer-source 127.0.0.1;'
		# This server gives one address two transfers at once and refuses the third.
		echo '    transfers-per-ns 1;'
		echo '};'
		echo 'controls { };'
		echo "zone \"$GATE_PARENT\" { type primary; file \"/zones/parent.zone\"; };"
		for zone in "${GATE_COPIED[@]}" "${GATE_UPDATED[@]}"; do
			echo "zone \"$zone.$GATE_PARENT\" { type secondary; primaries { 127.0.0.1 port $OURS; };" \
				"allow-transfer { 127.0.0.1; }; file \"/copies/$zone.db\"; };"
		done
	} >"$SCRATCH/named-parent.conf"
	chmod 644 "$SCRATCH/named-parent.conf"
}

# The named.conf of the BIND that delv asks. It forwards each name to the server of its zone, the
# children to the port CHILDREN, and validates nothing, so delv alone judges. Its last resort is the
# BIND of the parent, so no query leaves the host.
gate_resolver_conf() {
	local children=$1 zone
	{
		echo 'options {'
		gate_options "$SECOND"
		echo '    recursion yes;'
		echo '    allow-recursion { 127.0.0.1; };'
		echo '    qname-minimization off;'
		echo '    forward only;'
		echo "    forwarders { 127.0.0.1 port $THEIRS; };"
		echo '};'
		echo 'controls { };'
		for zone in "${GATE_ZONES[@]}"; do
			echo "zone \"$zone.$GATE_PARENT\" { type forward; forward only; forwarders { 127.0.0.1 port $children; }; };"
		done
	} >"$SCRATCH/named-resolver.conf"
	chmod 644 "$SCRATCH/named-resolver.conf"
}

# What delv says of NAME RTYPE, through the resolver, with the anchor of the parent alone. Where
# GATE_CLOCK is `later`, delv reads the later clock.
gate_delv() {
	local run=(delv)
	[ "$GATE_CLOCK" != later ] || run=(sh -c "$(gate_faked)" sh delv)
	timeout -k 5 180 docker run --rm --init --name "$GATE_TOOL" --network host \
		-v "$SCRATCH/parent:/zones:ro" --entrypoint "${run[0]}" "$GATE_TOOLS" "${run[@]:1}" \
		-4 @127.0.0.1 -p "$SECOND" -a /zones/anchor "+root=$GATE_PARENT" "$1" "$2" 2>&1 || true
}

# One answer of delv: the line VERDICT of its report, the text HOLDS, and no part that is unsigned.
# A failure prints the report.
gate_answer() {
	local name=$1 rtype=$2 verdict=$3 holds=$4
	SAID=$(gate_delv "$name" "$rtype")
	grep -qx -- "$verdict" <<<"$SAID" && grep -Fq -- "$holds" <<<"$SAID" && ! grep -q 'unsigned answer' <<<"$SAID" &&
		return
	echo "delv does not take $name $rtype: no line '$verdict' with '$holds':" >&2
	echo "$SAID" >&2
	return 1
}

# Ask each kind of answer of the child ZONE, and set PASSED and FAILED. REFUSED counts the failures
# that delv calls a broken chain or no valid signature, rather than no answer at all.
gate_judge() {
	local zone=$1.$GATE_PARENT name rtype verdict holds
	local yes='; fully validated' no='; negative response, fully validated'
	PASSED=0 FAILED=0 REFUSED=0
	while IFS='|' read -r name rtype verdict holds <&3; do
		if gate_answer "$name" "$rtype" "$verdict" "$holds"; then
			PASSED=$((PASSED + 1))
		else
			FAILED=$((FAILED + 1))
			if grep -Eq 'resolution failed: (broken trust chain|no valid)' <<<"$SAID"; then
				REFUSED=$((REFUSED + 1))
			fi
		fi
	done 3<<-END
		www.$zone|A|$yes|192.0.2.80
		any.wild.$zone|TXT|$yes|"w"
		missing.$zone|A|$no|ncache nxdomain
		www.$zone|TXT|$no|ncache nxrrset
		deep.$zone|A|$no|ncache nxrrset
		alias.$zone|A|$yes|CNAME
		x.tree.$zone|A|$yes|192.0.2.7
		child.$zone|DS|$no|ncache nxrrset
		$zone|DNSKEY|$yes|DNSKEY	257 3 $(gate_number "$1")
	END
}

# The answer of this server for a name that the child ZONE does not have carries the chain of denial
# that the zone names, and no other one.
gate_chain() {
	local zone=$1.$GATE_PARENT kinds want
	want=$(gate_denial "$1" | tr '[:lower:]' '[:upper:]')
	kinds=$(dig +noall +authority +dnssec +norec +time=5 +tries=1 @127.0.0.1 -p "$OURS" "missing.$zone" A |
		awk '$4 == "NSEC" || $4 == "NSEC3" { print $4 }' | sort -u | paste -sd ' ' -)
	[ "$kinds" = "$want" ] || fail "$zone denies a name with '$kinds', not with $want"
}

signing_gate_control() {
	local zone torn=0 key
	echo "the control: one digit of the DS record of $GATE_TORN is changed"
	for zone in "${GATE_ZONES[@]}"; do
		gate_judge "$zone" 2>/dev/null
		if [ "$zone" = "$GATE_TORN" ]; then
			[ "$PASSED" = 0 ] && [ "$REFUSED" = "$FAILED" ] ||
				fail "the control failed: $PASSED answers of $zone validate with a wrong DS record, and delv refuses $REFUSED of $FAILED"
			echo "$zone: delv refuses all $REFUSED answers"
			torn=$((torn + 1))
		else
			[ "$FAILED" = 0 ] || fail "the control failed: $FAILED answers of $zone, whose DS record is right, do not validate"
			echo "$zone: all $PASSED answers validate"
		fi
	done
	[ "$torn" = 1 ] || die "the control changed the DS record of no zone of the list"
	key=$(gate_tool dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$GATE_PARENT") || die "BIND made no second key"
	gate_anchor "$key" >"$SCRATCH/parent/anchor"
	for zone in "${GATE_ZONES[@]}"; do
		gate_judge "$zone" 2>/dev/null
		[ "$PASSED" = 0 ] && [ "$REFUSED" = "$FAILED" ] ||
			fail "the control failed: with the anchor of another key, $PASSED answers of $zone validate, and delv refuses $REFUSED of $FAILED"
	done
	echo "the control holds: a wrong DS record fails its zone alone, and an anchor of another key fails all $GATE_COUNT zones"
	signing_gate_no_renewal
}

# The BIND of the parent and of the copies, or the resolver, with the later clock: a new container in
# the place of the one of CONTAINER, on the same configuration and files.
gate_start_later() {
	local container=$1 conf=$2
	shift 2
	docker rm -f "$container" >/dev/null || fail "$container did not stop"
	docker run -d --name "$container" --network host -v "$conf:/etc/bind/named.conf:ro" "$@" \
		--entrypoint sh "$IMAGE" -c "$(gate_faked)" sh /usr/sbin/named -g -u bind -c /etc/bind/named.conf -4 >/dev/null ||
		die "the container $container did not start"
}

# The serial of the copied child ZONE is SERIAL or later, at the server on 127.0.0.1:PORT.
gate_reached() {
	local serial
	serial=$(serial_of "$1" "$2.$GATE_PARENT")
	[ -n "$serial" ] && [ "$serial" -ge "$3" ]
}

# When the signature of the SOA record of ZONE ends, at the server on 127.0.0.1:PORT.
gate_ends() {
	dig +noall +answer +dnssec +norec +time=5 +tries=1 @127.0.0.1 -p "$1" "$2" SOA |
		awk '$4 == "RRSIG" && $5 == "SOA" { print $9 }'
}

# Start this server with the later clock, in a container, on the roots below the directory ROOTS. Its
# log goes to later.log.
gate_start_ours_later() {
	local roots=$1
	docker rm -f "$GATE_OURS" >/dev/null 2>&1 || true
	: >"$SCRATCH/later.log"
	docker run -d --init --name "$GATE_OURS" --network host -u "$(id -u):$(id -g)" \
		-e TADORU_TEST_SIGNING=1 -v "$SCRATCH:$SCRATCH" -v "$BINARY:/tadoru:ro" --entrypoint sh "$GATE_TOOLS" \
		-c "exec >>'$SCRATCH/later.log' 2>&1; $(gate_faked)" sh /tadoru --config-dir "$roots/config" \
		--state-dir "$roots/state" --runtime-dir "$roots/run" >/dev/null ||
		die "this server did not start in its container"
}

gate_stop_ours_later() {
	docker stop -t 10 "$GATE_OURS" >/dev/null || fail "this server did not stop"
	[ "$(docker inspect -f '{{.State.ExitCode}}' "$GATE_OURS")" = 0 ] || fail "this server did not stop well"
}

# Stop this server, and start it again with the later clock. BIND, the resolver and delv take that clock
# first, so the NOTIFY of this server finds BIND.
gate_move_clock() {
	local zone name serial
	local -A before
	for zone in "${GATE_COPIED[@]}"; do before[$zone]=$(serial_of "$THEIRS" "$zone.$GATE_PARENT"); done
	if [ -n "$PID" ]; then
		kill "$PID"
		wait "$PID" || fail "this server did not stop well"
		PID=""
	fi
	GATE_CLOCK=later
	gate_start_later "$CONTAINER" "$SCRATCH/named-parent.conf" -v "$SCRATCH/parent:/zones:ro" -v "$SCRATCH/copies:/copies"
	gate_start_later "$SECOND_CONTAINER" "$SCRATCH/named-resolver.conf"
	wait_for "$WAIT" holds "$THEIRS" "$GATE_PARENT" || fail "BIND does not serve $GATE_PARENT at the later clock"
	for zone in "${GATE_COPIED[@]}"; do
		name=$zone.$GATE_PARENT
		wait_for "$WAIT" serial_is "$THEIRS" "$name" "${before[$zone]}" || fail "BIND did not load its copy of $name again"
	done
	gate_start_ours_later "$1"
}

# The control of the renewal: the clock goes one day forward alone, so no signature is due, and this
# server and BIND must keep each serial.
signing_gate_no_renewal() {
	local zone name
	local -A first
	for zone in "${GATE_COPIED[@]}"; do
		name=$zone.$GATE_PARENT
		first[$zone]=$(serial_of "$OURS" "$name")
		wait_for "$WAIT" serial_is "$THEIRS" "$name" "${first[$zone]}" || fail "BIND has no copy of $name"
	done
	GATE_LATER=1
	gate_move_clock "$SCRATCH"
	wait_for "$WAIT" holds "$OURS" "${GATE_COPIED[0]}.$GATE_PARENT" || fail "this server did not start again"
	# Longer than the NOTIFY of the two zones of a renewal takes.
	sleep 45
	for zone in "${GATE_COPIED[@]}"; do
		name=$zone.$GATE_PARENT
		[ "$(serial_of "$OURS" "$name")" = "${first[$zone]}" ] && [ "$(serial_of "$THEIRS" "$name")" = "${first[$zone]}" ] ||
			fail "the control failed: $name has a new serial one day later"
	done
	echo "the control holds: one day later no signature is due, and this server and BIND keep each serial"
	gate_stop_ours_later
}

# Whether BIND takes the updates up to AT as one group. This server starts six transfers a minute for one
# address, so a transfer for each update needs more than half an hour. Each group but the last one ends with a
# cut in place, so BIND is compared where a name has lost its signatures.
gate_group_ends() { [ $(($1 % 20)) = 14 ] || [ "$1" = "$GATE_UPDATES" ]; }

# The transfers of the zone with the id ID to BIND that the log of this server names, one to a line.
gate_transfers() { grep -E "sent a zone transfer zone=$1 .* client=127\.0\.0\.1 " "$SCRATCH/tadoru.log" || true; }

# This server sent BIND the zone ID from the serial FROM to the serial TO as COUNT differences.
gate_sent() { gate_transfers "$1" | grep -q " serial=$3 .* kind=\"ixfr-incremental\" from=$2 differences=$4 "; }

# The lines of nsupdate for the update AT of the zone NAME, whose clients have SERIAL. The first five of
# ten add a name, take it away, make a name, put a cut above it, and take the cut away. The name below the
# cut is glue then, so an update that does not name it takes its signatures away. The seventh gives the address
# of the sixth another lifetime. Each twentieth asks for a serial of its own, with another RETRY.
gate_change() {
	local at=$1 name=$2 serial=$3 last=$(($1 % 200 + 1)) block=$((($1 - 1) / 10))
	case $((at % 10)) in
	1 | 6) echo "update add a$at.$name. 300 IN A 192.0.2.$last" ;;
	2) echo "update delete a$((at - 1)).$name. A" ;;
	3) echo "update add host.cut$block.$name. 300 IN A 192.0.2.$last" ;;
	4) echo "update add cut$block.$name. 300 IN NS host.cut$block.$name." ;;
	5) echo "update delete cut$block.$name. NS" ;;
	7) echo "update add a$((at - 1)).$name. $((at + 300)) IN A 192.0.2.$at" ;;
	8) echo "update add *.w$at.$name. 300 IN TXT \"$at\"" ;;
	9) echo "update add leaf.e$at.$name. 300 IN AAAA 2001:db8::$last" ;;
	0)
		if [ $((at % 20)) = 0 ]; then
			echo "update add $name. 300 IN SOA ns.$name. admin.$name. $((serial + 1000)) 3600 $((600 + at)) 432000 300"
		else
			echo "update add $name. 300 IN TXT \"$at\""
		fi
		;;
	esac
}

# Write the zone NAME of the server on 127.0.0.1:PORT to FILE, one record to a line, asked from SOURCE.
gate_copy_of() {
	dig +noall +answer +onesoa +time=10 +tries=1 -b "$3" @127.0.0.1 -p "$1" "$2" AXFR |
		awk 'NF > 4 && $0 !~ /^;/' >"$4"
}

# BIND takes the zone NAME up to SERIAL. This server sends one address one NOTIFY in 15 seconds, so the run
# sends its own, and again where the transfers of the minute were used up.
gate_followed() {
	local end=$(($(date +%s) + WAIT + 60))
	while [ "$(date +%s)" -lt "$end" ]; do
		dig +opcode=notify +norec +time=5 +tries=1 @127.0.0.1 -p "$THEIRS" "$1" SOA >/dev/null || return 1
		! wait_for 5 serial_is "$THEIRS" "$1" "$2" || return 0
	done
	return 1
}

# The records of FILE in one order, with one space between the fields.
gate_sorted() { awk '{ $1 = $1; print }' "$1" | sort; }

# Whether dnssec-verify takes each file of $SCRATCH/parent/updates that starts with ZONE. It prints how
# many files it took, and the report of each one that it refuses.
gate_verified() {
	# shellcheck disable=SC2016
	gate_tool sh -c 'taken=0 bad=0
for file in updates/"$1"-*; do
	if said=$(dnssec-verify -q -z -o "$2" "$file" 2>&1); then taken=$((taken + 1)); else
		bad=1; echo "$file: $said" >&2
	fi
done
echo "$taken"; exit "$bad"' sh "$1" "$2"
}

# BIND takes GATE_UPDATES updates of each zone of GATE_UPDATED in order, by the differences alone, and
# dnssec-verify judges the zone at each serial.
signing_gate_updates() {
	local zone name id at serial next held from taken file torn
	mkdir -p "$SCRATCH/parent/updates"
	# A rule by address never covers the SOA, so the client signs with a key that this server makes.
	(umask 077 && gate_ours tsig add "$GATE_KEY" >"$SCRATCH/update.key") || fail "this server did not make the key $GATE_KEY"
	for zone in "${GATE_UPDATED[@]}"; do
		name=$zone.$GATE_PARENT
		id=$(gate_id "$zone")
		serial=$(serial_of "$OURS" "$name")
		[ -n "$serial" ] || fail "this server gives no serial of $name"
		wait_for "$WAIT" serial_is "$THEIRS" "$name" "$serial" || fail "BIND has no copy of $name at serial $serial"
		held=$serial from=0
		for at in $(seq "$GATE_UPDATES"); do
			{
				echo "server 127.0.0.1 $OURS"
				echo "zone $name"
				gate_change "$at" "$name" "$serial"
				echo send
			} | nsupdate -v -k "$SCRATCH/update.key" || fail "this server did not take the update $at of $name"
			next=$(serial_of "$OURS" "$name")
			if [ $((at % 20)) = 0 ]; then
				[ "$next" = $((serial + 1000)) ] || fail "the update $at of $name asks for serial $((serial + 1000)), and the zone has '$next'"
			else
				[ "$next" = $((serial + 1)) ] || fail "the update $at of $name moved serial $serial to '$next'"
			fi
			serial=$next
			file="$SCRATCH/parent/updates/$zone-$(printf '%03d' "$at")"
			# Each copy has a source of its own, because the limit of the transfers counts by address.
			gate_copy_of "$OURS" "$name" "127.1.$at.1" "$file"
			[ "$(awk '$4 == "SOA" { print $7 }' "$file")" = "$serial" ] || fail "this server gave no whole copy of $name at serial $serial"
			gate_group_ends "$at" || continue
			gate_followed "$name" "$serial" ||
				fail "BIND holds serial '$(serial_of "$THEIRS" "$name")' of $name after the update $at, and not $serial"
			gate_copy_of "$THEIRS" "$name" 127.0.0.1 "$SCRATCH/theirs"
			diff <(gate_sorted "$file") <(gate_sorted "$SCRATCH/theirs") >&2 || fail "BIND and this server differ in $name at serial $serial"
			wait_for 5 gate_sent "$id" "$held" "$serial" $((at - from)) ||
				fail "this server did not send BIND $name from serial $held to $serial as $((at - from)) differences: $(gate_transfers "$id")"
			held=$serial from=$at
		done
		taken=$(gate_verified "$zone" "$name") || fail "dnssec-verify refuses a copy of $name"
		[ "$taken" = "$GATE_UPDATES" ] || fail "dnssec-verify judged $taken copies of $name, not $GATE_UPDATES"
		# The first copy is the one whole transfer.
		[ "$(gate_transfers "$id" | grep -vc 'kind="ixfr-incremental"' || true)" = 1 ] ||
			fail "BIND took $name whole after its first copy: $(gate_transfers "$id")"
		echo "$name: BIND took $GATE_UPDATES updates by IXFR, up to serial $serial, and dnssec-verify takes the zone at each serial"
	done
	# The control: one address of one copy is another one, so its signature is wrong.
	zone=${GATE_UPDATED[0]}
	file="$SCRATCH/parent/updates/torn-$zone"
	awk '$4 == "A" && $1 == www { $5 = "203.0.113.1" } { print }' www="www.$zone.$GATE_PARENT." \
		"$SCRATCH/parent/updates/$zone-$GATE_UPDATES" >"$file"
	if torn=$(gate_verified torn "$zone.$GATE_PARENT" 2>&1); then fail "dnssec-verify takes a copy with a changed address: $torn"; fi
	grep -q "No correct .* signature for www\.$zone\.$GATE_PARENT A$" <<<"$torn" || fail "dnssec-verify refuses the changed copy for another reason: $torn"
	echo "the control holds: dnssec-verify refuses a copy with one changed address"
}

# A BIND secondary keeps each copied zone with this server stopped, then follows a renewal of this
# server: new signatures and no other change, over a transfer that a NOTIFY brought.
signing_gate_secondary() {
	local zone name id end types way pid
	local -A first ends
	for zone in "${GATE_COPIED[@]}"; do
		name=$zone.$GATE_PARENT
		first[$zone]=$(serial_of "$OURS" "$name")
		[ -n "${first[$zone]}" ] || fail "this server gives no serial of $name"
		wait_for "$WAIT" serial_is "$THEIRS" "$name" "${first[$zone]}" ||
			fail "BIND has no copy of $name at serial ${first[$zone]}"
		ends[$zone]=$(gate_ends "$THEIRS" "$name")
		echo "$name: BIND, a secondary, has serial ${first[$zone]}, whose signatures end at ${ends[$zone]}"
	done

	gate_backup
	kill "$PID"
	wait "$PID" || fail "this server did not stop well"
	PID=""
	gate_resolver_conf "$THEIRS"
	docker rm -f "$SECOND_CONTAINER" >/dev/null || fail "the resolver did not stop"
	start_bind "$SECOND_CONTAINER" "$SCRATCH/named-resolver.conf"
	wait_for "$WAIT" status_is "$SECOND" "$GATE_PARENT" NOERROR || fail "the resolver does not answer"
	for zone in "${GATE_COPIED[@]}"; do
		gate_judge "$zone"
		[ "$FAILED" = 0 ] || fail "$FAILED answers of the copy of $zone.$GATE_PARENT do not validate with this server stopped"
		echo "$zone.$GATE_PARENT: all $PASSED answers of the copy of BIND validate with this server stopped"
	done

	gate_move_clock "$SCRATCH"
	# This server sends one address two NOTIFY messages at once and then one in 15 seconds. The start
	# used the first two for the old serial, so those of the renewal can take 30 seconds more.
	end=$(($(date +%s) + WAIT + 60))
	for zone in "${GATE_COPIED[@]}"; do
		name=$zone.$GATE_PARENT
		id=$(gate_id "$zone")
		while ! gate_reached "$THEIRS" "$zone" $((first[$zone] + 1)); do
			[ "$(date +%s)" -lt "$end" ] || {
				tail -40 "$SCRATCH/later.log" >&2
				fail "BIND holds serial '$(serial_of "$THEIRS" "$name")' of $name, and no renewed one after ${first[$zone]}"
			}
			sleep 0.5
		done
		log_has "$CONTAINER" "zone $name/IN: notify from 127\.0\.0\.1#" || fail "BIND got no NOTIFY of $name"
		[ "$(serial_of "$OURS" "$name")" = "$(serial_of "$THEIRS" "$name")" ] ||
			fail "BIND and this server differ in the serial of $name"
		[[ $(gate_ends "$THEIRS" "$name") > ${ends[$zone]} ]] ||
			fail "the signatures of the copy of $name end at $(gate_ends "$THEIRS" "$name"), no later than before"
		types=$(dig +noall +answer +onesoa +time=5 +tries=1 @127.0.0.1 -p "$OURS" "$name" "IXFR=${first[$zone]}" |
			awk 'NF > 4 && $0 !~ /^;/ { print $4 }' | sort -u | paste -sd ' ' -)
		[ "$types" = "RRSIG SOA" ] ||
			fail "the difference of $name from serial ${first[$zone]} holds the types '$types', not RRSIG and SOA alone"
		# The way of the transfer that BIND took, by the log of this server. The dig above came after it.
		way=$(grep -E "sent a zone transfer zone=$id " "$SCRATCH/later.log" | head -1 |
			grep -o 'kind="[a-z-]*"' || true)
		case "$way" in
		'kind="ixfr-incremental"') way=IXFR ;;
		# The whole zone, by either question.
		'kind="axfr"' | 'kind="ixfr-whole"') way=AXFR ;;
		*) fail "the log of this server names no transfer of $name: '$way'" ;;
		esac
		echo "$name: the renewal reached BIND as serial $(serial_of "$THEIRS" "$name") by NOTIFY and $way," \
			"with SOA and RRSIG records alone. Its signatures end at $(gate_ends "$THEIRS" "$name")"
	done

	gate_stop_ours_later
	for zone in "${GATE_COPIED[@]}"; do
		gate_judge "$zone"
		[ "$FAILED" = 0 ] || fail "$FAILED answers of the renewed copy of $zone.$GATE_PARENT do not validate"
		echo "$zone.$GATE_PARENT: all $PASSED answers of the renewed copy of BIND validate"
	done
}

# The backup of this server, before it signs a version that the backup does not have.
gate_backup() {
	(umask 077 && echo "a passphrase of this run alone" >"$SCRATCH/passphrase")
	gate_ours backup --output "$SCRATCH/backup.tar.gz" --passphrase-file "$SCRATCH/passphrase" >/dev/null ||
		fail "this server wrote no backup"
}

# End the hold of the restored zone NAME, as a person does, and print what the command says.
gate_serve() {
	gate_ours zone signing override "$1." --serve --confirm "$1." 2>&1
}

gate_bind_kept() {
	log_has "$CONTAINER" "zone $1/IN: serial number \($2\) received from primary 127\.0\.0\.1#$OURS < ours \($3\)"
}

# The old machine signs a version far past the backup, and BIND takes it. A new machine then gets the
# backup. Its raise of the serial is below what BIND holds, so BIND keeps its copy, until a raise to
# the serial of that copy. The restored zone keeps its key, so the DS record of the parent holds.
signing_gate_restore() {
	local zone=$GATE_RESTORED name=$GATE_RESTORED.$GATE_PARENT dir ds far raised serial past said
	dir="$SCRATCH/config/zones/$(gate_id "$zone")"
	ds=$(gate_ds "$zone") || fail "this server shows no signing of $name"
	# A source with a new serial and no other change gives no new version.
	sed -i '2s/ SOA ns admin 1 / SOA ns admin 50000 /' "$dir/records.zone"
	echo 'far IN TXT "far"' >>"$dir/records.zone"
	gate_start_ours_later "$SCRATCH"
	wait_for $((WAIT + 60)) gate_reached "$THEIRS" "$zone" 50000 ||
		fail "BIND holds serial '$(serial_of "$THEIRS" "$name")' of $name, and not the far version"
	far=$(serial_of "$THEIRS" "$name")
	gate_stop_ours_later

	GATE_ROOTS="$SCRATCH/new"
	mkdir -p "$GATE_ROOTS"
	said=$(gate_ours restore "$SCRATCH/backup.tar.gz" --passphrase-file "$SCRATCH/passphrase" --yes 2>&1) || {
		echo "$said" >&2
		fail "the backup did not restore"
	}
	raised=$(grep -Eo "witness raise $name\. [0-9]+" <<<"$said" | head -1 | awk '{ print $NF }')
	[ -n "$raised" ] || fail "the restore names no raise of $name: $said"
	[ "$raised" -lt "$far" ] || die "the raise $raised is not below the serial $far of the copy of BIND"

	gate_start_ours_later "$GATE_ROOTS"
	wait_for "$WAIT" status_is "$OURS" "$name" SERVFAIL || fail "the restored zone $name answers before its raise"
	if said=$(gate_serve "$name"); then fail "the hold of $name ended with no raise: $said"; fi
	grep -q 'witness raise' <<<"$said" || fail "the refusal names no raise: $said"
	echo "$name: restored on a new machine, the zone answers SERVFAIL, and no person can end the hold before the raise"
	gate_stop_ours_later

	gate_ours zone witness raise "$name." "$raised" >/dev/null || fail "the raise of $name to $raised failed"
	gate_start_ours_later "$GATE_ROOTS"
	wait_for "$WAIT" status_is "$OURS" "$name" SERVFAIL || fail "the raise alone ended the hold of $name"
	said=$(gate_serve "$name") || fail "the hold of $name did not end: $said"
	wait_for "$WAIT" holds "$OURS" "$name" || fail "this server does not serve $name after the hold"
	serial=$(serial_of "$OURS" "$name")
	[ "$serial" -gt "$raised" ] && [ "$serial" -lt "$far" ] ||
		fail "the serial $serial of $name is not between the raise $raised and the copy of BIND at $far"
	[ "$(gate_ds "$zone")" = "$ds" ] || fail "the DS record of $name changed with the restore"
	# BIND asks no primary after a NOTIFY whose SOA record is older than its copy, and it logs the two
	# serials only where it asks. A NOTIFY with no SOA record makes it ask.
	dig +opcode=notify +norec +time=5 +tries=1 @127.0.0.1 -p "$THEIRS" "$name" SOA >/dev/null ||
		fail "BIND did not answer a NOTIFY of $name"
	wait_for $((WAIT + 60)) gate_bind_kept "$name" "$serial" "$far" ||
		fail "BIND does not say that serial $serial of $name is older than its copy at $far"
	serial_is "$THEIRS" "$name" "$far" || fail "BIND did not keep its copy of $name at $far"
	echo "$name: after the raise to $raised this server serves serial $serial, and BIND keeps its copy at $far"
	gate_stop_ours_later

	gate_ours zone witness raise "$name." "$far" >/dev/null || fail "the raise of $name to $far failed"
	gate_start_ours_later "$GATE_ROOTS"
	wait_for $((WAIT + 60)) gate_reached "$THEIRS" "$zone" $((far + 1)) ||
		fail "BIND holds serial '$(serial_of "$THEIRS" "$name")' of $name, and none past $far"
	past=$(serial_of "$THEIRS" "$name")
	gate_stop_ours_later
	GATE_ROOTS=""
	# The resolver has the answers of the renewed copy in its cache, so it starts again.
	gate_start_later "$SECOND_CONTAINER" "$SCRATCH/named-resolver.conf"
	wait_for "$WAIT" status_is "$SECOND" "$GATE_PARENT" NOERROR || fail "the resolver does not answer"
	gate_judge "$zone"
	[ "$FAILED" = 0 ] || fail "$FAILED answers of the restored zone $name do not validate"
	echo "$name: after the raise to $far BIND takes serial $past, and all $PASSED answers validate"
}

# The image of BIND, and the one with its tools.
gate_images() {
	local build
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	# A build that pulls and installs gets 15 minutes.
	timeout 900 "${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
	timeout 900 docker build -q -t "$GATE_TOOLS" --build-arg "IMAGE=$IMAGE" "$here/tsig-record" >/dev/null ||
		die "the image of the tools did not build"
}

signing_gate() {
	local zone judged=0 passed=0 failed=0
	command -v cargo >/dev/null || die "cargo is needed to write the key files"
	command -v nsupdate >/dev/null || die "nsupdate is needed to update the signed zones"
	answers "$SECOND" && die "something already answers on 127.0.0.1:$SECOND. Stop it, or move the port"
	gate_images

	gate_write_config
	gate_write_keys key_files_are_written_for_the_signing_gate
	gate_start_ours
	gate_sign_parent
	gate_parent_conf
	gate_resolver_conf "$OURS"
	start_bind "$CONTAINER" "$SCRATCH/named-parent.conf" -v "$SCRATCH/parent:/zones:ro" -v "$SCRATCH/copies:/copies"
	start_bind "$SECOND_CONTAINER" "$SCRATCH/named-resolver.conf"
	wait_for "$WAIT" holds "$THEIRS" "$GATE_PARENT" || fail "BIND does not serve $GATE_PARENT"
	wait_for "$WAIT" status_is "$SECOND" "${GATE_ZONES[0]}.$GATE_PARENT" NOERROR || fail "the resolver does not answer"
	echo "BIND: $(docker exec "$CONTAINER" named -v)"
	only_loopback

	if [ "$GATE_RUN" = control ]; then
		signing_gate_control
		return
	fi
	for zone in "${GATE_ZONES[@]}"; do
		gate_chain "$zone"
		gate_judge "$zone"
		judged=$((judged + 1))
		passed=$((passed + PASSED))
		failed=$((failed + FAILED))
		echo "$zone.$GATE_PARENT: $PASSED answers validate from the key of $GATE_PARENT, $FAILED do not"
	done
	[ "$failed" = 0 ] || fail "$failed answers do not validate"
	[ "$judged" = "$GATE_COUNT" ] || die "the run judged $judged zones, not $GATE_COUNT"
	echo "delv takes all $passed answers of the $judged zones that this server signs"
	kill -0 "$PID" 2>/dev/null || fail "this server stopped"
	signing_gate_updates
	signing_gate_secondary
	signing_gate_restore
}
