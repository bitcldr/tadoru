# shellcheck shell=bash
# The --signing-gate run of run.sh and its control: this server signs six zones, one for each pair of
# an algorithm and a chain of denial, and BIND holds their parent, gate.example, with the DS records
# that `tadoru zone signing show` prints. delv has the key of that parent as its one trust anchor, so
# each answer of a child is taken only through the delegation. run.sh reads this file after
# bind-primary.sh, whose helpers it takes, and calls signing_gate once the options are known. It needs
# the variables of run.sh: here, repo, BINARY, OURS, THEIRS, SECOND, BASE, IMAGE, CONTAINER,
# SECOND_CONTAINER, ROOT_CONTAINERS, SCRATCH, PID, WAIT, and GATE_RUN: empty for the run, `control`
# for its control. tools/differential/README.md says what each step checks.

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
GATE_ZONES=(rsa-nsec rsa-nsec3 p256-nsec p256-nsec3 ed-nsec ed-nsec3)
# How many zones the run must judge, so a zone that leaves the list is noticed.
GATE_COUNT=6
# The zone whose DS record the control changes.
GATE_TORN=ed-nsec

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

# Run a tool of BIND in a container with no network, on the directory of the parent, as the user of
# the run.
gate_tool() {
	local tool=$1
	shift
	timeout -k 5 180 docker run --rm --init --name "$GATE_TOOL" --network none \
		-u "$(id -u):$(id -g)" -v "$SCRATCH/parent:/zones" -w /zones \
		--entrypoint "$tool" "$GATE_TOOLS" "$@"
}

gate_ours() {
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" "$@"
}

# The configuration of this server: the six children, each signed, with a name for each kind of
# answer that the run asks for.
gate_write_config() {
	local zone dir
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
		} >"$dir/zone.toml"
		cat >"$dir/records.zone" <<-'END'
			$TTL 300
			@ IN SOA ns admin 1 3600 600 604800 300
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
	done
}

# The key file of each child, from the ignored test of `signer`. Its keys are test keys.
gate_write_keys() {
	local zone
	(cd "$repo" && TADORU_GATE_KEYS="$SCRATCH/state/secrets/dnssec" cargo test -q -p signer --test gate_keys \
		-- --ignored) >"$SCRATCH/signer.log" 2>&1 || {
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

# The trust anchor of delv from the key file KEY of BIND, which is the key of the parent.
gate_anchor() {
	grep -v '^;' "$SCRATCH/parent/$1.key" | awk -v zone="$GATE_PARENT" '{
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

gate_options() {
	echo '    directory "/var/cache/bind";'
	echo "    listen-on port $1 { 127.0.0.1; };"
	echo '    listen-on-v6 { none; };'
	echo '    query-source address 127.0.0.1;'
	echo '    dnssec-validation no;'
	echo '    session-keyfile none;'
	echo '    allow-query { any; };'
	echo '    notify no;'
}

# The named.conf of the BIND that holds the parent.
gate_parent_conf() {
	{
		echo 'options {'
		gate_options "$THEIRS"
		echo '    recursion no;'
		echo '};'
		echo 'controls { };'
		echo "zone \"$GATE_PARENT\" { type primary; file \"/zones/parent.zone\"; };"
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

# What delv says of NAME RTYPE, through the resolver, with the anchor of the parent alone.
gate_delv() {
	timeout -k 5 180 docker run --rm --init --name "$GATE_TOOL" --network host \
		-v "$SCRATCH/parent:/zones:ro" --entrypoint delv "$GATE_TOOLS" \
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
}

signing_gate() {
	local build zone judged=0 passed=0 failed=0
	command -v cargo >/dev/null || die "cargo is needed to write the key files"
	answers "$SECOND" && die "something already answers on 127.0.0.1:$SECOND. Stop it, or move the port"
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	# A build that pulls and installs gets 15 minutes.
	timeout 900 "${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
	timeout 900 docker build -q -t "$GATE_TOOLS" --build-arg "IMAGE=$IMAGE" "$here/tsig-record" >/dev/null ||
		die "the image of the tools did not build"

	gate_write_config
	gate_write_keys
	gate_start_ours
	gate_sign_parent
	gate_parent_conf
	gate_resolver_conf "$OURS"
	start_bind "$CONTAINER" "$SCRATCH/named-parent.conf" -v "$SCRATCH/parent:/zones:ro"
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
}
