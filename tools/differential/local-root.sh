# shellcheck shell=bash
# The --local-root run of run.sh: BIND serves a signed scratch root, and the replies of a local copy
# of the same root must agree with it. run.sh reads this file and bind-primary.sh, whose helpers it
# uses, and calls local_root once the options are known. It needs the variables of run.sh: here,
# BINARY, REPLIES, REPLIES_PID, OURS, THEIRS, IMAGE, CONTAINER, SCRATCH and PID.
# tools/differential/README.md says what each step checks.
#
# The reply tool makes the root: one key of `test-signing` signs it, its ZONEMD is of SIMPLE and
# SHA-384, and its SOA has a refresh of 60, a retry of 10 and an expire of 70, with an SOA set of
# 7,200 seconds and a MINIMUM of 3,600. It writes the zone for BIND and the trust anchor file of a
# state root, then answers on 127.0.0.1:OURS from the index that the walk reads.

# The serial of the scratch root.
ROOT_SERIAL=2026121801
# The questions that both answer.
ROOT_QUESTIONS="$here/local-root/questions.txt"

# The named.conf of BIND as the authority of the scratch root, on loopback alone, in the network
# of the host. It lets 127.0.0.1 transfer the root, which the local root of this server does.
write_root_conf() {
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
		echo 'zone "." { type primary; file "/zones/root.zone"; };'
	} >"$1"
	chmod 644 "$1"
}

# Whether the reply tool printed its line `ready`.
replies_ready() { grep -qx ready "$SCRATCH/replies.log" 2>/dev/null; }

local_root() {
	local build compared
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	[ -x "$REPLIES" ] ||
		die "$REPLIES is not there. Run cargo build -p tadoru --example local_root_replies first"
	[ -r "$ROOT_QUESTIONS" ] || die "$ROOT_QUESTIONS is not there"
	build=(docker build -q -t "$IMAGE")
	[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
	"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

	# The fixture, and the replies of its copy on loopback.
	mkdir -p "$SCRATCH/root"
	"$REPLIES" --dir "$SCRATCH/root" --listen "127.0.0.1:$OURS" --serial "$ROOT_SERIAL" \
		>"$SCRATCH/replies.log" 2>&1 &
	REPLIES_PID=$!
	wait_for 30 replies_ready || { cat "$SCRATCH/replies.log" >&2; die "the reply tool did not start"; }
	chmod -R a+rX "$SCRATCH/root"

	# The signatures and the NSEC chain of the root, as a tool of BIND reads them, before BIND
	# serves it. The container has no network. One key with the SEP bit signs every set, as a key
	# of `test-signing` does, so `-z` lets that key stand for both roles: without it,
	# dnssec-verify asks for a zone signing key apart from the key signing key.
	docker run --rm --network none -v "$SCRATCH/root:/zones:ro" --entrypoint dnssec-verify \
		"$IMAGE" -z -o . /zones/root.zone >"$SCRATCH/verify.log" 2>&1 ||
		{ cat "$SCRATCH/verify.log" >&2; die "dnssec-verify refuses the scratch root"; }
	echo "dnssec-verify: $(grep -E 'signed|verified' "$SCRATCH/verify.log" | tr '\n' ' ')"

	write_root_conf "$SCRATCH/named-root.conf"
	start_bind "$CONTAINER" "$SCRATCH/named-root.conf" -v "$SCRATCH/root:/zones:ro"
	wait_for "$WAIT" holds "$THEIRS" . || fail "BIND did not serve the scratch root"
	[ "$(serial_of "$THEIRS" .)" = "$ROOT_SERIAL" ] || fail "BIND serves the root at serial '$(serial_of "$THEIRS" .)'"
	docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who BIND --expect "$THEIRS" ||
		fail "BIND listens beyond loopback, or not on 127.0.0.1:$THEIRS"
	sh -c "$snapshot" sh "$REPLIES_PID" |
		python3 "$here/sockets.py" --who "the reply tool" --expect "$OURS" ||
		fail "the reply tool listens beyond loopback, or not on 127.0.0.1:$OURS"

	echo "BIND: $(docker exec "$CONTAINER" named -v)"
	echo
	compared=0
	python3 "$here/compare.py" --local-root --origin . --ours "127.0.0.1:$OURS" \
		--theirs "127.0.0.1:$THEIRS" --questions "$ROOT_QUESTIONS" || compared=$?
	echo
	kill "$REPLIES_PID" 2>/dev/null || true
	wait "$REPLIES_PID" 2>/dev/null || true
	REPLIES_PID=""
	[ "$compared" -eq 0 ] || fail "the replies of the copy and of BIND differ"
}
