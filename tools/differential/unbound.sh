# shellcheck shell=bash
# The forms of run.sh with Unbound: this server and Unbound resolve and validate the same names, from
# the same root anchor, and must agree in the response code and the AD bit. --unbound-scratch and its
# control walk a scratch tree. --unbound walks the DNS of the Internet.
# run.sh reads this file, bind-primary.sh and local-root.sh, whose helpers it uses, and calls
# unbound_run once the options are known. It needs the variables of run.sh: here, BINARY, OURS, BASE,
# IMAGE, CONTAINER, ROOT_CONTAINERS, ROOT_NETWORK, SCRATCH, PID, WAIT, THEIRS, POPULAR, TOP,
# RECORD, and UNBOUND_RUN: `scratch`, `control` or `live`. tools/differential/README.md says what each step checks.
#
# The tree is a signed root, three TLDs and the zones below them, which unbound/zones.sh makes. Three
# containers of BIND serve it, one for each level, so each cut is a referral. They and Unbound run on
# an internal Docker network of their own, with no port published. A resolver asks an authority at an
# address that is not loopback, on port 53, so they cannot run on loopback.

UNBOUND_IMAGE="tadoru-differential-unbound"
UNBOUND_FILES="$here/unbound"
# The addresses of the root, of the TLDs and of the zones below them, as zones.sh names them.
TREE=(192.0.2.1 192.0.2.2 192.0.2.3)
UNBOUND_ADDRESS=192.0.2.10
# The zones that the Unbound of the control does not validate: one that is Secure, and one whose
# signatures are past their time.
UNVALIDATED=(ed25519.org expired.com)
# The root servers that the live form asks before it starts anything: a, b and k.
REAL_ROOTS=(198.41.0.4 170.247.170.2 193.0.14.129)
# How often the live form asks a question whose failure can pass by itself, the seconds between two
# tries, and how many questions are open at once. Each server holds a failure for 60 seconds by default,
# and Unbound holds a failed key set for 60 seconds with no option to change it. So the wait is longer.
TRIES=3
PAUSE=65
JOBS=8

# The named.conf of an authority of the tree, for the zones given. It logs each query.
write_tree_conf() {
	local file=$1 zone
	shift
	{
		echo 'options {'
		echo '    directory "/var/cache/bind";'
		echo '    listen-on port 53 { any; };'
		echo '    listen-on-v6 { none; };'
		echo '    recursion no;'
		echo '    notify no;'
		echo '    allow-transfer { none; };'
		echo '    dnssec-validation no;'
		echo '    session-keyfile none;'
		echo '    allow-query { any; };'
		echo '    querylog yes;'
		echo '};'
		echo 'controls { };'
		for zone in "$@"; do
			if [ "$zone" = root ]; then
				echo 'zone "." { type primary; file "/zones/root.zone"; };'
			else
				echo "zone \"$zone\" { type primary; file \"/zones/$zone.zone\"; };"
			fi
		done
	} >"$file"
	chmod 644 "$file"
}

# The configuration of Unbound, for clients of the network SUBNET. aggressive-nsec is on, as
# aggressive_nsec is in this server by default. The live form walks from the root hints that are built
# into Unbound. The rest are the defaults of Unbound, apart from where it listens.
write_unbound_conf() {
	local subnet=$1 zone
	{
		echo 'server:'
		echo '    interface: 0.0.0.0'
		echo '    port: 53'
		echo '    do-ip6: no'
		echo "    access-control: $subnet allow"
		echo '    username: "unbound"'
		echo '    chroot: ""'
		echo '    directory: "/etc/unbound"'
		echo '    pidfile: ""'
		echo '    use-syslog: no'
		echo '    logfile: ""'
		echo '    val-log-level: 2'
		echo '    module-config: "validator iterator"'
		echo '    aggressive-nsec: yes'
		[ "$UNBOUND_RUN" = live ] || echo '    root-hints: "/run-files/hints"'
		echo '    trust-anchor-file: "/run-files/anchor.key"'
		if [ "$UNBOUND_RUN" = control ]; then
			for zone in "${UNVALIDATED[@]}"; do echo "    domain-insecure: \"$zone.\""; done
		fi
		echo 'remote-control:'
		echo '    control-enable: no'
	} >"$SCRATCH/unbound/run.conf"
	printf '. 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A %s\n' "${TREE[0]}" \
		>"$SCRATCH/unbound/hints"
	chmod -R a+rX "$SCRATCH/unbound"
}

# Whether the server at ADDRESS answers the SOA of ZONE with AA set.
authority_answers() {
	local printed
	printed=$(dig +norec +time=1 +tries=1 @"$1" "$2" SOA 2>/dev/null) || return 1
	grep -q 'status: NOERROR' <<<"$printed" && grep -Eq '^;; flags:[a-z ]* aa[ ;]' <<<"$printed"
}
# Whether the resolver at ADDRESS on PORT answers a query for the SOA of the root.
resolver_answers() {
	local printed
	printed=$(dig +rec +time=2 +tries=1 @"$1" -p "$2" . SOA 2>/dev/null) || return 1
	grep -q 'status: NOERROR' <<<"$printed"
}

# The tags of the root keys that this server trusts, from its health report, in order.
trusted_tags() {
	curl -s --max-time 5 --unix-socket "$SCRATCH/run/api.sock" http://localhost/api/health |
		python3 -I -c 'import json, sys
print(" ".join(str(tag) for tag in sorted(json.load(sys.stdin)["dnssec"]["anchors"]["trusted"])))'
}

# The images: Unbound with the signer, and BIND, which serves the tree.
unbound_images() {
	local build
	if [ "$UNBOUND_RUN" != live ]; then
		build=(docker build -q -t "$IMAGE")
		[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
		"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"
	fi
	docker build -q -t "$UNBOUND_IMAGE" "$UNBOUND_FILES" >/dev/null || die "the image of Unbound did not build"
}

# The scratch tree: its zones, its network, and the three containers that serve it.
start_tree() {
	local over at zone leaves=() of
	mkdir -p "$SCRATCH/tree"
	docker run --rm --network none --user "$(id -u):$(id -g)" -v "$SCRATCH/tree:/tree" \
		-v "$UNBOUND_FILES/zones.sh:/zones.sh:ro" --entrypoint sh "$UNBOUND_IMAGE" /zones.sh /tree ||
		die "the scratch tree did not sign"
	for zone in "$SCRATCH"/tree/*.*.zone; do
		zone=$(basename "$zone" .zone)
		leaves+=("$zone")
	done

	over=$(overlapping_networks)
	[ -z "$over" ] ||
		die "a Docker network already holds addresses of $ROOT_SUBNET, which the scratch tree needs: $over. Remove it, then run again"
	ROOT_CONTAINERS=("tadoru-differential-tree-root-$$" "tadoru-differential-tree-tld-$$" "tadoru-differential-tree-zones-$$")
	ROOT_NETWORK="tadoru-differential-tree-$$"
	docker network create --internal --subnet "$ROOT_SUBNET" --gateway "$ROOT_GATEWAY" \
		"$ROOT_NETWORK" >/dev/null || die "the network $ROOT_NETWORK of the scratch tree did not start"
	write_tree_conf "$SCRATCH/named-0.conf" root
	write_tree_conf "$SCRATCH/named-1.conf" com net org
	write_tree_conf "$SCRATCH/named-2.conf" "${leaves[@]}"
	for at in "${!TREE[@]}"; do
		docker run -d --name "${ROOT_CONTAINERS[$at]}" --network "$ROOT_NETWORK" --ip "${TREE[$at]}" \
			-v "$SCRATCH/named-$at.conf:/etc/bind/named.conf:ro" -v "$SCRATCH/tree:/zones:ro" \
			"$IMAGE" -4 >/dev/null || fail "the authority at ${TREE[$at]} did not start"
	done
	for zone in . com net org "${leaves[@]}"; do
		case "$zone" in
		.) of=0 ;;
		com | net | org) of=1 ;;
		*) of=2 ;;
		esac
		wait_for "$WAIT" authority_answers "${TREE[$of]}" "$zone" || {
			docker logs "${ROOT_CONTAINERS[$of]}" 2>&1 | tail -20 >&2
			fail "the authority at ${TREE[$of]} does not serve $zone"
		}
	done
	echo "the scratch tree: the root, com, net, org and ${#leaves[@]} zones, on the internal network $ROOT_NETWORK"
}

# Unbound on the network of the tree. It asks nothing outside it: the network has no route out.
start_unbound() {
	mkdir -p "$SCRATCH/unbound"
	cp "$SCRATCH/tree/anchor.key" "$SCRATCH/unbound/anchor.key"
	write_unbound_conf "$ROOT_SUBNET"
	docker run -d --name "$CONTAINER" --network "$ROOT_NETWORK" --ip "$UNBOUND_ADDRESS" \
		-v "$SCRATCH/unbound/run.conf:/etc/unbound/run.conf:ro" -v "$SCRATCH/unbound:/run-files:ro" \
		"$UNBOUND_IMAGE" >/dev/null || fail "Unbound did not start"
	wait_for "$WAIT" resolver_answers "$UNBOUND_ADDRESS" 53 || fail "Unbound does not answer at $UNBOUND_ADDRESS"
	echo "Unbound: $(docker exec "$CONTAINER" unbound -V | head -1), at $UNBOUND_ADDRESS"
}

# Whether this host can ask a root server of the Internet over UDP.
root_servers_answer() {
	local at
	for at in "${REAL_ROOTS[@]}"; do
		if authority_answers "$at" .; then return 0; fi
	done
	return 1
}

# Unbound on a network of its own, which has a route out, with its port published on 127.0.0.1 alone.
start_live_unbound() {
	local subnet published
	mkdir -p "$SCRATCH/unbound"
	cp "$UNBOUND_FILES/root-anchors.txt" "$SCRATCH/unbound/anchor.key"
	ROOT_NETWORK="tadoru-differential-live-$$"
	docker network create "$ROOT_NETWORK" >/dev/null || die "the network $ROOT_NETWORK did not start"
	subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$ROOT_NETWORK") ||
		die "the network $ROOT_NETWORK has no subnet"
	write_unbound_conf "$subnet"
	docker run -d --name "$CONTAINER" --network "$ROOT_NETWORK" \
		-p "127.0.0.1:$THEIRS:53/udp" -p "127.0.0.1:$THEIRS:53/tcp" \
		-v "$SCRATCH/unbound/run.conf:/etc/unbound/run.conf:ro" -v "$SCRATCH/unbound:/run-files:ro" \
		"$UNBOUND_IMAGE" >/dev/null || fail "Unbound did not start"
	published=$(docker port "$CONTAINER") || fail "Unbound is gone"
	if grep -v -- "-> 127\.0\.0\.1:$THEIRS\$" <<<"$published" >&2; then
		fail "Unbound publishes a port beyond 127.0.0.1:$THEIRS"
	fi
	wait_for "$WAIT" resolver_answers 127.0.0.1 "$THEIRS" ||
		fail "Unbound does not answer on 127.0.0.1:$THEIRS, so its container cannot ask the root servers"
	echo "Unbound: $(docker exec "$CONTAINER" unbound -V | head -1), on 127.0.0.1:$THEIRS"
}

# This server, on loopback alone. It trusts the keys of the file that Unbound trusts. In a scratch
# form it walks from the root of the tree, and does not trust the built-in keys of the real root. The
# run stops where its health report names other keys.
start_validating() {
	local tags trusted removed=()
	mkdir -p "$SCRATCH/config" "$SCRATCH/state" "$SCRATCH/run"
	printf 'listen = ["127.0.0.1:%s"]\nallow_recursion = ["127.0.0.0/8", "::1/128"]\nmetrics_listen = ""\nclock_grace_minutes = 0\n' \
		"$OURS" >"$SCRATCH/config/node.toml"
	{
		echo 'resolution = "recurse"'
		[ "$UNBOUND_RUN" = live ] || echo "root_hints = [\"${TREE[0]}\"]"
		echo 'ipv6 = "disabled"'
		# One client asks every question from one address.
		echo 'rate_queries_per_minute = 0'
		echo 'rate_resolutions_per_minute = 0'
		echo 'rate_resolutions_in_flight = 0'
	} >"$SCRATCH/config/server.toml"
	[ "$UNBOUND_RUN" = live ] || removed=(--removed "$UNBOUND_FILES/root-anchors.txt")
	tags=$(python3 -I "$UNBOUND_FILES/anchors.py" --keys "$SCRATCH/unbound/anchor.key" \
		${removed[@]+"${removed[@]}"} --out "$SCRATCH/state/trust-anchors.toml") || die "the root anchor does not read"
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
	PID=$!
	wait_for "$WAIT" resolver_answers 127.0.0.1 "$OURS" || fail "this server does not answer on 127.0.0.1:$OURS"
	sh -c "$snapshot" sh "$PID" | python3 "$here/sockets.py" --who "this server" --expect "$OURS" ||
		fail "this server listens beyond loopback, or not on 127.0.0.1:$OURS"
	trusted=$(trusted_tags) || fail "this server gives no health report"
	[ "$trusted" = "$tags" ] ||
		fail "this server trusts the root keys '$trusted', and the anchor of Unbound is '$tags'"
	echo "both trust the root keys: $tags"
}

# Each server took the answers from the tree: the authority of the lowest level has a query for a www
# name from Unbound, and one from this host, where this server runs. The run itself asks that
# authority for SOA records alone.
both_asked_the_tree() {
	local log from
	log=$(docker logs "${ROOT_CONTAINERS[2]}" 2>&1) || fail "the log of the authority does not read"
	for from in "$UNBOUND_ADDRESS" "$ROOT_GATEWAY"; do
		grep -Eiq "client @[^ ]+ ${from//./\\.}#.* query: www\.[a-z0-9.]+ IN A " <<<"$log" ||
			fail "the authority at ${TREE[2]} logged no query from $from, so a server answered from elsewhere"
	done
	echo "the authority at ${TREE[2]} has queries from both servers"
}

# The live form: the names of live-names.txt, and the top of the popularity list that the operator gives.
live_run() {
	local compared=0 more=()
	[ -z "$POPULAR" ] || [ -r "$POPULAR" ] || die "$POPULAR does not read"
	root_servers_answer ||
		die "no root server answers this host over UDP (${REAL_ROOTS[*]}). --unbound needs a host that can send DNS queries to the Internet"
	unbound_images
	start_live_unbound
	start_validating
	[ -z "$POPULAR" ] || more+=(--popular "$POPULAR" --top "$TOP")
	[ -z "$RECORD" ] || more+=(--record "$RECORD")
	echo
	python3 "$UNBOUND_FILES/compare.py" --ours "127.0.0.1:$OURS" --theirs "127.0.0.1:$THEIRS" \
		--names "$UNBOUND_FILES/live-names.txt" --known "$UNBOUND_FILES/live-known.txt" \
		--tries "$TRIES" --pause "$PAUSE" --jobs "$JOBS" ${more[@]+"${more[@]}"} || compared=$?
	echo
	kill -0 "$PID" 2>/dev/null || fail "this server stopped"
	[ "$compared" -ne 2 ] || die "the comparison says nothing. The line of compare.py above has the reason"
	wait_for 10 root_servers_answer ||
		die "no root server answers this host after the comparison, so the network was lost and the run says nothing"
	# The answers are the report here. The logs of the two servers would hide it.
	[ "$compared" -eq 0 ] || exit 1
}

unbound_run() {
	local compared=0 published
	command -v curl >/dev/null || die "curl is needed to read this server over its socket"
	if [ "$UNBOUND_RUN" = live ]; then
		live_run
		return
	fi
	unbound_images
	start_tree
	start_unbound
	start_validating
	for name in "$CONTAINER" "${ROOT_CONTAINERS[@]}"; do
		published=$(docker port "$name") || fail "$name is gone"
		[ -z "$published" ] || fail "$name publishes a port: $published"
	done
	echo
	python3 "$UNBOUND_FILES/compare.py" --ours "127.0.0.1:$OURS" --theirs "$UNBOUND_ADDRESS:53" \
		--names "$UNBOUND_FILES/scratch-names.txt" --known "$UNBOUND_FILES/scratch-known.txt" \
		>"$SCRATCH/compared.txt" || compared=$?
	cat "$SCRATCH/compared.txt"
	echo
	kill -0 "$PID" 2>/dev/null || fail "this server stopped"
	both_asked_the_tree
	if [ "$UNBOUND_RUN" != control ]; then
		[ "$compared" -eq 0 ] || fail "this server and Unbound differ"
		return
	fi
	# The control: the comparison must fail, and with exactly the lines of control.txt.
	[ "$compared" -eq 1 ] || fail "the comparison exits with $compared, not 1, with an Unbound that does not validate ${UNVALIDATED[*]}"
	grep -v '^#' "$UNBOUND_FILES/control.txt" | sort >"$SCRATCH/wanted.txt"
	grep -E '^(DIFFER|STALE|WRONG)' "$SCRATCH/compared.txt" | sort >"$SCRATCH/failed.txt" || true
	diff "$SCRATCH/wanted.txt" "$SCRATCH/failed.txt" >"$SCRATCH/control.diff" || {
		cat "$SCRATCH/control.diff" >&2
		fail "the lines that fail are not those of control.txt"
	}
	echo "the control: the comparison fails on $(wc -l <"$SCRATCH/failed.txt") answers of ${UNVALIDATED[*]}, and on no other"
}
