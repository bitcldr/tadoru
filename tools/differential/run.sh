#!/usr/bin/env bash
# Compare the answers of this server with those of BIND on the same zone files.
#
# Starts this server on the fixture, starts BIND in a container on the same zone files, asks both
# every question of questions.txt, and prints where they differ. The exit status is that of
# compare.py: 0 where every answer agrees. tools/differential/README.md says what each file is for.
#
#   cargo build --release --bin tadoru
#   ./tools/differential/run.sh
#
# Options:
#   --binary PATH   the tadoru to run. Default target/release/tadoru
#   --ours PORT     where this server answers on 127.0.0.1. Default 5300
#   --theirs PORT   where BIND answers on 127.0.0.1. Default 5301
#   --second PORT   where the second BIND of --bind-primary, or the second server of --catalog-cross,
#                   answers on 127.0.0.1. Default 5302
#   --tls-ours PORT where this server answers DNS over TLS on 127.0.0.1 in --xot. Default 5303
#   --tls-theirs PORT
#                   where BIND answers DNS over TLS on 127.0.0.1 in --xot, and PORT + 1 for the listener
#                   that asks for a client certificate. Default 5304
#   --base IMAGE    the image BIND is installed on. Default the Debian of bind/Dockerfile
#   --exports       BIND serves what `tadoru zone export` prints for each zone, rather than the
#                   files. named-checkzone reads each export, and it must warn about nothing that
#                   it does not warn about in the file itself. The answers must still agree.
#   --secondary     BIND is a secondary of every zone, the zone with an ANAME included, and takes
#                   each one over AXFR from this server, rather than from the files. It runs in the
#                   network of the host and listens on 127.0.0.1:THEIRS alone. Each zone that must
#                   load loads, BIND logs the refusal of the zone with an ANAME, and the answers
#                   must still agree. The zone example.test has a REFRESH of one day and notifies
#                   BIND. A change moves its serial, and BIND must hold the new serial within 10
#                   seconds and log the NOTIFY, before the questions.
#   --control       The control of --secondary: the zone sub.example.test loses its transfer rule,
#                   and BIND must then fail to load it, and it alone. The exit status is 0 where it
#                   does, before any question is asked.
#   --notify-control
#                   The control of the NOTIFY of --secondary: example.test notifies nobody. After
#                   the change, BIND must keep the old serial for the 10 seconds and log no NOTIFY,
#                   since its refresh is a day away. The exit status is 0 where it does, before any
#                   question is asked.
#   --secondary-ixfr
#                   --secondary, with a BIND that asks for IXFR. BIND holds no zone at its start, so
#                   the first copies still come by AXFR. The change of example.test must reach BIND by
#                   IXFR over plain TCP: BIND logs an IXFR from the old serial and an incremental
#                   response that ends at the new one, and this server logs an incremental IXFR over
#                   TCP from the old serial.
#   --secondary-ixfr-control
#                   The control of --secondary-ixfr: the same run with a BIND that asks for AXFR only.
#                   BIND must take the change by AXFR, and neither log may show an IXFR. The exit
#                   status is 0 where it does, before any question is asked.
#   --bind-primary  BIND is the primary of every zone it can serve, and this server is its secondary,
#                   on loopback. BIND answers on 127.0.0.1:THEIRS, notifies this server, and
#                   transfers the zones to it. The run asks for: the first copy by AXFR; a change
#                   on BIND that arrives by IXFR, brought by the NOTIFY within 10 seconds; the
#                   chain of BIND, this server and a second BIND on 127.0.0.1:SECOND, whose refresh
#                   is a day, where the same change must reach the second BIND within 10 seconds;
#                   the answers to questions.txt, which must agree; BIND stopped, so that the copy
#                   turns retrying and then expired and answers SERVFAIL, and BIND started again;
#                   EDNS EXPIRE; and a primary behind the copy, beside what the second BIND does
#                   in the same case. The exit status is 0 where each holds. tools/differential/README.md
#                   has each step.
#   --bind-notify-control
#                   The control of the chain of --bind-primary: example.test of this server has no
#                   notify list. This server must still follow BIND, and the second BIND must keep
#                   its old serial for 10 seconds and log no NOTIFY. The exit status is 0 where it
#                   does, before any question is asked.
#   --bind-control  The control of the run of --bind-primary: BIND does not let this server transfer
#                   sub.example.test. The copy must stay unloaded, last_try must name the refusal,
#                   and the other zone must load. The exit status is 0 where it does.
#   --local-root    BIND serves a signed scratch root with ZONEMD on 127.0.0.1:THEIRS, and the reply
#                   tool answers on 127.0.0.1:OURS as a local copy of the same root answers the walk.
#                   The answers to local-root/questions.txt must agree, over TCP with DO set. Then
#                   this server takes the root from BIND as its local root, and after BIND stops,
#                   the copy expires and the walk asks the fake root servers. tools/differential/README.md
#                   has each step. It needs curl too.
#   --replies PATH  the reply tool of --local-root. Default target/debug/examples/local_root_replies,
#                   which `cargo build -p tadoru --example local_root_replies` builds
#   --catalog-consumer
#                   This server is the producer of two catalog zones, and BIND, on 127.0.0.1:THEIRS,
#                   is their consumer with no member in its named.conf. BIND must make each member;
#                   follow a zone that joins and one that leaves, brought by the NOTIFY of the
#                   catalog within 10 seconds; move a member to the other catalog by its coo; and
#                   make a member again after a new catalog_epoch. It takes about 3 minutes, and
#                   needs curl. tools/differential/README.md has each step.
#   --catalog-control
#                   The control of --catalog-consumer: the first catalog has no transfer rule, and
#                   BIND must log the refusal and make none of its members. The exit status is 0
#                   where it does.
#   --catalog-producer
#                   BIND, on 127.0.0.1:THEIRS, is the primary of two catalog zones and of their
#                   members, and this server consumes both with two secondary catalog zones. Each
#                   member must appear here and serve, with answers that agree with BIND; a member
#                   that BIND adds, removes or labels again must follow within 10 seconds, brought by
#                   the NOTIFY of BIND; two version records and too many members must change
#                   nothing; and a coo must move a member with its copy. It takes about 4 and a
#                   half minutes, and needs nsupdate and curl. tools/differential/README.md has each step.
#   --catalog-producer-control
#                   The control of --catalog-producer: the catalog of BIND lists a zone outside
#                   member_names. This server must make the others, refuse it, and name it in
#                   refused. The exit status is 0 where it does.
#   --tsig          This server and BIND, on 127.0.0.1:THEIRS, sign their transfers with a TSIG key for
#                   each of the nine algorithms of this server. BIND is a secondary of a zone of this
#                   server under each key, and this server a secondary of a zone of BIND under each
#                   key, with primary_key. The keys of the escaped names a\032b.key.test and
#                   a\"b.key.test, whose clause `tadoru tsig add` prints, must read in BIND as the
#                   names that this server holds. A key with another secret on each side must load
#                   nothing. Then, for each algorithm, dig and nsupdate of BIND against this server:
#                   a query, an AXFR, an update, BADSIG, BADKEY, BADTIME under faketime, BADTRUNC,
#                   and the replay of a captured update, through a relay on 127.0.0.1:SECOND. Then
#                   the NOTIFY both ways, and the wire name of the truncated forms. BIND runs from
#                   the image of tsig-record/, which adds its tools. It takes about 2 minutes, and
#                   needs curl. tools/differential/README.md has each step.
#   --xot           Zone transfers over TLS (XoT, RFC 9103) between this server and BIND, on loopback.
#                   Phase A: this server is the primary on its own certificate, and BIND the secondary
#                   of every zone over TLS, with a client certificate for one zone and a TSIG key for
#                   another, a change that arrives by IXFR within 10 seconds, and BIND that fails in
#                   each way (the wrong authority, no client certificate, the wrong secret, a plain
#                   AXFR) and loads nothing. Phase B: BIND is the primary over TLS, and this server
#                   the secondary by the pin of its key, with mutual TLS, a TSIG key, an IXFR, and
#                   the zones that a wrong pin, no client certificate and a wrong secret refuse, each
#                   with its reason. A tripwire sees no clear text at the TLS ports. BIND has no DoQ,
#                   so no QUIC case. It needs curl, nsupdate and openssl, and a dig with +tls. It takes
#                   about 20 seconds. tools/differential/README.md has each step.
#   --catalog-cross The cross-check: this server is the producer of a catalog, and BIND on
#                   127.0.0.1:THEIRS and a second scratch server on 127.0.0.1:SECOND both consume
#                   it. Both must make each member, and a zone that joins within 10 seconds. It
#                   takes about a minute, and needs curl.
#   --bind-zonemd   BIND, on 127.0.0.1:THEIRS, is the primary of two small zones whose ZONEMD digest
#                   dnspython makes: right in one, and wrong in the other. This server is a secondary
#                   of both. It must load the first and say that its ZONEMD is verified, and it must
#                   refuse the second for its digest. dnspython runs in the image of tsig-record/.
#                   It needs curl. tools/differential/README.md has each step.
#   --bind-zonemd-control
#                   The control of --bind-zonemd: both zones of this server set zonemd to "off". The
#                   zone with the wrong digest must then load. The exit status is 0 where it does.
#   --bind-signed   BIND, on 127.0.0.1:THEIRS, is the primary of two zones that it signs, one with NSEC
#                   and one with NSEC3. This server has their parent with the DS records, is a
#                   secondary of both, and sends them to a second BIND on 127.0.0.1:SECOND. New
#                   signatures alone must come over both legs by IXFR. This server starts again with
#                   BIND stopped, delv must take its answers, and both BINDs must give the same
#                   answers with DO. It needs curl. tools/differential/README.md has each step.
#   --bind-signed-control
#                   The control of --bind-signed: the zone with NSEC has one NSEC record less. Its
#                   copy must then stay unloaded, and the other zone must load. The exit status is 0
#                   where both hold.
#   --unbound-scratch
#                   This server and Unbound, both as validating resolvers with the same root anchor,
#                   answer the names of unbound/scratch-names.txt twice, and must agree in the
#                   response code and the AD bit of each. The run makes and signs the tree that both
#                   walk: a root, three TLDs, and zones that are Secure, Insecure and Bogus. It is on an
#                   internal Docker network, so no query leaves this host. It needs curl.
#                   tools/differential/README.md has each step.
#   --unbound-control
#                   The control of --unbound-scratch: Unbound does not validate one Secure zone and
#                   one Bogus zone. The comparison must fail on exactly the lines of
#                   unbound/control.txt. The exit status is 0 where it does.
#   --unbound       This server and Unbound, on 127.0.0.1:THEIRS, resolve and validate names of the
#                   Internet from the root, and must agree as in --unbound-scratch. The names are
#                   those of unbound/live-names.txt and, with --popular, the top of a popularity list.
#                   It needs curl, and a host that can send DNS queries to the Internet, over IPv4.
#                   The exit status is 1 where the two differ, and 2 where the network failed and the
#                   run says nothing. No workflow runs it.
#   --signed-zone   dnssec-verify of BIND and ldns-verify-zone of ldns judge the signed zones that a
#                   test of `signer` writes. No server starts, and it needs cargo. Both must accept
#                   each zone.
#   --signed-zone-control
#                   The control of --signed-zone: one fault at a time, which the programs must refuse.
#   --signing-gate  This server signs six zones, one for each pair of RSA, P-256 or Ed25519 with NSEC or
#                   NSEC3, with keys that a test of `signer` writes. BIND holds their parent with the DS
#                   records that this server shows, and delv, with the key of that parent as its one
#                   anchor, must validate each kind of answer through a resolver on 127.0.0.1:SECOND.
#                   Then BIND, a secondary of two of the zones, must follow a renewal of their
#                   signatures alone, with the clock 10 days forward by faketime. Last, a backup is
#                   restored on empty roots while BIND is ahead of it: BIND keeps its copy until a raise
#                   of the serial to its own.
#                   It takes a debug binary that opens signing, target/debug/tadoru by default:
#                   cargo build -p tadoru --features settings/test-support. It needs cargo.
#                   tools/differential/README.md has each step.
#   --signing-gate-control
#                   The control of --signing-gate: one digit of one DS record is changed, and that zone
#                   alone must fail. Then delv gets the anchor of another key, and each zone must fail.
#                   Then the clock goes one day forward, and the two copied zones must keep their serial.
#   --rollover-gate This server replaces the ZSK of a zone by its age, with waits of seconds in the place of
#                   days. BIND, its secondary, is late once. Two validating resolvers of BIND answer four
#                   questions each second, and no answer may fail. Then the signing ends, which must wait until the
#                   DS record is gone. It takes about 13 minutes, needs cargo, and runs on a Docker network of
#                   its own. The debug binary needs one more switch:
#                   cargo build -p tadoru --features config/test-support.
#   --rollover-gate-control
#                   The control of --rollover-gate: the caches keep the DNSKEY set for longer than its wait,
#                   so answers must fail once the new ZSK signs, and none before. Then the signing ends with the DS
#                   record at the parent, and answers must fail once more.
#   --popular FILE  the popularity list of --unbound: a domain on each line, or RANK,DOMAIN, with the
#                   most popular first. The repository has no copy of such a list.
#   --top N         how many names of that list --unbound asks. Default 1000
#   --record FILE   where --unbound writes each pair of outcomes, to keep beside its report
#
# One run takes one form: a second, other form stops the parse.
#
# A zone whose records hold an ANAME is never served by BIND: BIND reads no ANAME in a file, and no
# transfer carries one. As a primary, BIND leaves it out of named.conf. compare.py leaves its names
# out of the comparison in every mode.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
BINARY="$repo/target/release/tadoru"
OURS=5300
THEIRS=5301
SECOND=5302
TLS_OURS=5303
TLS_THEIRS=5304
BASE=""
EXPORTS=""
SECONDARY=""
CONTROL=""
QUIET=""
BINDPRIMARY=""
BIND_RUN=""
# `yes` in --secondary-ixfr and `control` in its control.
IXFR=""
ZONEMD=""
ZONEMD_RUN=""
# `yes` in --bind-signed and its control. SIGNED_RUN is `torn` in the control.
BINDSIGNED=""
SIGNED_RUN=""
LOCALROOT=""
CATALOG=""
CATALOG_RUN=""
PRODUCER=""
PRODUCER_RUN=""
TSIG=""
XOT=""
# `scratch` in --unbound-scratch, `control` in its control, and `live` in --unbound.
UNBOUND_RUN=""
# `yes` in --signed-zone and `control` in its control.
SIGNED=""
# `signing` in --signing-gate and `rollover` in --rollover-gate. GATE_RUN is `control` in the control of each.
GATE=""
GATE_RUN=""
BINARY_GIVEN=""
POPULAR=""
TOP=1000
RECORD=""
REPLIES="$repo/target/debug/examples/local_root_replies"
REPLIES_PID=""
# The relay of --tsig, a tool in the container of BIND.
RELAY_PID=""
# The tripwires of --xot.
XOT_TRIP_UDP_PID=""
XOT_TRIP_UDP_PID2=""
XOT_TRIP_TCP_PID=""
# The fake root servers of --local-root, or the authorities of --unbound-scratch, and their network once
# it is made.
ROOT_CONTAINERS=("tadoru-differential-root-a-$$" "tadoru-differential-root-b-$$")
ROOT_NETWORK=""
# The zone whose transfer rule the control drops, and how long BIND has to load each zone.
DROPPED="sub-example-test"
WAIT=30
# The zone that notifies BIND in --secondary, the record that the change adds to it, and how long
# BIND has to hold the new serial. Its REFRESH is a day, so only a NOTIFY moves BIND that soon.
NOTIFIED="example-test"
ADDED="300 IN A 192.0.2.99"
NOTIFIED_WAIT=10
REFRESH=86400
IMAGE="tadoru-differential-bind"
CONTAINER="tadoru-differential-bind-$$"
SECOND_CONTAINER="tadoru-differential-bind2-$$"

die() {
	echo "run.sh: $*" >&2
	exit 2
}

# The form of the run. Each option of a form names it, and a second, other form stops the parse, so
# no pair of forms runs as one of them.
FORM=""
form() {
	[ -z "$FORM" ] || [ "$FORM" = "$1" ] || die "$FORM and $1 are two forms of the run, so not both"
	FORM=$1
}

while [ $# -gt 0 ]; do
	case "$1" in
	-h | --help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	--binary) BINARY="$2"; BINARY_GIVEN=1; shift 2 ;;
	--ours) OURS="$2"; shift 2 ;;
	--theirs) THEIRS="$2"; shift 2 ;;
	--second) SECOND="$2"; shift 2 ;;
	--tls-ours) TLS_OURS="$2"; shift 2 ;;
	--tls-theirs) TLS_THEIRS="$2"; shift 2 ;;
	--base) BASE="$2"; shift 2 ;;
	--exports) form "$1"; EXPORTS=1; shift ;;
	--secondary) form "$1"; SECONDARY=1; shift ;;
	--control) form "$1"; SECONDARY=1; CONTROL=1; shift ;;
	--notify-control) form "$1"; SECONDARY=1; QUIET=1; shift ;;
	--secondary-ixfr) form "$1"; SECONDARY=1; IXFR=yes; shift ;;
	--secondary-ixfr-control) form "$1"; SECONDARY=1; IXFR=control; shift ;;
	--bind-primary) form "$1"; BINDPRIMARY=1; shift ;;
	--bind-notify-control) form "$1"; BINDPRIMARY=1; BIND_RUN=notify; shift ;;
	--bind-control) form "$1"; BINDPRIMARY=1; BIND_RUN=refused; shift ;;
	--local-root) form "$1"; LOCALROOT=1; shift ;;
	--catalog-consumer) form "$1"; CATALOG=1; shift ;;
	--catalog-control) form "$1"; CATALOG=1; CATALOG_RUN=refused; shift ;;
	--catalog-producer) form "$1"; PRODUCER=1; shift ;;
	--catalog-producer-control) form "$1"; PRODUCER=1; PRODUCER_RUN=scope; shift ;;
	--catalog-cross) form "$1"; PRODUCER=1; PRODUCER_RUN=cross; shift ;;
	--tsig) form "$1"; TSIG=1; shift ;;
	--xot) form "$1"; XOT=1; shift ;;
	--bind-zonemd) form "$1"; ZONEMD=1; shift ;;
	--bind-zonemd-control) form "$1"; ZONEMD=1; ZONEMD_RUN=off; shift ;;
	--bind-signed) form "$1"; BINDSIGNED=yes; shift ;;
	--bind-signed-control) form "$1"; BINDSIGNED=yes; SIGNED_RUN=torn; shift ;;
	--unbound-scratch) form "$1"; UNBOUND_RUN=scratch; shift ;;
	--unbound-control) form "$1"; UNBOUND_RUN=control; shift ;;
	--unbound) form "$1"; UNBOUND_RUN=live; shift ;;
	--signed-zone) form "$1"; SIGNED=yes; shift ;;
	--signed-zone-control) form "$1"; SIGNED=control; shift ;;
	--signing-gate) form "$1"; GATE=signing; shift ;;
	--signing-gate-control) form "$1"; GATE=signing; GATE_RUN=control; shift ;;
	--rollover-gate) form "$1"; GATE=rollover; shift ;;
	--rollover-gate-control) form "$1"; GATE=rollover; GATE_RUN=control; shift ;;
	--popular) POPULAR="$2"; shift 2 ;;
	--top) TOP="$2"; shift 2 ;;
	--record) RECORD="$2"; shift 2 ;;
	--replies) REPLIES="$2"; shift 2 ;;
	*) die "unknown option $1" ;;
	esac
done

[ "$UNBOUND_RUN" = live ] || [ -z "$POPULAR$RECORD" ] || die "--popular and --record are options of --unbound"

# The gate signs with a switch of the tests, which a release build does not have.
build_first="cargo build --release --bin tadoru"
if [ -n "$GATE" ]; then
	[ -n "$BINARY_GIVEN" ] || BINARY="$repo/target/debug/tadoru"
	build_first="cargo build -p tadoru --features settings/test-support"
	[ "$GATE" != rollover ] || build_first="cargo build -p tadoru --features config/test-support"
fi
[ -n "$SIGNED" ] || [ -x "$BINARY" ] || die "$BINARY is not there. Run $build_first first"
[ "$OURS" != "$THEIRS" ] || die "--ours and --theirs are one port, so one server would answer both"
[ -n "$SIGNED" ] || command -v dig >/dev/null || die "dig is needed to ask both servers"
command -v docker >/dev/null || die "docker is needed to run BIND or Unbound"
command -v python3 >/dev/null || die "python3 is needed to compare the answers"

# Whether a records file holds an ANAME, on a line that is not a comment.
holds_aname() {
	grep -Eiq '^[^;]*[[:space:]]ANAME[[:space:]]' "$1"
}

# The zones of the fixture: the directory and the name of each one BIND can serve, and the names of
# those that hold an ANAME, which BIND cannot.
ids=()
names=()
anames=()
for meta in "$here"/zones/*/zone.toml; do
	id=$(basename "$(dirname "$meta")")
	name=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$meta")
	[ -n "$name" ] || die "$meta declares no name"
	if holds_aname "$here/zones/$id/records.zone"; then
		anames+=("$name")
	else
		ids+=("$id")
		names+=("$name")
	fi
done
[ "${#ids[@]}" -gt 0 ] || die "the fixture holds no zone that BIND can serve"
[ -z "$SECONDARY" ] || [ "${#anames[@]}" -gt 0 ] ||
	die "--secondary checks the refusal of a zone with an ANAME, and the fixture has none"
leave=()
for name in ${anames[@]+"${anames[@]}"}; do
	leave+=(--leave-out "$name")
done

# Whether a server on 127.0.0.1:PORT answers the SOA of the parent zone. `dig +short` prints a
# timeout on standard output, so the test is a line that is not a comment of dig.
answers() {
	dig +short +norec +timeout=1 +tries=1 @127.0.0.1 -p "$1" example.test SOA 2>/dev/null |
		grep -qv '^;'
}

# Nothing may answer on either port before the two start. A server left from another run would
# otherwise answer in the place of one of them, and the test would compare it with itself.
for port in "$OURS" "$THEIRS"; do
	[ -z "$SIGNED" ] || break
	if answers "$port"; then
		die "something already answers on 127.0.0.1:$port. Stop it, or move the port"
	fi
done

SCRATCH=$(mktemp -d)
PID=""
SECOND_PID=""

# The processes first, then the containers, then the network of the fake root servers, then the
# scratch directory, each part even where the one before it failed.
stop() {
	local pid
	for pid in "$PID" "$REPLIES_PID" "$SECOND_PID" "$RELAY_PID" \
		"$XOT_TRIP_UDP_PID" "$XOT_TRIP_UDP_PID2" "$XOT_TRIP_TCP_PID"; do
		if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
			kill "$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
		fi
	done
	docker rm -f "$CONTAINER" "$SECOND_CONTAINER" "${ROOT_CONTAINERS[@]}" >/dev/null 2>&1 || true
	[ -z "$ROOT_NETWORK" ] || docker network rm "$ROOT_NETWORK" >/dev/null 2>&1 || true
	rm -rf "${SCRATCH:?}"
}
trap stop EXIT
trap 'stop; exit 130' INT TERM

# The signed zones of this server under two outside programs: a run of its own, in signed-zone.sh, with
# no server.
if [ -n "$SIGNED" ]; then
	# shellcheck source=tools/differential/signed-zone.sh
	. "$here/signed-zone.sh"
	signed_zone_run
	exit 0
fi

# Zone transfers over TLS with BIND: a run of its own, in xot.sh, which takes the helpers of
# bind-primary.sh.
if [ -n "$XOT" ]; then
	[ "$TLS_OURS" != "$TLS_THEIRS" ] && [ "$TLS_OURS" != $((TLS_THEIRS + 1)) ] ||
		die "--tls-ours and --tls-theirs name one port"
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/xot.sh
	. "$here/xot.sh"
	xot_run
	exit 0
fi

# The TSIG keys of this server and of BIND: a run of its own, in tsig.sh and tsig-checks.sh, which
# take the helpers of bind-primary.sh.
if [ -n "$TSIG" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/tsig.sh
	. "$here/tsig.sh"
	# shellcheck source=tools/differential/tsig-checks.sh
	. "$here/tsig-checks.sh"
	tsig_run
	exit 0
fi

# BIND as the producer of catalogs that this server consumes: a run of its own, in
# catalog-producer.sh, which takes the helpers of bind-primary.sh and catalog-consumer.sh.
if [ -n "$PRODUCER" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/catalog-consumer.sh
	. "$here/catalog-consumer.sh"
	# shellcheck source=tools/differential/catalog-producer.sh
	. "$here/catalog-producer.sh"
	catalog_producer
	exit 0
fi

# BIND as the consumer of the catalogs of this server: a run of its own, in catalog-consumer.sh,
# which takes the helpers of bind-primary.sh.
if [ -n "$CATALOG" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/catalog-consumer.sh
	. "$here/catalog-consumer.sh"
	catalog_consumer
	exit 0
fi

# This server and Unbound as validating resolvers: a run of its own, in unbound.sh, which takes the
# helpers of bind-primary.sh and the network of local-root.sh.
if [ -n "$UNBOUND_RUN" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/local-root.sh
	. "$here/local-root.sh"
	# shellcheck source=tools/differential/unbound.sh
	. "$here/unbound.sh"
	unbound_run
	exit 0
fi

# The local root: a run of its own, in local-root.sh, which takes the helpers of bind-primary.sh.
if [ -n "$LOCALROOT" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/local-root.sh
	. "$here/local-root.sh"
	local_root
	exit 0
fi

# The ZONEMD of a zone of BIND: a run of its own, in bind-zonemd.sh, which takes the helpers of
# bind-primary.sh.
if [ -n "$ZONEMD" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/bind-zonemd.sh
	. "$here/bind-zonemd.sh"
	bind_zonemd
	exit 0
fi

# The zones that this server signs, under BIND and delv: a run of its own, in signing-gate.sh, which
# takes the helpers of bind-primary.sh. The change of a ZSK is one too, in rollover-gate.sh, with the network
# of local-root.sh.
if [ -n "$GATE" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/signing-gate.sh
	. "$here/signing-gate.sh"
	if [ "$GATE" = rollover ]; then
		# shellcheck source=tools/differential/local-root.sh
		. "$here/local-root.sh"
		# shellcheck source=tools/differential/rollover-gate.sh
		. "$here/rollover-gate.sh"
		rollover_gate
	else
		signing_gate
	fi
	exit 0
fi

# The signed zones of BIND: a run of its own, in bind-signed.sh, which takes the helpers of
# bind-primary.sh.
if [ -n "$BINDSIGNED" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	# shellcheck source=tools/differential/bind-signed.sh
	. "$here/bind-signed.sh"
	bind_signed
	exit 0
fi

# BIND as the primary, and this server as its secondary: a run of its own, in bind-primary.sh.
if [ -n "$BINDPRIMARY" ]; then
	# shellcheck source=tools/differential/bind-primary.sh
	. "$here/bind-primary.sh"
	bind_primary
	exit 0
fi

# This server: the fixture configuration, and the zones beside it as a config root holds them.
mkdir -p "$SCRATCH/config" "$SCRATCH/state" "$SCRATCH/run"
cp -R "$here/config/." "$SCRATCH/config/"
cp -R "$here/zones" "$SCRATCH/config/zones"
sed -i.orig "s/^listen = .*/listen = [\"127.0.0.1:$OURS\"]/" "$SCRATCH/config/node.toml"
rm -f "$SCRATCH/config/node.toml.orig"
grep -q "^listen = \[\"127.0.0.1:$OURS\"\]$" "$SCRATCH/config/node.toml" ||
	die "the listen line of config/node.toml did not take the port"

# The control: the zone loses its transfer rule, which is the last block of its zone.toml. With no
# rule of its own and none in server.toml, no address can transfer it.
dropped=""
if [ -n "$CONTROL" ]; then
	meta="$SCRATCH/config/zones/$DROPPED/zone.toml"
	dropped=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$meta")
	sed -i.orig '/^\[\[transfer\.allow\]\]$/,$d' "$meta"
	rm -f "$meta.orig"
	# A line that is not a comment and names a transfer would be a rule left behind.
	[ -n "$dropped" ] &&
		! grep -hv '^[[:space:]]*#' "$meta" "$SCRATCH/config/server.toml" | grep -q 'transfer' ||
		die "the control did not drop the transfer rule of $DROPPED"
fi

# The NOTIFY of --secondary. The zone gets a REFRESH of a day, so BIND, which transfers it once at
# its start, asks again only when this server notifies it. The zone notifies BIND, apart from the
# control, and every query of this server leaves from 127.0.0.1, so its NOTIFY comes from the
# address that BIND knows as the primary and binds no socket beyond loopback.
notified=""
if [ -n "$SECONDARY" ]; then
	node="$SCRATCH/config/node.toml"
	! grep -q '^outbound_addresses' "$node" || die "config/node.toml names outbound_addresses already"
	echo 'outbound_addresses = ["127.0.0.1"]' >>"$node"
	meta="$SCRATCH/config/zones/$NOTIFIED/zone.toml"
	records="$SCRATCH/config/zones/$NOTIFIED/records.zone"
	notified=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$meta")
	[ -n "$notified" ] || die "the zone $NOTIFIED of the NOTIFY is not in the fixture"
	# The second number of the SOA record, between the parenthesis and the RETRY.
	sed -i.orig -E "s/^(@[[:space:]]+IN[[:space:]]+SOA[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+\([[:space:]]*[0-9]+[[:space:]]+)[0-9]+/\1$REFRESH/" "$records"
	rm -f "$records.orig"
	grep -Eq "^@[[:space:]]+IN[[:space:]]+SOA[[:space:]].*\([[:space:]]*[0-9]+[[:space:]]+$REFRESH[[:space:]]" "$records" ||
		die "the SOA record of $NOTIFIED did not take the REFRESH of a day"
	if [ -z "$QUIET" ]; then
		# Above the first block, where a key of the zone goes.
		awk -v line="notify = [\"127.0.0.1:$THEIRS\"]" \
			'!done && /^\[\[transfer\.allow\]\]$/ { print line; print ""; done = 1 } { print }' \
			"$meta" >"$meta.new" && mv "$meta.new" "$meta"
		grep -q "^notify = \[\"127.0.0.1:$THEIRS\"\]$" "$meta" ||
			die "the zone $NOTIFIED did not take its notify list"
	fi
fi

# BIND: one zone statement per zone it can serve, with the name its zone.toml declares. As a
# secondary BIND runs in the network of the host, so it listens on loopback alone, on the port of
# the run. It sends no NOTIFY, has no control channel, sends from 127.0.0.1, and asks for AXFR,
# apart from --secondary-ixfr, where it asks for IXFR. It
# takes a NOTIFY from its primary, 127.0.0.1, which is the default of a secondary.
{
	echo 'options {'
	echo '    directory "/var/cache/bind";'
	if [ -n "$SECONDARY" ]; then
		echo "    listen-on port $THEIRS { 127.0.0.1; };"
		echo '    query-source address 127.0.0.1;'
		echo '    transfer-source 127.0.0.1;'
		echo '    notify-source 127.0.0.1;'
		echo '    notify no;'
		if [ "$IXFR" = yes ]; then
			echo '    request-ixfr yes;'
		else
			echo '    request-ixfr no;'
		fi
	else
		echo '    listen-on port 53 { any; };'
	fi
	echo '    listen-on-v6 { none; };'
	echo '    recursion no;'
	echo '    minimal-responses no-auth;'
	echo '    dnssec-validation no;'
	echo '    allow-query { any; };'
	echo '};'
	if [ -n "$SECONDARY" ]; then
		echo 'controls { };'
		for name in "${names[@]}" ${anames[@]+"${anames[@]}"}; do
			echo "zone \"$name\" { type secondary; primaries { 127.0.0.1 port $OURS; }; };"
		done
	else
		for at in "${!ids[@]}"; do
			echo "zone \"${names[$at]}\" { type primary; file \"/zones/${ids[$at]}/records.zone\"; };"
		done
	fi
} >"$SCRATCH/named.conf"
chmod 644 "$SCRATCH/named.conf"

build=(docker build -q -t "$IMAGE")
[ -n "$BASE" ] && build+=(--build-arg "BASE=$BASE")
"${build[@]}" "$here/bind" >/dev/null || die "the image of BIND did not build"

"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
	--runtime-dir "$SCRATCH/run" >"$SCRATCH/tadoru.log" 2>&1 &
PID=$!

# Each server answers the SOA of the parent zone once it has read its zones.
ready() {
	for _ in $(seq 1 40); do
		answers "$1" && return 0
		sleep 0.5
	done
	return 1
}
ready "$OURS" || { cat "$SCRATCH/tadoru.log" >&2; die "this server did not answer"; }

# The files BIND serves: the fixture, or with --exports what this server prints for each zone. This
# server adopted the fixture when it started, so the export is of the zones it answers from.
zones="$here/zones"
if [ -n "$EXPORTS" ]; then
	zones="$SCRATCH/exports"
	for id in "${ids[@]}"; do
		mkdir -p "$zones/$id"
		"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
			--runtime-dir "$SCRATCH/run" zone export "$id" >"$zones/$id/records.zone" ||
			die "this server did not export the zone $id"
	done
	chmod -R a+rX "$zones"
fi

if [ -n "$SECONDARY" ]; then
	# The network of the host, so BIND reaches this server on 127.0.0.1, and this server sees
	# 127.0.0.1, which the transfer rules name. No port is published: named.conf binds BIND to
	# 127.0.0.1, `-4` keeps it to IPv4, and the check below holds it there. That check reads the
	# open files of named, which runs as another user and which root in the container can read only
	# with SYS_PTRACE. The capability reaches no process outside the container.
	# BIND says at debug level 3 whether the response to an IXFR is incremental.
	named_args=(-4)
	[ -z "$IXFR" ] || named_args+=(-d 3)
	docker run -d --name "$CONTAINER" --network host --cap-add SYS_PTRACE \
		-v "$SCRATCH/named.conf:/etc/bind/named.conf:ro" \
		"$IMAGE" "${named_args[@]}" >/dev/null || die "BIND did not start"
else
	docker run -d --name "$CONTAINER" \
		-p "127.0.0.1:$THEIRS:53/udp" -p "127.0.0.1:$THEIRS:53/tcp" \
		-v "$zones:/zones:ro" \
		-v "$here/zones:/fixture:ro" \
		-v "$SCRATCH/named.conf:/etc/bind/named.conf:ro" \
		"$IMAGE" >/dev/null || die "BIND did not start"
	ready "$THEIRS" || { docker logs "$CONTAINER" >&2; die "BIND did not answer"; }
fi

# Whether BIND answers the SOA of a zone with AA set, which a secondary does once it holds the zone.
# Before that it answers SERVFAIL.
loaded() {
	local printed
	printed=$(dig +norec +time=1 +tries=1 @127.0.0.1 -p "$THEIRS" "$1" SOA 2>/dev/null) || return 1
	grep -q 'status: NOERROR' <<<"$printed" && grep -Eq '^;; flags:[a-z ]* aa[ ;]' <<<"$printed"
}

# Whether BIND logged that this server refused the transfer of a zone.
refused() {
	docker logs "$CONTAINER" 2>&1 | grep -F "transfer of '$1/IN' from 127.0.0.1#$OURS: " |
		grep -q 'REFUSED'
}

# The serial that the server on 127.0.0.1:PORT answers for a zone, or nothing. A dig that gets no
# answer is nothing too, rather than the end of the run.
serial_of() {
	{ dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$1" "$2" SOA 2>/dev/null || true; } |
		awk 'NF == 7 { print $3 }'
}

# The lines of BIND's log about a NOTIFY of a zone from this server.
notifies() {
	docker logs "$CONTAINER" 2>&1 | grep -F "zone $1/IN: notify from 127.0.0.1#" |
		sed 's/^.*zone /BIND: zone /'
}

# The open files of a process and the tables of the network it is in, the input of sockets.py.
# The text is a script, so it runs the same on this machine and in the container of BIND.
# shellcheck disable=SC2016
snapshot='for f in /proc/"$1"/fd/*; do printf "fd %s\n" "$(readlink "$f")"; done
for t in tcp tcp6 udp udp6 raw raw6; do echo "== $t"; cat /proc/net/$t 2>/dev/null; done'

# The lines of BIND about a zone and its incoming transfers, and the lines of this server about the
# transfers that it sent of it. The text of each log is read whole, so a failed read stops the run.
bind_xfrin() {
	local text
	text=$(docker logs "$CONTAINER" 2>&1) || die "the log of BIND did not read"
	grep -F -e "transfer of '$1/IN' from 127.0.0.1#$OURS: " -e "zone $1/IN: " <<<"$text" || true
}
ours_sent() {
	sed 's/\x1b\[[0-9;]*m//g' "$SCRATCH/tadoru.log" >"$SCRATCH/sent.log" || die "the log of this server did not read"
	grep -F 'sent a zone transfer' "$SCRATCH/sent.log" | grep -F "apex=$1." || true
}

# The lines of LINES after the first one that asks for IXFR from serial BEFORE.
after_ixfr_request() {
	awk -v asked="requesting IXFR for serial $2" \
		'found; substr($0, length($0) - length(asked) + 1) == asked { found = 1 }' <<<"$1"
}

# Whether LINES, those of BIND about one zone, show that it took the change from serial BEFORE by
# IXFR and by nothing else. BIND says that it asks and that the response is incremental before it
# applies the response. Where it rejects the response, its status is a failure, and it takes the
# change by AXFR at once. So after the request there is one status, a success, and no AXFR.
ixfr_taken() {
	local rest
	rest=$(after_ixfr_request "$1" "$2")
	grep -q 'got incremental response$' <<<"$rest" &&
		[ "$(grep -c 'Transfer status: ' <<<"$rest")" = 1 ] &&
		grep -q 'Transfer status: success$' <<<"$rest" &&
		! grep -Eq '(requesting [a-z ]*|retrying with |sending )AXFR' <<<"$rest"
}

# How the change of ZONE from serial BEFORE to AFTER reached BIND. BIND names the serial that it
# holds when it asks for IXFR, says whether the response is incremental, names the serial that the
# zone has, and gives the status of the transfer. In the control, BIND asked for AXFR, so no line of
# either log may show an IXFR.
ixfr_check() {
	local zone=$1 before=$2 after=$3 got sent asked incremental
	# The line of the sender and the end of the transfer can come after the SOA of BIND moved.
	for _ in $(seq 1 20); do
		got=$(bind_xfrin "$zone")
		sent=$(ours_sent "$zone")
		grep -qF "transferred serial $after" <<<"$(docker logs "$CONTAINER" 2>&1)" &&
			[ "$(grep -c . <<<"$sent")" -ge 2 ] &&
			{ [ "$IXFR" = control ] || grep -q 'Transfer status: ' <<<"$(after_ixfr_request "$got" "$before")"; } &&
			break
		sleep 0.25
	done
	asked="requesting IXFR for serial $before\$"
	incremental="got incremental response\$"
	if [ "$IXFR" = control ]; then
		! grep -Eq "requesting IXFR|$incremental" <<<"$got" && ! grep -qi 'kind="ixfr' <<<"$sent" ||
			{ echo "$got" >&2; echo "$sent" >&2; die "the control failed: with request-ixfr no, a log shows an IXFR of $zone"; }
		[ "$(grep -c 'kind="axfr"' <<<"$sent")" -ge 2 ] ||
			{ echo "$sent" >&2; die "the control failed: this server logged no second AXFR of $zone, for the change"; }
		echo "the control holds: with request-ixfr no, BIND moved $zone from serial $before to $after, and"
		echo "neither BIND nor this server logged an IXFR. This server sent the change by AXFR."
		return
	fi
	ixfr_taken "$got" "$before" ||
		{ echo "$got" >&2; die "BIND did not take the change of $zone from serial $before by IXFR alone"; }
	# The one AXFR is the first copy.
	[ "$(grep -c 'kind="axfr"' <<<"$sent")" = 1 ] ||
		{ echo "$sent" >&2; die "this server did not log exactly one AXFR of $zone"; }
	log_of_bind_has "zone $zone/IN: transferred serial $after" ||
		{ echo "$got" >&2; die "BIND logged no transfer of $zone that ends at serial $after"; }
	grep -E "kind=\"ixfr-incremental\" from=$before .*transport=\"tcp\"|transport=\"tcp\".* kind=\"ixfr-incremental\" from=$before( |\$)" <<<"$sent" >/dev/null ||
		{ echo "$sent" >&2; die "this server logged no incremental IXFR of $zone over TCP from serial $before"; }
	grep -E "$asked|$incremental" <<<"$got" | sed "s/^.*transfer of/BIND: transfer of/"
	docker logs "$CONTAINER" 2>&1 | grep -F "zone $zone/IN: transferred serial $after" | sed "s/^.*zone /BIND: zone /"
	grep -F 'kind="ixfr-incremental"' <<<"$sent" | sed 's/^.*sent a zone transfer/this server: sent a zone transfer/'
	echo "BIND: the change of $zone came by IXFR over plain TCP, from serial $before to $after"
}
log_of_bind_has() {
	local text
	text=$(docker logs "$CONTAINER" 2>&1) || return 1
	grep -qF "$1" <<<"$text"
}

if [ -n "$SECONDARY" ]; then
	# Each zone BIND can serve loads, apart from the one whose rule the control dropped, within
	# the same time.
	pending=("${names[@]}")
	for _ in $(seq 1 $((WAIT * 2))); do
		left=()
		for name in "${pending[@]}"; do
			loaded "$name" || left+=("$name")
		done
		pending=(${left[@]+"${left[@]}"})
		[ "${#pending[@]}" -eq 0 ] && break
		sleep 0.5
	done
	if [ -n "$CONTROL" ]; then
		if [ "${pending[*]-}" != "$dropped" ]; then
			docker logs "$CONTAINER" >&2
			die "the control failed: BIND left '${pending[*]-}' unloaded, not $dropped alone"
		fi
		refused "$dropped" ||
			{ docker logs "$CONTAINER" >&2; die "the control failed: BIND logged no refusal of $dropped"; }
		echo "the control holds: with no transfer rule, BIND did not load $dropped within $WAIT seconds,"
		echo "and logged the refusal. Every other zone without an ANAME loaded."
		exit 0
	fi
	if [ "${#pending[@]}" -gt 0 ]; then
		docker logs "$CONTAINER" >&2
		die "BIND did not load ${pending[*]-} from this server within $WAIT seconds"
	fi

	# The zones with an ANAME: this server refuses each transfer, and BIND logs it.
	for name in "${anames[@]}"; do
		for _ in $(seq 1 $((WAIT * 2))); do
			refused "$name" && break
			sleep 0.5
		done
		refused "$name" || { docker logs "$CONTAINER" >&2; die "BIND logged no refusal of $name"; }
		if loaded "$name"; then
			die "BIND holds $name, whose transfer this server must refuse"
		fi
	done

	docker logs "$CONTAINER" 2>&1 |
		grep -E "transfer of '[^']*' from 127\.0\.0\.1#$OURS: (Transfer status|failed)" |
		sed 's/^.*transfer of/BIND: transfer of/'

	# Both servers listen on loopback alone. BIND is the first process of its container.
	docker exec "$CONTAINER" sh -c "$snapshot" sh 1 |
		python3 "$here/sockets.py" --who BIND --expect "$THEIRS" ||
		die "BIND listens beyond loopback, or not on 127.0.0.1:$THEIRS"
	sh -c "$snapshot" sh "$PID" | python3 "$here/sockets.py" --who "this server" --expect "$OURS" ||
		die "this server listens beyond loopback, or not on 127.0.0.1:$OURS"

	# The NOTIFY: a change of the zone on this server moves its serial, and BIND holds the new one
	# within the time, with a NOTIFY in its log. In the control, BIND keeps the old one.
	before=$(serial_of "$THEIRS" "$notified")
	[ -n "$before" ] && [ "$before" = "$(serial_of "$OURS" "$notified")" ] ||
		die "BIND and this server do not hold one serial of $notified before the change"
	"$BINARY" --config-dir "$SCRATCH/config" --state-dir "$SCRATCH/state" \
		--runtime-dir "$SCRATCH/run" zone change "$NOTIFIED" --add "notified.$notified. $ADDED" \
		>"$SCRATCH/change.txt" 2>&1 ||
		{ cat "$SCRATCH/change.txt" >&2; die "this server did not take the change of $NOTIFIED"; }
	after=$(serial_of "$OURS" "$notified")
	[ -n "$after" ] && [ "$after" != "$before" ] ||
		die "the change did not move the serial of $notified on this server from $before"
	from=$(date +%s)
	held=""
	while [ "$(date +%s)" -lt $((from + NOTIFIED_WAIT)) ]; do
		held=$(serial_of "$THEIRS" "$notified")
		[ -z "$QUIET" ] && [ "$held" = "$after" ] && break
		sleep 0.25
	done
	took=$(($(date +%s) - from))
	if [ -n "$QUIET" ]; then
		held=$(serial_of "$THEIRS" "$notified")
		if [ "$held" != "$before" ] || [ -n "$(notifies "$notified")" ]; then
			docker logs "$CONTAINER" >&2
			die "the control failed: with no notify list, BIND moved to serial '$held' or logged a NOTIFY"
		fi
		echo "the control holds: with no notify list, this server moved $notified from serial $before"
		echo "to $after, and BIND kept $before for $NOTIFIED_WAIT seconds and logged no NOTIFY."
		exit 0
	fi
	if [ "$held" != "$after" ]; then
		docker logs "$CONTAINER" >&2
		die "BIND held serial '$held' of $notified, not $after, $NOTIFIED_WAIT seconds after the change"
	fi
	notifies "$notified" | grep -E ": serial $after\$" ||
		{ docker logs "$CONTAINER" >&2; die "BIND logged no NOTIFY of serial $after of $notified"; }
	[ "$(dig +short +norec +time=1 +tries=1 @127.0.0.1 -p "$THEIRS" "notified.$notified" A || true)" = \
		"${ADDED##* }" ] || die "BIND does not answer the record that the change added"
	echo "BIND: $notified moved from serial $before to $after, $took whole seconds after the change"
	[ -z "$IXFR" ] || ixfr_check "$notified" "$before" "$after"
	[ "$IXFR" != control ] || exit 0
	echo
fi

# Each export reads in BIND, and adds no warning to those of the file it came from. The fixture
# has delegations with no glue on purpose, and named-checkzone warns about those in both.
if [ -n "$EXPORTS" ]; then
	for at in "${!ids[@]}"; do
		id=${ids[$at]}
		name=${names[$at]}
		written=$(docker exec "$CONTAINER" named-checkzone "$name" "/fixture/$id/records.zone" 2>&1) ||
			{ echo "$written" >&2; die "named-checkzone refuses the fixture of $id"; }
		exported=$(docker exec "$CONTAINER" named-checkzone "$name" "/zones/$id/records.zone" 2>&1) ||
			{ echo "$exported" >&2; die "named-checkzone refuses the export of $id"; }
		# Sorted into files, so a failed sort stops the run rather than feed comm nothing.
		printf '%s\n' "$written" | sort >"$SCRATCH/written.txt" || die "sort failed"
		printf '%s\n' "$exported" | sort >"$SCRATCH/exported.txt" || die "sort failed"
		added=$(comm -13 "$SCRATCH/written.txt" "$SCRATCH/exported.txt")
		[ -z "$added" ] || { echo "$added" >&2; die "named-checkzone warns about the export of $id"; }
	done
	echo "named-checkzone reads the export of each zone, with no warning the fixture does not have"
fi
# Both are still the two that were started: this server's process, and BIND's container.
kill -0 "$PID" 2>/dev/null || { cat "$SCRATCH/tadoru.log" >&2; die "this server stopped"; }
[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = "true" ] ||
	{ docker logs "$CONTAINER" >&2; die "BIND stopped"; }

echo "BIND: $(docker exec "$CONTAINER" named -v)"
echo "this server: $("$BINARY" --version 2>/dev/null || echo "$BINARY")"
echo
python3 "$here/compare.py" --ours "127.0.0.1:$OURS" --theirs "127.0.0.1:$THEIRS" \
	--questions "$here/questions.txt" ${leave[@]+"${leave[@]}"}
