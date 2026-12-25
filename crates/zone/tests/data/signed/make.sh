#!/usr/bin/env bash
# Makes the zones of this directory again. They hold the records of other signers, so no signer of this
# repository has a part in them. The docker image is the one of `tools/differential/run.sh`, and `dig`
# comes from the host. Each zone goes through `named` and `dig AXFR +unknownformat`, so each record is
# one line in the generic form of RFC 3597.
#
#   crates/zone/tests/data/signed/make.sh
#
# The three zones of BIND get new keys and new signatures on each run. The two of the RFCs stay as they
# are.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=${BIND_IMAGE:-tadoru-differential-bind}
port=${PORT:-15353}
work=$(mktemp -d)
id=
stop() { [ -z "$id" ] || docker stop "$id" >/dev/null; id=; }
trap 'stop; rm -rf "$work"' EXIT

# rfc <number> <first line> <last line>: the zone of an appendix, without the page breaks.
rfc() {
    curl -sSf "https://www.rfc-editor.org/rfc/rfc$1.txt" |
        sed -n "/^$2/,/^$3/p" | sed '1d;$d' |
        grep -v -e '\[Page [0-9]*\]$' -e '^RFC [0-9]' | tr -d '\f' |
        sed 's/^   //' | sed -n '/^example\..* SOA /,$p' | sed '/^[A-Z]/,$d'
}

# serve <apex> <zone file> <out file> <head>: the transfer of the zone as one line for each record.
serve() {
    mkdir -p "$work/run"
    chmod 777 "$work/run"
    cp "$2" "$work/run/zone"
    cat >"$work/run/named.conf" <<CONF
options { directory "/run/z"; listen-on port 5353 { any; }; recursion no; pid-file none; dnssec-validation no; allow-transfer { any; }; check-names primary ignore; };
zone "$1" { type primary; file "zone"; check-integrity no; };
CONF
    id=$(docker run -d --rm -p "127.0.0.1:$port:5353" -v "$work/run:/run/z" --entrypoint named "$image" -g -c /run/z/named.conf)
    for _ in $(seq 50); do
        dig @127.0.0.1 -p "$port" "$1" SOA +short +time=1 +tries=1 | grep -q . && break
        sleep 0.2; docker logs "$id" 2>&1 | grep -B 3 "not loaded" >&2 && exit 1
    done
    # The SOA record comes at the start and at the end.
    dig @127.0.0.1 -p "$port" "$1" AXFR +unknownformat +nocomments +nostats +nocmd |
        grep -v '^;' | grep . | sed '$d' | tr '\t' ' ' | tr -s ' ' >"$work/records"
    stop
    { printf '%s\n' "$4" | sed 's/^/; /'; cat "$work/records"; } >"$here/$3"
}

rfc 4035 'Appendix A\.' 'Appendix B\.' >"$work/rfc4035"
serve example. "$work/rfc4035" rfc4035.zone "The zone of RFC 4035 appendix A, with NSEC. Its signatures ran out on 2004-05-09."
rfc 5155 'Appendix A\.  Example Zone$' 'Appendix B\.  Example Resp.*s$' >"$work/rfc5155"
serve example. "$work/rfc5155" rfc5155.zone "The zone of RFC 5155 appendix A, with NSEC3: the salt AABBCCDD, 12 iterations and opt-out. Its
signatures ran out on 2015-04-20."

cat >"$work/source" <<'ZONE'
$ORIGIN example.test.
$TTL 900
@ IN SOA ns.example.test. admin.example.test. 7 3600 600 604800 300
@ IN NS ns
@ IN MX 10 Mail
ns IN A 192.0.2.1
Mail IN A 192.0.2.2
Mail IN AAAA 2001:db8::2
www IN CNAME mail
*.wild IN TXT "from a wildcard"
deep.empty IN A 192.0.2.3
unknown IN TYPE65280 \# 4 01020304
signed IN NS ns.signed
signed IN DS 12345 13 2 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F
ns.signed IN A 192.0.2.4
plain IN NS ns.plain
ns.plain IN A 192.0.2.5
old IN DNAME new
ZONE
# sign <out file> <what> <options of dnssec-signzone>...
sign() {
    local out=$1 what=$2
    shift 2
    rm -rf "$work/keys" && mkdir -m 777 "$work/keys"
    cp "$work/source" "$work/keys/zone"
    docker run --rm --network none -v "$work/keys:/k" -w /k --entrypoint sh "$image" -c "
        dnssec-keygen -q -a ECDSAP256SHA256 -f KSK example.test >/dev/null
        dnssec-keygen -q -a ECDSAP256SHA256 example.test >/dev/null
        dnssec-signzone -q -S -x -s 20260101000000 -e 20370101000000 $* -o example.test -f signed zone >/dev/null
        chmod a+r signed"
    serve example.test. "$work/keys/signed" "$out" "A zone that dnssec-signzone of $(docker run --rm --entrypoint named "$image" -v | cut -d' ' -f1,2) signed, with $what.
The keys are the ones of its DNSKEY set. The signatures are good from 2026-01-01 to 2037-01-01."
}
sign nsec.zone "NSEC"
sign nsec3.zone "NSEC3, the salt AABBCCDD and 5 iterations" -3 AABBCCDD -H 5
sign opt-out.zone "NSEC3 and opt-out" -3 AABBCCDD -H 5 -A
