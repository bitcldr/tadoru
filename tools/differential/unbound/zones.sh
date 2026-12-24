#!/bin/sh
# The signed scratch tree of `run.sh --unbound-scratch`: a root, `com`, `net`, `org`, and the zones
# below them. It runs in the container of unbound/Dockerfile with no network, and writes into the directory
# that it is given:
#
#   root.zone, and ZONE.zone for each other zone
#   anchor.key    the DNSKEY of the root, which both servers trust
#
# The keys are new in each run and stay in the container. The root is on 192.0.2.1, the TLDs on
# 192.0.2.2, and each zone below them on 192.0.2.3, so a resolver follows a referral for each cut.
set -eu

out=$1
keys=$(mktemp -d)
cd "$keys"

# A time `date` reads, as ldns-signzone takes it.
at() { date -u -d "$1" +%Y%m%d%H%M%S; }
PAST=$(at "1 hour ago")
LATER=$(at "7 days")

# The key of ZONE with the algorithm ALG. It prints the base name of its files. One key with the SEP
# bit signs the whole zone.
key_of() { ldns-keygen -k -b 2048 -a "$2" "$1"; }

# Sign the file ZONE.plain into OUT/ZONE.zone, with the key and the window given, and with the
# options of ldns-signzone after them. The root is `root` in the names of files.
sign() {
	zone=$1 key=$2 from=$3 to=$4
	shift 4
	ldns-signzone "$@" -i "$from" -e "$to" -f "$out/$zone.zone" "$zone.plain" "$key" 2>>signer.log ||
		{ cat signer.log >&2; exit 1; }
}

# The records of a zone below a TLD: one address, an alias in the zone, and a wildcard.
plain() {
	cat >"$1.plain" <<RECORDS
\$TTL 300
$1. IN SOA ns.$1. host.$1. 1 3600 600 86400 300
$1. IN NS ns.$1.
ns.$1. IN A 192.0.2.3
www.$1. IN A 192.0.2.80
mail.$1. IN MX 10 www.$1.
alias.$1. IN CNAME www.$1.
*.wild.$1. IN A 192.0.2.81
RECORDS
}

# The delegation of ZONE for the file of its parent, with the DS record of the file given, if any.
delegate() {
	printf '%s. 300 IN NS ns.%s.\nns.%s. 300 IN A 192.0.2.3\n' "$1" "$1" "$1" >>"${1##*.}.plain"
	[ $# -lt 2 ] || cat "$2" >>"${1##*.}.plain"
}

# The apexes of the two signed TLDs. The delegations follow.
for tld in com org; do
	cat >"$tld.plain" <<RECORDS
\$TTL 300
$tld. IN SOA ns.$tld. host.$tld. 1 3600 600 86400 300
$tld. IN NS ns.$tld.
ns.$tld. IN A 192.0.2.2
RECORDS
done

# A signed zone and its delegation: secure ZONE ALG FROM TO [options of ldns-signzone].
secure() {
	zone=$1 alg=$2 from=$3 to=$4
	shift 4
	plain "$zone"
	[ ! -e "$zone.more" ] || cat "$zone.more" >>"$zone.plain"
	key=$(key_of "$zone" "$alg")
	sign "$zone" "$key" "$from" "$to" "$@"
	delegate "$zone" "$key.ds"
}

# Zones that are Secure. The aliases of rsa.com leave the zone, to a zone of each other outcome.
cat >rsa.com.more <<RECORDS
far.rsa.com. IN CNAME www.p256.com.
tounsigned.rsa.com. IN CNAME www.unsigned.com.
tochanged.rsa.com. IN CNAME www.changed.com.
tonothing.rsa.com. IN CNAME nothing.p256.com.
RECORDS
secure rsa.com RSASHA256 "$PAST" "$LATER"
secure p256.com ECDSAP256SHA256 "$PAST" "$LATER" -n -t 0
secure ed25519.org ED25519 "$PAST" "$LATER"
secure plain3.org ED25519 "$PAST" "$LATER" -n -t 0
# One question alone goes to this zone, the one for its keys.
secure keys.com ED25519 "$PAST" "$LATER"

# NSEC3 with 150 iterations, the most that both servers check, and with one more.
secure iter150.com ED25519 "$PAST" "$LATER" -n -t 150
secure iter151.com ED25519 "$PAST" "$LATER" -n -t 151

# Zones with an algorithm that a server can treat as unsigned.
secure ed448.com ED448 "$PAST" "$LATER"
secure sha1.com RSASHA1 "$PAST" "$LATER"

# Zones that are Insecure: no DS record under the NSEC of com, none under the opt-out of org, and a
# DS record of an algorithm that no server knows.
for zone in unsigned.com optout.org; do
	plain "$zone"
	cp "$zone.plain" "$out/$zone.zone"
	delegate "$zone"
done
plain newalg.com
key=$(key_of newalg.com ED25519)
sign newalg.com "$key" "$PAST" "$LATER"
sed -E 's/(DS[[:space:]]+[0-9]+[[:space:]]+)15([[:space:]])/\1200\2/' "$key.ds" >newalg.ds
grep -Eq 'DS[[:space:]]+[0-9]+[[:space:]]+200[[:space:]]' newalg.ds
delegate newalg.com newalg.ds

# Zones that are Bogus: signatures past their time and before it, a DS record of another key, and one
# address that changed after the signer ran. The other names of changed.com are still Secure.
# Unbound allows a clock skew of up to one day past the end of a signature, so the end is well before that.
secure expired.com ED25519 "$(at '30 days ago')" "$(at '10 days ago')"
secure early.com ED25519 "$(at '1 day')" "$LATER"
plain wrongds.com
sign wrongds.com "$(key_of wrongds.com ED25519)" "$PAST" "$LATER"
delegate wrongds.com "$(key_of wrongds.com ED25519).ds"
secure changed.com ED25519 "$PAST" "$LATER"
sed -i -E '/^www\.changed\.com\.[[:space:]].*[[:space:]]A[[:space:]]/s/192\.0\.2\.80/192.0.2.66/' "$out/changed.com.zone"
[ "$(grep -c '192\.0\.2\.66' "$out/changed.com.zone")" = 1 ]

# The signed TLDs: com with NSEC, and org with NSEC3 and opt-out, as the large ones are.
com=$(key_of com ECDSAP256SHA256)
sign com "$com" "$PAST" "$LATER"
# ldns-signzone sets the opt-out flag and still names each delegation in the chain. dnssec-signzone
# leaves the ones with no DS record out, so the denial of the DS of optout.org is a range with opt-out.
org=$(dnssec-keygen -q -a ED25519 -f KSK org)
dnssec-dsfromkey -2 "$org.key" >"$org.ds"
cat "$org.key" >>org.plain
dnssec-signzone -z -A -3 - -H 0 -s "$PAST" -e "$LATER" -o org -f "$out/org.zone" org.plain "$org" \
	>>signer.log 2>&1 || { cat signer.log >&2; exit 1; }

# net has no DS record, and holds the name of the root server. So the address of that server is glue in
# the root, as in the real root, and the NS set of the root comes with it.
cat >"$out/net.zone" <<RECORDS
\$TTL 300
net. IN SOA ns.net. host.net. 1 3600 600 86400 300
net. IN NS ns.net.
ns.net. IN A 192.0.2.2
a.root-servers.net. IN A 192.0.2.1
RECORDS

cat >root.plain <<RECORDS
\$TTL 300
. IN SOA a.root-servers.net. host.root-servers.net. 1 3600 600 86400 300
. IN NS a.root-servers.net.
a.root-servers.net. IN A 192.0.2.1
com. IN NS ns.com.
ns.com. IN A 192.0.2.2
net. IN NS ns.net.
ns.net. IN A 192.0.2.2
org. IN NS ns.org.
ns.org. IN A 192.0.2.2
RECORDS
cat "$com.ds" "$org.ds" >>root.plain
root=$(key_of . ED25519)
sign root "$root" "$PAST" "$LATER"
cp "$root.key" "$out/anchor.key"
chmod -R a+rX "$out"
