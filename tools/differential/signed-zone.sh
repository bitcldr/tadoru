# shellcheck shell=bash
# The form --signed-zone of run.sh and its control: dnssec-verify of BIND and ldns-verify-zone of ldns
# judge the signed zones of this server. Neither shares code with it, and neither reads a signed.zone,
# so signed-zone.py writes each one as text.
# run.sh reads this file and calls signed_zone_run once the options are known. It needs the variables of
# run.sh: here, repo, CONTAINER, SCRATCH, and SIGNED: `yes` or `control`. tools/differential/README.md
# says what each step checks.

SIGNED_IMAGE="tadoru-differential-unbound"
SIGNED_CASES=(p256-one ed25519-one rsa-one ed25519-two csk-in ksk-in zsk-in zsk-out)

# Every zone that the ignored test of `signer` writes: each case with NSEC and with NSEC3, and the
# version after a change, which keeps the old signatures.
signed_names() {
	local case form version
	for case in "${SIGNED_CASES[@]}"; do
		for form in nsec nsec3; do
			for version in first second; do echo "$case-$form-$version"; done
		done
	done
}

# The files, from the ignored test. A run with a file too few or too many stops here, so no run passes
# on zones that it did not judge.
write_signed_zones() {
	local zone wanted found
	mkdir -p "$SCRATCH/signed" "$SCRATCH/text"
	(cd "$repo" && TADORU_SIGNED_ZONES="$SCRATCH/signed" cargo test -q -p signer --test outside_programs \
		-- --ignored) >"$SCRATCH/signer.log" 2>&1 || {
		cat "$SCRATCH/signer.log" >&2
		die "the test of signer wrote no signed zones"
	}
	wanted=$(signed_names | sort)
	found=$(cd "$SCRATCH/signed" && find . -type f | sed 's|^\./||; s|\.signed$||' | sort)
	[ -n "$found" ] || die "the test of signer wrote no file, so there is nothing to judge"
	[ "$found" = "$wanted" ] || {
		diff <(echo "$wanted") <(echo "$found") >&2 || true
		die "the files of the test of signer are not the ones that this run judges (< wanted, > written)"
	}
	for zone in $wanted; do
		python3 -I "$here/signed-zone.py" "$SCRATCH/signed/$zone.signed" >"$SCRATCH/text/$zone" ||
			die "$zone does not read"
	done
}

# The container of the two programs, with no network, and the texts read only. It stops itself.
start_programs() {
	local program
	docker build -q -t "$SIGNED_IMAGE" "$here/unbound" >/dev/null || die "the image of the two programs did not build"
	chmod -R a+rX "$SCRATCH/text"
	docker run -d --name "$CONTAINER" --network none -v "$SCRATCH/text:/zones:ro" \
		--entrypoint sleep "$SIGNED_IMAGE" 900 >/dev/null || die "the container of the two programs did not start"
	for program in dnssec-verify ldns-verify-zone; do
		docker exec "$CONTAINER" sh -c "command -v $program" >/dev/null ||
			die "$program is not installed in the image $SIGNED_IMAGE, so nothing judged a zone"
	done
	echo "BIND: $(docker exec "$CONTAINER" dnssec-verify -V 2>&1 | head -1)"
	echo "ldns: $(docker exec "$CONTAINER" ldns-verify-zone -v 2>&1 | head -1)"
}

# Sets VERDICT to what PROGRAM says of the text ZONE: `accepts` or `refuses`. Its words are in said.txt.
# A program that did not run stops the run. So does a container that is gone, where docker exits with 1
# as a program that refuses a zone does.
says() {
	local program=$1 zone=$2 status=0 args=()
	case "$program" in
	dnssec-verify)
		args=(-o example.test)
		# Where one key signs every set, dnssec-verify asks for a second one unless it gets -z.
		[[ $zone == *-two-* || $zone == [kz]sk-* ]] || args+=(-z)
		;;
	esac
	docker exec "$CONTAINER" timeout 60 "$program" ${args[@]+"${args[@]}"} "/zones/$zone" \
		>"$SCRATCH/said.txt" 2>&1 || status=$?
	[ "$status" -lt 124 ] || {
		cat "$SCRATCH/said.txt" >&2
		die "$program did not judge $zone: exit status $status"
	}
	[ "$status" -eq 0 ] || [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>&1)" = true ] ||
		die "the container of the two programs is gone, so $program did not judge $zone"
	if [ "$status" -eq 0 ]; then VERDICT=accepts; else VERDICT=refuses; fi
}

# Stop the run unless PROGRAM accepts ZONE.
must_accept() {
	says "$1" "$2"
	[ "$VERDICT" = accepts ] && return
	cat "$SCRATCH/said.txt" >&2
	die "$1 refuses $2, which this server signed"
}

# The control: one fault at a time in a zone that both accept. dnssec-verify must refuse each one, and
# ldns-verify-zone those that signed-zone.py marks with `both`. ldns-verify-zone 1.8.4 accepts the
# others, and a later one can refuse them, so the run prints what it says.
signed_zone_control() {
	local form zone fault who program faults=0
	for form in nsec nsec3; do
		zone="p256-one-$form-first"
		must_accept dnssec-verify "$zone"
		must_accept ldns-verify-zone "$zone"
		python3 -I "$here/signed-zone.py" --faults "$SCRATCH/signed/$zone.signed" >"$SCRATCH/faults" ||
			die "$zone gives no faults"
		while read -r fault who <&3; do
			python3 -I "$here/signed-zone.py" --fault "$fault" "$SCRATCH/signed/$zone.signed" \
				>"$SCRATCH/text/$zone-$fault" || die "$zone does not take the fault $fault"
			chmod a+r "$SCRATCH/text/$zone-$fault"
			for program in dnssec-verify ldns-verify-zone; do
				says "$program" "$zone-$fault"
				echo "$form $fault: $program $VERDICT"
				[ "$VERDICT" = refuses ] || { [ "$program" = ldns-verify-zone ] && [ "$who" = one ]; } ||
					die "$program accepts $zone with the fault $fault"
			done
			faults=$((faults + 1))
		done 3<"$SCRATCH/faults"
		must_accept dnssec-verify "$zone"
		must_accept ldns-verify-zone "$zone"
	done
	[ "$faults" -eq 13 ] || die "the control took $faults faults, not 13"
	echo "the control: both programs refuse the faults that they must refuse, of $faults"
}

signed_zone_run() {
	local zone judged=0
	command -v cargo >/dev/null || die "cargo is needed to sign the zones"
	write_signed_zones
	start_programs
	if [ "$SIGNED" = control ]; then
		signed_zone_control
		return
	fi
	for zone in $(signed_names); do
		must_accept dnssec-verify "$zone"
		must_accept ldns-verify-zone "$zone"
		echo "both accept $zone: $(wc -l <"$SCRATCH/text/$zone") records"
		judged=$((judged + 1))
	done
	echo "dnssec-verify and ldns-verify-zone accept $judged signed zones"
}
