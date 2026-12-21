#!/bin/sh
#
# tadoru-update: install the newest release of Tadoru from GitHub on this machine, after a backup.
#
#   sudo tadoru-update            # update if a newer release exists
#   sudo tadoru-update --check    # say what it would install, and change nothing
#   sudo tadoru-update --force    # install the newest release even if it is the one installed
#
# The order of the steps is the safety of the script. Each step runs only if the step before it
# worked, and the script stops at the first failure:
#
#   1. Find the newest release of the channel, and stop if it is the one installed.
#   2. Download the archive and SHA256SUMS, and check the SHA-256 of the archive.
#   3. Back up the running server: an archive of the state root, a copy of the config root, and a
#      copy of the binary that runs now. No backup, no update.
#   4. Run install.sh of the release. It replaces /usr/bin/tadoru and the unit, and it keeps
#      /etc/tadoru and /var/lib/tadoru as they are.
#   5. Restart the service, wait until `tadoru health` answers, and then until its query log is
#      ready. A query log that is off fails the run, with its reason.
#
# It never deletes or moves /etc/tadoru or /var/lib/tadoru. It does not roll back on its own,
# because a new build can bring the databases to a newer schema that an older build refuses. The
# recipe README says how to go back by hand with the backup of step 3.

set -eu

CONF=/etc/tadoru-update/tadoru-update.conf
[ -r "$CONF" ] || { echo "tadoru-update: $CONF is missing" >&2; exit 1; }
# shellcheck disable=SC1090
. "$CONF"

: "${REPOSITORY:=bitcldr/tadoru}"
: "${CHANNEL:=stable}"
: "${TOKEN_FILE:=/etc/tadoru-update/github-token}"
: "${PASSPHRASE_FILE:=/etc/tadoru-update/backup-passphrase}"
: "${BACKUP_DIR:=/var/backups/tadoru}"
: "${KEEP_BACKUPS:=10}"
: "${HEALTH_SECONDS:=900}"
: "${QUERY_LOG_SECONDS:=10800}"

STATE_DIR=/var/lib/tadoru-update
TADORU=/usr/bin/tadoru
TADORU_STATE=/var/lib/tadoru
# The seconds since the boot. A Pi has no clock that runs while it is off, and after a boot the time
# service can step the clock forward during the wait, so no wait of this script reads the clock.
up() { cut -d. -f1 /proc/uptime; }
started=$(up)
umask 077
INSTALLED_FILE="$STATE_DIR/installed"
ARCH=arm64

mode=update
case "${1:-}" in
"") ;;
--check) mode=check ;;
--force) mode=force ;;
*) echo "usage: tadoru-update [--check | --force]" >&2; exit 2 ;;
esac

log() { echo "tadoru-update: $*"; }
fail() { echo "tadoru-update: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "run this as root"
for tool in curl jq sha256sum tar flock systemctl runuser; do
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is missing"
done
[ "$(dpkg --print-architecture 2>/dev/null || uname -m)" = arm64 ] ||
	fail "this system is not 64-bit ARM (arm64). Install the 64-bit Raspberry Pi OS"

# One run at a time: the timer and a hand run must not overlap.
mkdir -p "$STATE_DIR"
exec 9>"$STATE_DIR/lock"
flock -n 9 || fail "another run holds $STATE_DIR/lock"

work=$(mktemp -d /var/tmp/tadoru-update.XXXXXX)
trap 'rm -rf "$work"' EXIT
# The releases are public, so no token is needed. Where the token file holds one, such as for a
# private fork, it goes to curl in a file of the private work directory, so it is never in the
# process list, as an argument would be. An empty file adds no header.
: >"$work/auth"
if [ -s "$TOKEN_FILE" ]; then
	printf 'Authorization: Bearer %s\n' "$(cat "$TOKEN_FILE")" >"$work/auth"
fi

# One Accept header for each call. With two, GitHub answers a download with the JSON that describes
# the asset, and not with the file.
github() {
	accept=$1
	shift
	curl --fail --silent --show-error --location --proto '=https' \
		-H @"$work/auth" \
		-H "Accept: $accept" \
		-H "X-GitHub-Api-Version: 2022-11-28" "$@"
}
api() { github application/vnd.github+json "$@"; }
download() { github application/octet-stream "$@"; }

# Step 1. The newest release of the channel. `stable` is the release that GitHub marks as the
# latest, which is never a pre-release. `prerelease` is the newest release of any kind that is not
# a draft: alpha, beta, rc or stable.
case "$CHANNEL" in
stable) release=$(api "https://api.github.com/repos/$REPOSITORY/releases/latest") ||
	fail "no stable release found (GitHub has none marked as the latest yet)" ;;
prerelease) release=$(api "https://api.github.com/repos/$REPOSITORY/releases?per_page=20" |
	jq 'map(select(.draft | not)) | sort_by(.published_at) | last') ;;
dev) fail "the channel dev is gone: set CHANNEL=prerelease in the configuration" ;;
*) fail "CHANNEL must be stable or prerelease, not $CHANNEL" ;;
esac
# A failed request in the pipe of `prerelease` leaves the text empty, because sh has no pipefail.
if [ -z "$release" ] || [ "$release" = null ]; then
	fail "no release found"
fi

# printf and not echo: the echo of dash, the sh of Raspberry Pi OS, turns each `\n` in the text of
# the release notes into a line break, and jq then refuses the JSON.
tag=$(printf '%s\n' "$release" | jq -r .tag_name)
version=${tag#v}
archive="tadoru-$version-linux-$ARCH.tar.gz"
# What this script installed last, or else what the binary says, as "tadoru 0.1.0-alpha.1 (c14bbc4)".
if [ -s "$INSTALLED_FILE" ]; then
	installed=$(cat "$INSTALLED_FILE")
elif [ -x /usr/bin/tadoru ]; then
	installed=$(/usr/bin/tadoru --version | awk '{print $2}')
else
	installed=none
fi

log "installed: $installed, newest of channel $CHANNEL: $version"
if [ "$mode" = check ]; then
	exit 0
fi
if [ "$version" = "$installed" ] && [ "$mode" != force ]; then
	log "nothing to do"
	exit 0
fi
# A version that you went back from, one per line. The next newer release installs as usual.
if grep -qxF "$version" "$STATE_DIR/skip" 2>/dev/null; then
	log "$version is listed in $STATE_DIR/skip, so it is not installed"
	exit 0
fi

asset_url() {
	printf '%s\n' "$release" | jq -r --arg name "$1" '.assets[] | select(.name == $name) | .url'
}
archive_url=$(asset_url "$archive")
sums_url=$(asset_url SHA256SUMS)
if [ -z "$archive_url" ] || [ -z "$sums_url" ]; then
	fail "release $tag has no $archive or no SHA256SUMS"
fi

# Step 2. The asset URL of the API, with the octet-stream type, works for a private fork too.
log "downloading $archive"
download -o "$work/$archive" "$archive_url"
download -o "$work/SHA256SUMS" "$sums_url"
(cd "$work" && grep " $archive\$" SHA256SUMS | sha256sum --check --status) ||
	fail "the SHA-256 of $archive does not match SHA256SUMS. Nothing was installed"
mkdir "$work/release"
tar -xzf "$work/$archive" -C "$work/release"
if [ ! -x "$work/release/tadoru" ] || [ ! -x "$work/release/install.sh" ]; then
	fail "the archive has no tadoru or no install.sh"
fi

# Step 3. The backup. Only on an update of an installed server: a first install has nothing to keep.
if [ -x /usr/bin/tadoru ] && [ -d /var/lib/tadoru ]; then
	[ -r "$PASSPHRASE_FILE" ] || fail "$PASSPHRASE_FILE is missing"
	stamp=$(date -u +%Y%m%dT%H%M%SZ)
	name="tadoru-$installed-$stamp"
	install -d -o tadoru -g tadoru -m 0700 "$BACKUP_DIR"
	log "backing up to $BACKUP_DIR/$name.tar.gz"
	# As the server account, as the manual says, with the server running. The passphrase seals the
	# keys and the secrets. TMPDIR is the backup directory, so the plain staging copies of the
	# databases stay in a directory of mode 0700.
	runuser -u tadoru -- env TMPDIR="$BACKUP_DIR" /usr/bin/tadoru backup \
		--output "$BACKUP_DIR/$name.tar.gz" --passphrase-file "$PASSPHRASE_FILE" ||
		fail "the backup failed. Nothing was installed"
	# The config root, as the files on disk. The archive above can rebuild it, and this copy also
	# holds bootstrap.toml, which no archive carries.
	tar -czf "$BACKUP_DIR/$name.config.tar.gz" -C / etc/tadoru
	# The binary that runs now. An older build is the way back from a newer one, and its release
	# can be gone from GitHub by the time you need it.
	install -m 0700 /usr/bin/tadoru "$BACKUP_DIR/$name.bin"
	chown tadoru:tadoru "$BACKUP_DIR/$name.config.tar.gz" "$BACKUP_DIR/$name.bin"
	chmod 0600 "$BACKUP_DIR/$name.config.tar.gz"
fi

# Step 4. install.sh replaces the binary by a rename, so the running server goes on until the restart.
log "installing $version"
(cd "$work/release" && ./install.sh)
echo "$version" >"$INSTALLED_FILE"

# wait-for-health: begin
# The functions of step 5. tadoru/tests/update_script.rs cuts them out, and runs them with a stub of
# the binary. They read TADORU, TADORU_STATE, STATE_DIR, HEALTH_SECONDS, QUERY_LOG_SECONDS, version
# and started.

# Touch the marker of the restart, so the files that the server sets aside after it can be found.
mark_restart() {
	: >"$STATE_DIR/restarted"
}

# The seconds of a time span of systemd, such as 4h, 30min or 1h 30min, and nothing for infinity.
# A form that it does not read is a failure.
seconds_of() {
	total=0
	rest=$1
	while [ -n "$rest" ]; do
		part=${rest%% *}
		rest=${rest#"$part"}
		rest=${rest# }
		[ -n "$part" ] || continue
		[ "$part" != infinity ] || return 0
		number=${part%%[!0-9]*}
		unit=${part#"$number"}
		[ -n "$number" ] || return 1
		case "$unit" in
		d) total=$((total + number * 86400)) ;;
		h) total=$((total + number * 3600)) ;;
		min) total=$((total + number * 60)) ;;
		s) total=$((total + number)) ;;
		ms | us) ;;
		*) return 1 ;;
		esac
	done
	echo "$total"
}

# Under systemd, the unit stops this script at its TimeoutStartSec. Where that comes before the two
# waits can end, the waits are cut to fit, with a warning.
fit_to_unit() {
	[ -n "${INVOCATION_ID:-}" ] || return 0
	span=$(systemctl show -P TimeoutStartUSec tadoru-update.service 2>/dev/null) || return 0
	if ! limit=$(seconds_of "$span"); then
		log "warning: the timeout of tadoru-update.service reads \"$span\", which this script does not read, so its waits stay as they are"
		return 0
	fi
	[ -n "$limit" ] || return 0
	left=$((limit - ($(up) - started) - 120))
	[ $((HEALTH_SECONDS + QUERY_LOG_SECONDS)) -gt "$left" ] || return 0
	again="Install tadoru-update.service and tadoru-update.timer again, and run systemctl daemon-reload"
	if [ "$left" -ge $((HEALTH_SECONDS + 60)) ]; then
		QUERY_LOG_SECONDS=$((left - HEALTH_SECONDS))
		log "warning: the unit stops this script after $span, so QUERY_LOG_SECONDS is lowered to $QUERY_LOG_SECONDS. $again"
	elif [ "$left" -ge 120 ]; then
		HEALTH_SECONDS=$((left - 60))
		QUERY_LOG_SECONDS=60
		log "warning: the unit stops this script after $span, so HEALTH_SECONDS is lowered to $HEALTH_SECONDS and QUERY_LOG_SECONDS to 60. $again"
	else
		log "warning: the unit stops this script after $span, which leaves no time for the waits, so the unit can stop the script before the server answers. $again"
	fi
}

# Wait until the server answers, and then until its query log is ready. A first start of a new
# build can upgrade the query log for a long time on an SD card, and the health says `opening` while
# it does. Fail on a log that is off, on a server that stops answering, and on either bound. Each
# bound is a deadline in the seconds since the boot, so a slow call of the health counts too.
wait_for_health() {
	silent_until=$(($(up) + HEALTH_SECONDS))
	opening_until=
	while :; do
		if answer=$("$TADORU" health --json 2>/dev/null); then
			now=$(up)
			silent_until=$((now + HEALTH_SECONDS))
			[ -n "$opening_until" ] || opening_until=$((now + QUERY_LOG_SECONDS))
			state=$(printf '%s\n' "$answer" | jq -r '.query_log // empty' 2>/dev/null) || state=
			case "$state" in
			ready)
				log "$("$TADORU" health)"
				return 0
				;;
			off)
				reason=$(printf '%s\n' "$answer" | jq -r '.telemetry.off.reason // "unknown"' 2>/dev/null) || reason=unknown
				problem=$(printf '%s\n' "$answer" | jq -r '.telemetry.off.problem // ""' 2>/dev/null) || problem=
				fail "version $version runs, but its query log is off: $reason${problem:+: $problem}. DNS answers. Read: journalctl -u tadoru -e"
				;;
			esac
			[ "$now" -lt "$opening_until" ] ||
				fail "version $version runs and answers DNS, but it is still upgrading its query log after $QUERY_LOG_SECONDS seconds, which goes on. Read: journalctl -u tadoru -e"
		else
			now=$(up)
			# A server that stopped answering while its query log opened gets no more time than
			# the wait for the log.
			if [ -n "$opening_until" ] && [ "$now" -ge "$opening_until" ]; then
				fail "version $version stopped answering while its query log was upgrading, and the wait of $QUERY_LOG_SECONDS seconds for the log ended. Read: journalctl -u tadoru -e"
			fi
			[ "$now" -lt "$silent_until" ] ||
				fail "version $version does not answer after $HEALTH_SECONDS seconds. Read: journalctl -u tadoru -e"
		fi
		sleep 5
	done
}

# Name each damaged file of the query log that the server set aside since the restart. A rename keeps
# the time of the last write of a file, so `find` reads the time of its change. The name ends in the
# time of the move, or in that and a number.
name_kept() {
	find "$TADORU_STATE/telemetry/set-aside" -maxdepth 1 -name '*.damaged-*' -cnewer "$STATE_DIR/restarted" 2>/dev/null |
		while read -r kept; do
			case "$kept" in
			*Z) ;;
			*Z.*)
				case "${kept##*Z.}" in
				'' | *[!0-9]*) continue ;;
				esac
				;;
			*) continue ;;
			esac
			log "a file of the query log was damaged, and the server set it aside as $kept. The query log page of the manual says what that means"
		done
}
# wait-for-health: end

# Step 5. A first start of a new build can migrate the databases, and on an SD card that can take
# minutes, and the upgrade of a large query log longer. Do not stop the server while it does.
systemctl enable tadoru >/dev/null 2>&1
mark_restart
systemctl restart tadoru
fit_to_unit
log "waiting up to $HEALTH_SECONDS seconds for the server to answer, and up to $QUERY_LOG_SECONDS seconds for its query log"
wait_for_health
name_kept

# Keep the newest KEEP_BACKUPS backups. Each backup is three files with one name.
# The names are the ones this script writes, so `ls` reads them safely, newest first.
# shellcheck disable=SC2012
ls -1t "$BACKUP_DIR"/tadoru-*.bin 2>/dev/null | tail -n +"$((KEEP_BACKUPS + 1))" |
	while read -r old; do
		base=${old%.bin}
		rm -f "$base.bin" "$base.tar.gz" "$base.config.tar.gz"
		log "deleted the old backup $base"
	done

log "done: $version runs"
