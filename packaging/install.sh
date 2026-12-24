#!/bin/sh
#
# The installer for Linux with systemd. It creates the service account, the two roots, and the
# unit. It does not start the service.
#
# A release archive holds this script next to the binary, so in the directory of the unpacked
# archive it needs no argument. From a checkout, name the binary you built:
#
#   sudo ./install.sh
#   sudo ./packaging/install.sh --binary ./target/release/tadoru
#
# It fetches nothing. tadoru-install.sh downloads a release, checks its archive against SHA256SUMS, and
# then runs this file. The one-line install writes tadoru-install.sh to a file and runs the file. It
# never pipes curl into sh: a pipe runs what arrives, with no chance to read it first and no file to
# compare with SHA256SUMS. manual/server/install.md has the line, and the same steps by hand.
#
# Running it twice is safe, and it is not a no-op. It creates the account and the two roots only
# where they are absent, and it keeps an existing root's own owner and mode. It always replaces
# /usr/bin/tadoru and the unit file, which is what makes it the upgrade path as well. A running
# service keeps the old binary until you restart it.

set -eu

# The tools below run as root, so they come from the system directories alone and never from the
# `PATH` of the user who ran sudo.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

BINARY="./tadoru"
CONFIG_ROOT="/etc/tadoru"
STATE_ROOT="/var/lib/tadoru"
UNIT="/etc/systemd/system/tadoru.service"
ACCOUNT="tadoru"
NEXT_STEPS=1
LOGIN_DEFS="/etc/login.defs"

usage() {
	cat <<'EOF'
Usage: install.sh [--binary PATH] [--no-next-steps]

  --binary PATH     The tadoru binary to install. Default: ./tadoru
  --no-next-steps   Leave out the last block, which names the commands to run next
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--binary)
		[ $# -ge 2 ] || {
			echo "install.sh: --binary needs a path" >&2
			exit 2
		}
		BINARY="$2"
		shift 2
		;;
	# For a caller that starts the service itself. tadoru-install.sh looks for the line below in the
	# installer of an archive, because an installer that lacks it refuses the argument.
	--no-next-steps)
		NEXT_STEPS=0
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		echo "install.sh: unknown argument: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

if [ "$(id -u)" -ne 0 ]; then
	echo "install.sh: run this as root. It creates a system account and writes under /etc." >&2
	exit 1
fi

if [ ! -f "$BINARY" ]; then
	echo "install.sh: $BINARY is not there. Build it with \`cargo build --release\`, or pass --binary." >&2
	exit 1
fi

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ ! -f "$script_dir/tadoru.service" ]; then
	echo "install.sh: tadoru.service is not beside this script. Run it from the packaging directory." >&2
	exit 1
fi

# A system account with no home and no login shell. It owns both roots and the server runs as it.
#
# `useradd` is the Debian and Red Hat tool. A distribution with only `adduser`, such as Alpine, needs
# this block changed, and this script does not pretend to cover it.
if ! command -v useradd >/dev/null 2>&1; then
	echo "install.sh: this needs useradd. On a system with only adduser, make the account by hand:" >&2
	echo "  the $ACCOUNT account and the $ACCOUNT group, system, no home, no login shell" >&2
	exit 1
fi

# The first user ID of a login account, from login.defs, and 1000 where the file does not say.
uid_min=1000
if [ -r "$LOGIN_DEFS" ]; then
	while read -r key value _ || [ -n "$key" ]; do
		if [ "$key" = UID_MIN ]; then
			case "$value" in
			'' | *[!0-9]*) ;;
			*) uid_min=$value ;;
			esac
		fi
	done <"$LOGIN_DEFS"
fi

if id "$ACCOUNT" >/dev/null 2>&1; then
	echo "the $ACCOUNT account is already there"
	# The service runs as this account and it owns both roots, so an account that somebody else made
	# must be a system account of its own: not root, not in the group of root, and not the account of
	# a person. The server would run with their rights, or their files would be its files.
	account_uid=$(id -u "$ACCOUNT")
	account_gid=$(id -g "$ACCOUNT")
	if [ "$account_uid" = 0 ] || [ "$account_gid" = 0 ]; then
		echo "install.sh: the $ACCOUNT account has the user ID $account_uid and the primary group ID $account_gid." >&2
		echo "install.sh: the service would run with the rights of root. Remove the account, or rename it, and run this again." >&2
		exit 1
	fi
	if [ "$account_uid" -ge "$uid_min" ]; then
		echo "install.sh: the $ACCOUNT account has the user ID $account_uid, which is $uid_min or more, so it is the account of a person." >&2
		echo "install.sh: the service needs a system account. Remove the account, or rename it, and run this again." >&2
		exit 1
	fi
	# The unit says Group=tadoru, so the service gets the group of that name and the groups of the
	# account, and not the group of the passwd line alone. None of them may be the group of root.
	# An account somebody else made can have no group of the same name, and every `install -g` below
	# then fails with a message about a group rather than about this. Say it here instead.
	if ! group_entry=$(getent group "$ACCOUNT" 2>/dev/null) || [ -z "$group_entry" ]; then
		echo "install.sh: the $ACCOUNT account is there and the $ACCOUNT group is not." >&2
		echo "install.sh: make that group and add the account to it, or remove the account." >&2
		exit 1
	fi
	IFS=: read -r _ _ group_gid _ <<EOF
$group_entry
EOF
	if [ "$group_gid" = 0 ]; then
		echo "install.sh: the $ACCOUNT group has the group ID 0. The service would run with the rights of root. Remove the group, or rename it, and run this again." >&2
		exit 1
	fi
	for member_gid in $(id -G "$ACCOUNT" 2>/dev/null); do
		if [ "$member_gid" = 0 ]; then
			echo "install.sh: the $ACCOUNT account is in the group of root. The service would run with the rights of root. Remove the account from it, and run this again." >&2
			exit 1
		fi
	done
	account_shell=""
	if entry=$(getent passwd "$ACCOUNT" 2>/dev/null); then
		IFS=: read -r _ _ _ _ _ _ account_shell <<EOF
$entry
EOF
	fi
	case "$account_shell" in
	*/nologin | */false) ;;
	*)
		echo "install.sh: warning: the shell of the $ACCOUNT account is '$account_shell', not nologin or false. The account should allow no login." >&2
		;;
	esac
else
	useradd --system --no-create-home --home-dir /nonexistent \
		--shell /usr/sbin/nologin --user-group "$ACCOUNT"
	echo "created the $ACCOUNT system account"
fi

# The unit says Group=tadoru, so the service runs with the group of that name, which is not always
# the primary group of the account. A root is judged by that group.
tadoru_gid=""
if group_entry=$(getent group "$ACCOUNT" 2>/dev/null); then
	IFS=: read -r _ _ tadoru_gid _ <<EOF
$group_entry
EOF
fi

# A root that is there already must be one that only the service account and root can reach: not a
# link that sends the installer elsewhere, owned by the account, and with no write for the
# group and no read or write for others. The mode is read as its last three digits.
check_root() {
	if [ -L "$1" ]; then
		echo "install.sh: $1 is a symbolic link. Replace it with a directory, and run this again." >&2
		exit 1
	fi
	root_stat=$(stat -c '%F|%u|%g|%a' "$1" 2>/dev/null) || root_stat=""
	IFS='|' read -r _ root_uid root_gid root_mode <<EOF
$root_stat
EOF
	case "$root_uid:$root_gid:$root_mode" in
	*[!0-9:]* | :* | *::* | *:)
		echo "install.sh: cannot read the owner and the mode of $1." >&2
		exit 1
		;;
	esac
	if [ "$root_uid" != "$(id -u "$ACCOUNT")" ]; then
		echo "install.sh: $1 belongs to the user ID $root_uid, and not to $ACCOUNT. Run chown $ACCOUNT:$ACCOUNT $1, and run this again." >&2
		exit 1
	fi
	root_mode="000$root_mode"
	root_perm=${root_mode#"${root_mode%???}"}
	root_group=${root_perm#?}
	root_group=${root_group%?}
	root_other=${root_perm#??}
	case "$root_group:$root_other" in
	[2367]:* | *:[2-7])
		echo "install.sh: the mode of $1 lets the group write it, or others read or write it. Run chmod 750 $1, and run this again." >&2
		exit 1
		;;
	esac
	# A group digit that is not 0 gives the group of the directory a right, so that group must be root
	# or the group of that name that the unit gives the service.
	if [ "$root_group" != 0 ] && [ "$root_gid" != 0 ] && [ "$root_gid" != "$tadoru_gid" ]; then
		echo "install.sh: the group ID of $1 is $root_gid, and its mode gives that group a right. Run chgrp $ACCOUNT $1, or chmod 700 $1, and run this again." >&2
		exit 1
	fi
}

# 0750 on both roots, owned by the service account. The server writes the config root as well as
# reading it: it projects the running configuration into it and picks a hand edit up from it.
#
# A directory that is there already keeps its own mode. `install -d` would set 0750 on it, and an
# operator who narrowed a root to 0700 did that on purpose.
for root in "$CONFIG_ROOT" "$STATE_ROOT"; do
	if [ -d "$root" ] || [ -L "$root" ]; then
		check_root "$root"
		echo "$root is already there, and keeps its own owner and mode"
	else
		install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0750 "$root"
		echo "made $root, owned by $ACCOUNT, mode 0750"
	fi
done

# The runtime directory is not made here. The unit's RuntimeDirectory= makes /run/tadoru at a
# start, and RuntimeDirectoryPreserve=yes keeps it from a stop to the next start, so a query log in
# memory survives a restart. A start takes over the socket that a stopped server left, and a reboot
# empties the directory.

# The unit goes first, and `daemon-reload` with it. A stop between the two steps then leaves the new
# unit with the old binary, and the next run with `--upgrade` still sees the older version and
# installs again. The other order leaves the new binary with the old unit, and the next run then
# reports that nothing changed.
install -o root -g root -m 0644 "$script_dir/tadoru.service" "$UNIT"
systemctl daemon-reload
echo "installed $UNIT"

# Beside the target and then renamed onto it, rather than written in place. A running kernel refuses
# a write to the file of a running process with `Text file busy`, so installing over a live service
# fails halfway. A rename swaps the name instead, and the running process keeps the old file until
# it stops.
install -o root -g root -m 0755 "$BINARY" /usr/bin/tadoru.new
mv -f /usr/bin/tadoru.new /usr/bin/tadoru
echo "installed /usr/bin/tadoru"

if [ "$NEXT_STEPS" = 0 ]; then
	exit 0
fi

# A service that runs keeps the old binary until a restart, so then the restart is the next step.
# Any state but inactive, failed or none counts as running, such as activating or reloading.
state=$(systemctl is-active tadoru 2>/dev/null) || :
case "$state" in
'' | inactive | failed) running=0 ;;
*) running=1 ;;
esac
if [ "$running" = 1 ]; then
	# A person who ran this through sudo runs the restart through sudo too.
	as_root=""
	if [ -n "${SUDO_USER:-}" ]; then
		as_root="sudo "
	fi
	cat <<EOF

Installed. The service runs, and it keeps the old binary until a restart:

  ${as_root}systemctl restart tadoru
EOF
	exit 0
fi

cat <<EOF

Installed, and not started. Two commands start it:

  systemctl enable tadoru
  systemctl start tadoru

The first start writes the configuration files into $CONFIG_ROOT and adopts them as revision 1.
It also writes a one-time setup token, because nobody can use the management API yet:

  sudo cat $STATE_ROOT/setup-token

That token creates the first administrator, and it lasts a day. Read it from the file rather than
from the log, because a secret in a log stays in journalctl for as long as the journal is kept.

Out of the box the server answers on 127.0.0.1:5300 and forwards nothing. Name this machine's own
address in $CONFIG_ROOT/node.toml to answer the rest of your network.
EOF
