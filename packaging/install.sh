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
# It fetches nothing. There is no `curl | sh` form and there will not be one. A script piped from a
# URL runs whatever answers that URL at that moment, with no checksum and no chance to read it
# first. manual/server/install.md has the steps that download a release and check it against SHA256SUMS.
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

usage() {
	cat <<'EOF'
Usage: install.sh [--binary PATH]

  --binary PATH   The tadoru binary to install. Default: ./tadoru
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

if id "$ACCOUNT" >/dev/null 2>&1; then
	echo "the $ACCOUNT account is already there"
	# An account somebody else made can have no group of the same name, and every `install -g` below
	# then fails with a message about a group rather than about this. Say it here instead.
	if ! getent group "$ACCOUNT" >/dev/null 2>&1; then
		echo "install.sh: the $ACCOUNT account is there and the $ACCOUNT group is not." >&2
		echo "install.sh: make that group and add the account to it, or remove the account." >&2
		exit 1
	fi
else
	useradd --system --no-create-home --home-dir /nonexistent \
		--shell /usr/sbin/nologin --user-group "$ACCOUNT"
	echo "created the $ACCOUNT system account"
fi

# 0750 on both roots, owned by the service account. The server writes the config root as well as
# reading it: it projects the running configuration into it and picks a hand edit up from it.
#
# A directory that is there already keeps its own mode. `install -d` would set 0750 on it, and an
# operator who narrowed a root to 0700 did that on purpose.
for root in "$CONFIG_ROOT" "$STATE_ROOT"; do
	if [ -d "$root" ]; then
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

# Beside the target and then renamed onto it, rather than written in place. A running kernel refuses
# a write to the file of a running process with `Text file busy`, so installing over a live service
# fails halfway. A rename swaps the name instead, and the running process keeps the old file until
# it stops.
install -o root -g root -m 0755 "$BINARY" /usr/bin/tadoru.new
mv -f /usr/bin/tadoru.new /usr/bin/tadoru
echo "installed /usr/bin/tadoru"

install -o root -g root -m 0644 "$script_dir/tadoru.service" "$UNIT"
systemctl daemon-reload
echo "installed $UNIT"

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
