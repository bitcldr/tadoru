#!/bin/sh
#
# The one-line installer of the server, for Linux with systemd.
#
# Run it from a file, never from a pipe: download it, read it if you want to, then run it.
#
#   sh tadoru-install.sh [--version V] [--start] [--upgrade] [--uninstall] [--from DIR]
#                        [--check-only] [--require-signature]
#
# It checks the machine in a fixed order, and each check runs before anything is fetched and
# needs no root. At this stage it installs nothing, downloads nothing and writes nothing: a run
# that passes every check says so and stops. The arguments are read and kept for the steps that
# follow.
#
# The body is one function that the last line calls. A shell that reads this file from a pipe
# runs nothing until that last line has arrived, so a download that stops part of the way runs
# no part of the script.
#
# The script uses no tool outside the ones that its checks name, so it needs no `cat`, `sed` or
# `awk`. It never changes the resolver of the machine.

set -eu

tadoru_install() {
	prog="tadoru-install"
	binary_dir="/usr/bin"
	config_root="/etc/tadoru"
	state_root="/var/lib/tadoru"
	# The room that the checks ask for, in KiB: 256 MiB of temporary space, 128 MiB for the binary.
	need_tmp_kib=262144
	need_bin_kib=131072

	nl='
'
	version=""
	from=""
	start=0
	upgrade=0
	uninstall=0
	check_only=0
	require_signature=0

	say() {
		printf '%s: %s\n' "$prog" "$*"
	}

	# fail CODE WHAT TODO: two lines on standard error, then the exit.
	fail() {
		printf '%s: %s\n%s: %s\n' "$prog" "$2" "$prog" "$3" >&2
		exit "$1"
	}

	usage() {
		printf '%s\n' \
			'Usage: sh tadoru-install.sh [arguments]' \
			'' \
			'  (none)               Check the machine for the latest release' \
			'  --version V          The version to install, such as 0.2.0 or 0.2.0-dev.42' \
			'  --start              After the install, enable and start the service' \
			'  --upgrade            Replace an install of another version' \
			'  --uninstall          Remove the service and the binary. Keeps the roots and the account' \
			'  --from DIR           Take SHA256SUMS and the archive from DIR. Needs --version' \
			'  --check-only         Make every check, then stop before root' \
			'  --require-signature  Fail where the signature of the archive cannot be checked' \
			'  -h, --help           Print this text'
	}

	# The Debian package that holds a tool, for the message of a missing one.
	package_of() {
		case $1 in
		id | df | stat | install | sha256sum) printf 'coreutils' ;;
		getconf | getent) printf 'libc-bin' ;;
		useradd) printf 'passwd' ;;
		systemctl) printf 'systemd' ;;
		*) printf '%s' "$1" ;;
		esac
	}

	# need_tools WHAT TOOL...: fail with the list of the tools that are not on the path.
	need_tools() {
		need_what=$1
		shift
		missing=""
		for tool in "$@"; do
			command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool ($(package_of "$tool"))"
		done
		if [ -n "$missing" ]; then
			fail 1 "a tool $need_what is missing:$missing." \
				"install the Debian packages in brackets, then run this again. The script installs no package itself."
		fi
	}

	# statp PATH: read the type, the owner and the mode of a path, links followed. It returns 1
	# where the path is not there.
	statp() {
		stat_out=$(stat -L -c '%F|%u|%a' "$1" 2>/dev/null) || return 1
		st_type=${stat_out%%'|'*}
		stat_rest=${stat_out#*'|'}
		st_uid=${stat_rest%%'|'*}
		st_mode=${stat_rest#*'|'}
		case $st_uid in '' | *[!0-9]*) fail 1 "stat gave an owner that is not a number for $1: $stat_out" "this script cannot read it. Check that stat is the one of GNU coreutils." ;; esac
		case $st_mode in '' | *[!0-7]*) fail 1 "stat gave a mode that is not octal for $1: $stat_out" "this script cannot read it. Check that stat is the one of GNU coreutils." ;; esac
	}

	# group_or_other_writes MODE: true where the group or others can write.
	group_or_other_writes() {
		[ $((0$1 & 18)) -ne 0 ]
	}

	# owner_ok PATH: refuse a directory that root does not own or that its group or others can write.
	owner_ok() {
		statp "$1" || return 0
		if [ "$st_uid" != 0 ] || group_or_other_writes "$st_mode"; then
			fail 1 "the directory $1 belongs to uid $st_uid and has mode $st_mode." \
				"whoever can write there can replace a program that root runs, or a root. Give it to root with mode 755, then run this again."
		fi
	}

	# walk_owners DIR: owner_ok of / and of each directory down to DIR, as far as each exists.
	walk_owners() {
		owner_ok /
		walk_path=""
		walk_rest=${1#/}
		while [ -n "$walk_rest" ]; do
			walk_comp=${walk_rest%%/*}
			case $walk_rest in
			*/*) walk_rest=${walk_rest#*/} ;;
			*) walk_rest="" ;;
			esac
			walk_path="$walk_path/$walk_comp"
			owner_ok "$walk_path"
		done
	}

	# free_kib DIR: the free KiB of the file system that holds DIR, measured at the nearest parent
	# that exists. The answer is in free_out.
	free_kib() {
		free_dir=$1
		while [ ! -d "$free_dir" ] && [ "$free_dir" != / ]; do
			case $free_dir in
			*/*) free_dir=${free_dir%/*} ;;
			*) free_dir=. ;;
			esac
			[ -n "$free_dir" ] || free_dir=/
		done
		df_text=$(df -Pk "$free_dir" 2>/dev/null) ||
			fail 1 "df failed for $free_dir." "free some room or check the mount, then run this again."
		df_line=${df_text#*"$nl"}
		df_line=${df_line%%"$nl"*}
		read -r _df_fs _df_blocks _df_used free_out _df_rest <<-EOF
			$df_line
		EOF
		case $free_out in '' | *[!0-9]*) fail 1 "df gave a free size that is not a number for $free_dir: $df_line" "this script cannot read it. Check that df is the one of GNU coreutils." ;; esac
	}

	# need_room DIR KIB WHAT HINT: refuse where the file system of DIR has less than KIB free.
	need_room() {
		free_kib "$1"
		if [ "$free_out" -lt "$2" ]; then
			fail 1 "$3 $1 has $((free_out / 1024)) MiB free, and the install needs $(($2 / 1024)) MiB." \
				"$4"
		fi
	}

	# The arguments.
	while [ $# -gt 0 ]; do
		case $1 in
		--version | --from)
			if [ $# -lt 2 ] || [ -z "$2" ]; then
				fail 2 "$1 needs a value." "run with --help to see the arguments."
			fi
			if [ "$1" = --version ]; then version=$2; else from=$2; fi
			shift 2
			;;
		--start)
			start=1
			shift
			;;
		--upgrade)
			upgrade=1
			shift
			;;
		--uninstall)
			uninstall=1
			shift
			;;
		--check-only)
			check_only=1
			shift
			;;
		--require-signature)
			require_signature=1
			shift
			;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			fail 2 "unknown argument: $1" "run with --help to see the arguments."
			;;
		esac
	done
	[ -z "$from" ] || [ -n "$version" ] ||
		fail 2 "--from needs --version." "name the version of the files in the directory, such as --version 0.2.0."
	# The later steps read these.
	: "$start" "$upgrade" "$uninstall" "$check_only" "$require_signature"

	# Check 1: the operating system.
	command -v uname >/dev/null 2>&1 ||
		fail 1 "uname is not installed, so this script cannot tell the system." "install the Debian package coreutils."
	os=$(uname -s 2>/dev/null) || fail 1 "uname -s failed." "this script cannot tell the system."
	case $os in
	Linux) ;;
	Darwin) fail 1 "this system is macOS, and this script installs on Linux with systemd only for now." "build the server from a checkout." ;;
	*) fail 1 "this system is $os, and this script installs on Linux with systemd only." "build the server from a checkout." ;;
	esac
	say "system: $os"

	# Check 2: the tools of the checks, before the checks that use them.
	need_tools "that the checks use" id df getconf getent stat

	# The directory of this script. A file there that another user can write is a risk, so say it.
	# This is a warning, because the script cannot know who wrote the file before it ran.
	case $0 in
	*/*) script_dir=${0%/*} ;;
	*) script_dir=. ;;
	esac
	[ -n "$script_dir" ] || script_dir=/
	script_dir=$(CDPATH='' cd -- "$script_dir" 2>/dev/null && pwd) || script_dir=""
	if [ -n "$script_dir" ] && statp "$script_dir" && group_or_other_writes "$st_mode"; then
		printf '%s: warning: the directory %s of this script has mode %s, so its group or others can write it.\n' "$prog" "$script_dir" "$st_mode" >&2
		printf '%s: warning: another user can replace this file between the download and the run. Run it from your home directory or a new directory.\n' "$prog" >&2
	fi

	# Check 3: the architecture. `uname -m` alone is not the answer: a 32-bit system can run on a
	# 64-bit kernel.
	machine=$(uname -m 2>/dev/null) || fail 1 "uname -m failed." "this script cannot tell the machine."
	case $machine in
	x86_64) arch=amd64 ;;
	aarch64) arch=arm64 ;;
	*) fail 1 "this machine is $machine, and the release is for x86_64 and aarch64 only." "the 64-bit Raspberry Pi OS runs the server. Or build the server from a checkout." ;;
	esac
	long_bit=$(getconf LONG_BIT 2>/dev/null) || fail 1 "getconf LONG_BIT failed." "this script cannot tell the word size of the system."
	if [ "$long_bit" != 64 ]; then
		fail 1 "this system runs ${long_bit}-bit programs (getconf LONG_BIT is $long_bit), and the release is 64-bit only." \
			"install the 64-bit Raspberry Pi OS, or build the server from a checkout."
	fi
	say "architecture: $machine (linux-$arch)"

	# Check 4: the C library. The release binary needs glibc 2.31 or later.
	libc=$(getconf GNU_LIBC_VERSION 2>/dev/null) ||
		fail 1 "getconf has no GNU_LIBC_VERSION, so this system does not run glibc. musl, as Alpine Linux has, does not run the release." \
			"use the Debian or Ubuntu container image of the release, or build the server from a checkout."
	case $libc in
	"glibc "*) libc_version=${libc#glibc } ;;
	*) fail 1 "the C library of this system is \"$libc\", and the release needs glibc 2.31 or later." "use a Debian or Ubuntu image, or build the server from a checkout." ;;
	esac
	case $libc_version in
	*.*) ;;
	*) fail 1 "the version of glibc is \"$libc_version\", which this script cannot read." "use a Debian or Ubuntu image, or build the server from a checkout." ;;
	esac
	libc_major=${libc_version%%.*}
	libc_rest=${libc_version#*.}
	libc_minor=${libc_rest%%.*}
	case $libc_major.$libc_minor in
	*[!0-9.]* | .* | *.) fail 1 "the version of glibc is \"$libc_version\", which this script cannot read." "use a Debian or Ubuntu image, or build the server from a checkout." ;;
	esac
	if [ "$libc_major" -lt 2 ] || { [ "$libc_major" -eq 2 ] && [ "$libc_minor" -lt 31 ]; }; then
		fail 1 "this system has glibc $libc_version, and the release needs glibc 2.31 or later." "use a newer system, such as Debian 11 or later, or build the server from a checkout."
	fi
	say "C library: glibc $libc_version"

	# Check 5: systemd as the init system. It runs as PID 1 exactly where this directory exists.
	if ! statp /run/systemd/system || [ "$st_type" != directory ]; then
		fail 1 "systemd does not run as the init system here: /run/systemd/system is not a directory." \
			"a container usually has none. Use the container image, or the unit of the manual, or build the server from a checkout."
	fi
	say "init system: systemd"

	# Check 6: the tools of the fetch and of the install.
	if [ -n "$from" ]; then
		need_tools "of the fetch and the install" tar gzip sha256sum install useradd systemctl
	else
		need_tools "of the fetch and the install" curl tar gzip sha256sum install useradd systemctl
	fi
	say "tools: present"

	# Check 7: root. As root the script uses no sudo. As another user it needs sudo, and it does
	# not call it here, so a refusal comes before any prompt for a password.
	uid=$(id -u 2>/dev/null) || fail 1 "id -u failed." "this script cannot tell who runs it."
	case $uid in '' | *[!0-9]*) fail 1 "id -u gave \"$uid\", which is not a number." "this script cannot tell who runs it." ;; esac
	if [ "$uid" = 0 ]; then
		say "user: root, so no sudo"
	else
		command -v sudo >/dev/null 2>&1 ||
			fail 1 "this script runs as uid $uid, and sudo is not installed." "run it as root, or install the Debian package sudo."
		say "user: uid $uid, with sudo"
	fi

	# Check 8: the room, in the temporary directory and in the file system of the binary.
	tmp_dir=${TMPDIR:-/tmp}
	need_room "$tmp_dir" "$need_tmp_kib" "the temporary directory" \
		"free some room there, or set TMPDIR to a directory with more room, then run this again."
	need_room "$binary_dir" "$need_bin_kib" "the directory of the binary" \
		"free some room on that file system, then run this again."
	say "disk: enough room"

	# Check 9: the owners of the paths. Each directory from / down to the directory of the binary,
	# and down to the parent of each root, belongs to root and is not writable by its group or by others.
	walk_owners "$binary_dir"
	walk_owners "${config_root%/*}"
	walk_owners "${state_root%/*}"
	say "paths: owned by root"

	say "every check passed. This version of the script installs nothing and downloads nothing yet."
}

tadoru_install "$@"
