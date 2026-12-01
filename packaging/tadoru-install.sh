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
# needs no root. The last check reads what is installed already. Then it fetches the release as
# the user who runs it, into a temporary directory that it deletes on every way out, and checks
# it: SHA256SUMS first, the archive against its one line there, the files of the archive, and the
# version line of the binary. Only then does it ask for root, once, to run the installer that the
# archive holds. It does not start the service.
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
	# The owner and the repository of the releases. No argument and no variable of the
	# environment changes them.
	repository="bitcldr/tadoru"
	releases="https://github.com/$repository/releases"
	binary_dir="/usr/bin"
	unit_file="/etc/systemd/system/tadoru.service"
	unit_name="tadoru"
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
	# The exit code of the first refusal that --check-only lets the run go past, or 0.
	first_failure=0
	# The temporary directory, once it is made. The trap of EXIT deletes it.
	work=""

	say() {
		printf '%s: %s\n' "$prog" "$*"
	}

	# fail CODE WHAT TODO: two lines on standard error, then the exit. Where --check-only went past
	# a refusal before, the exit is the code of that first one.
	fail() {
		printf '%s: %s\n%s: %s\n' "$prog" "$2" "$prog" "$3" >&2
		if [ "$first_failure" != 0 ]; then exit "$first_failure"; fi
		exit "$1"
	}

	# soft_fail CODE WHAT TODO: with --check-only, the two lines of fail, and the run goes on to
	# the fetch with CODE kept for the exit. Without it, fail.
	soft_fail() {
		if [ "$check_only" = 1 ]; then
			printf '%s: %s\n%s: %s\n' "$prog" "$2" "$prog" "$3" >&2
			[ "$first_failure" != 0 ] || first_failure=$1
		else
			fail "$@"
		fi
	}

	# shown TEXT: TEXT in shown_text, or a placeholder where it holds a byte that is not printable, so a
	# text from the network or from the archive cannot move the terminal.
	shown() {
		case $1 in
		*[![:print:]]*) shown_text="(a text with characters that this script does not print)" ;;
		*) shown_text=$1 ;;
		esac
	}

	# say_command TEXT: one command of the last block, indented, with sudo in front of it where
	# the script does not run as root. It prints the command and runs nothing.
	say_command() {
		if [ "$uid" = 0 ]; then
			printf '  %s\n' "$1"
		else
			printf '  sudo %s\n' "$1"
		fi
	}

	usage() {
		printf '%s\n' \
			'Usage: sh tadoru-install.sh [arguments]' \
			'' \
			'  (none)               Install the latest release. Does not start the service' \
			'  --version V          The version to install, such as 0.2.0 or 0.2.0-dev.42' \
			'  --start              After the install, enable and start the service. Not in this version yet' \
			'  --upgrade            Replace an install of an older version, after a backup' \
			'  --uninstall          Remove the service and the binary. Keeps the roots and the account. Not in this version yet' \
			'  --from DIR           Take SHA256SUMS and the archive from DIR. Needs --version' \
			'  --check-only         Make every check, then stop before root' \
			'  --require-signature  Fail where the signature of the archive cannot be checked' \
			'  -h, --help           Print this text'
	}

	# is_number TEXT: `0`, or a digit from 1 to 9 and then digits, at most 19 digits in all.
	is_number() {
		case $1 in
		'' | *[!0123456789]*) return 1 ;;
		0) return 0 ;;
		0*) return 1 ;;
		esac
		[ ${#1} -le 19 ]
	}

	# is_version TEXT: the grammar of a release version, without its `v`. MAJOR.MINOR.PATCH, then
	# an optional `-` and a pre-release part of at most 48 bytes, whose identifiers split on `.`.
	# The tag, `v` and the version, is ASCII and at most 64 bytes, and holds no `+`. The bytes are
	# named one by one, so no locale changes what a range means.
	is_version() {
		case $1 in
		'' | *[!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-]*) return 1 ;;
		esac
		[ ${#1} -le 63 ] || return 1
		# No number holds a `-`, so the first one starts the pre-release part.
		v_numbers=${1%%-*}
		v_major=${v_numbers%%.*}
		v_rest=${v_numbers#*.}
		[ "$v_rest" != "$v_numbers" ] || return 1
		v_minor=${v_rest%%.*}
		v_patch=${v_rest#*.}
		[ "$v_patch" != "$v_rest" ] || return 1
		# A fourth number leaves a `.` in the patch, which is not a number.
		is_number "$v_major" || return 1
		is_number "$v_minor" || return 1
		is_number "$v_patch" || return 1
		case $1 in
		*-*) v_pre=${1#*-} ;;
		*) return 0 ;;
		esac
		[ ${#v_pre} -le 48 ] || return 1
		v_rest=$v_pre
		while :; do
			v_id=${v_rest%%.*}
			[ -n "$v_id" ] || return 1
			case $v_id in
			*[!0123456789]*) ;;
			*) is_number "$v_id" || return 1 ;;
			esac
			case $v_rest in
			*.*) v_rest=${v_rest#*.} ;;
			*) return 0 ;;
			esac
		done
	}

	# text_order A B: order is lt, eq or gt, as A compares with B in the order of ASCII. Both
	# hold only the bytes of the grammar, so a table of those bytes in their ASCII order ranks
	# them, with no tool and no locale. Where one text starts the other, the shorter comes first.
	text_order() {
		to_ranks='-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
		to_a=$1
		to_b=$2
		while :; do
			if [ -z "$to_a" ]; then
				if [ -z "$to_b" ]; then order=eq; else order=lt; fi
				return 0
			fi
			if [ -z "$to_b" ]; then
				order=gt
				return 0
			fi
			to_char_a=${to_a%"${to_a#?}"}
			to_char_b=${to_b%"${to_b#?}"}
			if [ "$to_char_a" != "$to_char_b" ]; then
				to_rank_a=${to_ranks%%"$to_char_a"*}
				to_rank_b=${to_ranks%%"$to_char_b"*}
				if [ ${#to_rank_a} -lt ${#to_rank_b} ]; then order=lt; else order=gt; fi
				return 0
			fi
			to_a=${to_a#?}
			to_b=${to_b#?}
		done
	}

	# number_order A B: two numbers of the grammar. A number can have 19 digits, past the
	# integers of some shells, and none has a leading zero, so the longer is the larger, and two
	# of one length compare as text.
	number_order() {
		if [ ${#1} -lt ${#2} ]; then
			order=lt
		elif [ ${#1} -gt ${#2} ]; then
			order=gt
		else
			text_order "$1" "$2"
		fi
	}

	# identifier_order A B: two identifiers of a pre-release part. Two numbers compare as
	# numbers, two words as text, and a number comes before a word.
	identifier_order() {
		case $1 in
		*[!0123456789]*) io_word_a=1 ;;
		*) io_word_a=0 ;;
		esac
		case $2 in
		*[!0123456789]*) io_word_b=1 ;;
		*) io_word_b=0 ;;
		esac
		case $io_word_a$io_word_b in
		00) number_order "$1" "$2" ;;
		01) order=lt ;;
		10) order=gt ;;
		*) text_order "$1" "$2" ;;
		esac
	}

	# version_order A B: order is lt, eq or gt, as version A compares with version B by section
	# 11 of Semantic Versioning 2.0.0. Both passed is_version. MAJOR, MINOR and PATCH compare as
	# numbers. A version with a pre-release part comes before the same one without. Two
	# pre-release parts compare identifier by identifier, and where one list starts the other,
	# the shorter comes first. A tag holds no build metadata, so equal is the same version.
	version_order() {
		vo_a=${1%%-*}.
		vo_b=${2%%-*}.
		while [ -n "$vo_a" ]; do
			number_order "${vo_a%%.*}" "${vo_b%%.*}"
			[ "$order" = eq ] || return 0
			vo_a=${vo_a#*.}
			vo_b=${vo_b#*.}
		done
		case $1 in
		*-*) vo_a=${1#*-}. ;;
		*) vo_a="" ;;
		esac
		case $2 in
		*-*) vo_b=${2#*-}. ;;
		*) vo_b="" ;;
		esac
		if [ -z "$vo_a" ] || [ -z "$vo_b" ]; then
			if [ -n "$vo_a" ]; then
				order=lt
			elif [ -n "$vo_b" ]; then
				order=gt
			else
				order=eq
			fi
			return 0
		fi
		while :; do
			if [ -z "$vo_a" ]; then
				if [ -z "$vo_b" ]; then order=eq; else order=lt; fi
				return 0
			fi
			if [ -z "$vo_b" ]; then
				order=gt
				return 0
			fi
			identifier_order "${vo_a%%.*}" "${vo_b%%.*}"
			[ "$order" = eq ] || return 0
			vo_a=${vo_a#*.}
			vo_b=${vo_b#*.}
		done
	}

	# dev_run V: the run number in dev_run_out where the pre-release part of V is `dev.N` or ends
	# in `.dev.N`, as a build of main names it, or nothing.
	dev_run() {
		dev_run_out=""
		case $1 in
		*-*) dr_pre=${1#*-} ;;
		*) return 0 ;;
		esac
		dr_last=${dr_pre##*.}
		case $dr_last in
		'' | *[!0123456789]*) return 0 ;;
		esac
		case $dr_pre in
		"dev.$dr_last" | *".dev.$dr_last") dev_run_out=$dr_last ;;
		esac
	}

	# The Debian package that holds a tool, for the message of a missing one.
	package_of() {
		case $1 in
		id | df | stat | env | timeout | install | sha256sum | mktemp | rm) printf 'coreutils' ;;
		getconf | getent) printf 'libc-bin' ;;
		useradd) printf 'passwd' ;;
		systemctl) printf 'systemd' ;;
		*) printf '%s' "$1" ;;
		esac
	}

	# need_tools HOW WHAT TOOL...: call HOW, fail or soft_fail, with the list of the tools that are
	# not on the path. need_ok is 1 where none is missing.
	need_tools() {
		need_how=$1
		need_what=$2
		shift 2
		missing=""
		for tool in "$@"; do
			command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool ($(package_of "$tool"))"
		done
		need_ok=1
		if [ -n "$missing" ]; then
			need_ok=0
			"$need_how" 1 "a tool $need_what is missing:$missing." \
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

	# fetch ARG...: every request of the script goes through here, over HTTPS alone with TLS 1.2
	# or later, on a redirect too. `-q` comes first, so curl reads no ~/.curlrc, and no file of
	# the user changes these flags. A proxy comes from `https_proxy`. The errors go to a file of
	# the temporary directory, so that a failure prints two lines alone.
	fetch() {
		curl -q --proto '=https' --tlsv1.2 -fsSL --retry 3 --max-time 600 "$@" 2>"$work/fetch.err"
	}

	# fetch_failed URL [TODO]: the refusal of a download that failed, with the last line of its
	# errors. TODO is the second line, and a default says what to check.
	fetch_failed() {
		fetch_said=""
		fetch_line=""
		while IFS= read -r fetch_line || [ -n "$fetch_line" ]; do
			[ -z "$fetch_line" ] || fetch_said=$fetch_line
			fetch_line=""
		done <"$work/fetch.err"
		shown "${fetch_said:-no error text}"
		fail 3 "the download of $1 failed: $shown_text" \
			"${2:-check the network, and that the release exists, then run this again.} This script reads no ~/.curlrc: give a proxy as https_proxy=... sh tadoru-install.sh."
	}

	# sums_refused WHAT: the refusal of a SHA256SUMS that this script does not trust.
	sums_refused() {
		fail 4 "$1" "the list is damaged or was changed. Nothing was installed. Run the line again."
	}

	# archive_refused WHAT: the refusal of an archive that does not have the form of a release.
	archive_refused() {
		fail 4 "$1" "the archive is not a build of this release. Nothing was installed. Run the line again."
	}

	# install_step: the installer of the archive, as root, with the binary of the archive. This
	# is the first command of the script that runs as root, and it comes after every check of the
	# fetch. `sh` runs the installer, so it needs no right to run from the temporary directory,
	# and the installer copies the binary without running it.
	install_step() {
		if [ "$uid" = 0 ]; then
			sh "$unpack/install.sh" --binary "$unpack/tadoru"
		else
			sudo sh "$unpack/install.sh" --binary "$unpack/tadoru"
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
	# A version becomes a URL and a file name, so it passes the grammar before either.
	if [ -n "$version" ] && ! is_version "$version"; then
		shown "$version"
		fail 2 "--version $shown_text is not a version of a release." \
			"give MAJOR.MINOR.PATCH and an optional pre-release part, such as 0.2.0 or 0.2.0-dev.42, with no v."
	fi
	[ -z "$from" ] || [ -n "$version" ] ||
		fail 2 "--from needs --version." "name the version of the files in the directory, such as --version 0.2.0."
	[ -z "$from" ] || [ -d "$from" ] ||
		fail 2 "--from $from is not a directory." "name the directory that holds SHA256SUMS and the archive."
	# An absolute path, so that tar never reads a name with a `:` as the archive of another host.
	if [ -n "$from" ]; then
		from=$(CDPATH='' cd -- "$from" 2>/dev/null && pwd) ||
			fail 2 "--from names a directory that this script cannot enter." "name a directory that you can read."
	fi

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
	need_tools fail "that the checks use" id df getconf getent stat env timeout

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
	# The fetch does not need it, so --check-only goes on past its refusal.
	if ! statp /run/systemd/system || [ "$st_type" != directory ]; then
		soft_fail 1 "systemd does not run as the init system here: /run/systemd/system is not a directory." \
			"a container usually has none. Use the container image, or the unit of the manual, or build the server from a checkout."
	else
		say "init system: systemd"
	fi

	# Check 6: the tools of the fetch, which every run needs, and the tools of the install, which
	# --check-only goes on without.
	if [ -n "$from" ]; then
		need_tools fail "of the fetch" tar gzip sha256sum mktemp rm
	else
		need_tools fail "of the fetch" curl tar gzip sha256sum mktemp rm
	fi
	need_tools soft_fail "of the install" install useradd systemctl
	[ "$need_ok" = 0 ] || say "tools: present"

	# Check 7: root. As root the script uses no sudo. As another user it needs sudo, and it does
	# not call it here, so a refusal comes before any prompt for a password.
	uid=$(id -u 2>/dev/null) || fail 1 "id -u failed." "this script cannot tell who runs it."
	case $uid in '' | *[!0-9]*) fail 1 "id -u gave \"$uid\", which is not a number." "this script cannot tell who runs it." ;; esac
	if [ "$uid" = 0 ]; then
		say "user: root, so no sudo"
	elif command -v sudo >/dev/null 2>&1; then
		say "user: uid $uid, with sudo"
	else
		soft_fail 1 "this script runs as uid $uid, and sudo is not installed." "run it as root, or install the Debian package sudo."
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

	# The removal downloads nothing.
	if [ "$uninstall" = 1 ]; then
		[ "$first_failure" != 0 ] || say "every check passed. This version of the script removes nothing yet."
		exit "$first_failure"
	fi

	# Check 10: what is installed already, read before anything is downloaded. A binary that a
	# package owns, or that is not a build of this project, is refused here. The comparison of
	# the versions waits for the version of the release, after the redirect below.
	installed=""
	have_binary=0
	have_unit=0
	service_active=""
	service_enabled=""
	existing_ok=1
	# The binary, or the target of a link to it, is a regular file of root that only root can
	# write. Another could have been replaced by its owner, and it is not run here.
	if statp "$binary_dir/tadoru"; then
		have_binary=1
		if [ "$st_type" != "regular file" ] || [ "$st_uid" != 0 ] || group_or_other_writes "$st_mode"; then
			shown "$st_type"
			existing_ok=0
			soft_fail 1 "$binary_dir/tadoru is a $shown_text that belongs to uid $st_uid and has mode $st_mode." \
				"a program that root runs belongs to root, and only root can write it. Give it to root with mode 755, or move it away, then run this again."
		fi
	fi
	statp "$unit_file" && have_unit=1
	if [ "$have_binary" = 1 ] && [ "$existing_ok" = 1 ] && command -v dpkg-query >/dev/null 2>&1 &&
		owner_said=$(dpkg-query -S "$binary_dir/tadoru" 2>/dev/null); then
		shown "${owner_said%%:*}"
		existing_ok=0
		soft_fail 1 "$binary_dir/tadoru belongs to the package $shown_text." \
			"this script never replaces a file of a package. Remove the package first, or keep it and do not run this script."
	fi
	if [ "$have_binary" = 1 ] && [ "$existing_ok" = 1 ]; then
		# An empty environment, so no variable of the user changes what the binary prints. The
		# binary runs as the user, with no input, its standard error closed, and 30 seconds to
		# answer.
		set +e
		installed_said=$(exec 2>/dev/null; timeout 30 env -i "$binary_dir/tadoru" --version </dev/null)
		installed_ran=$?
		set -e
		if [ "$installed_ran" = 124 ]; then
			existing_ok=0
			installed_said=""
			soft_fail 1 "$binary_dir/tadoru did not answer --version in 30 seconds." \
				"it is not a build of this project, or it is broken. Move it away, then run this again."
		fi
		installed_rest=${installed_said#tadoru }
		case $installed_rest in
		*" ("*")")
			installed_build=${installed_rest##*" ("}
			installed_build=${installed_build%")"}
			installed_rest=${installed_rest%" ("*}
			# The commit of a build: 7 to 40 lower-case hex digits.
			case $installed_build in
			'' | *[!0123456789abcdef]*) installed_rest="" ;;
			esac
			if [ ${#installed_build} -lt 7 ] || [ ${#installed_build} -gt 40 ]; then
				installed_rest=""
			fi
			;;
		esac
		if [ "$existing_ok" = 0 ]; then
			:
		elif [ "$installed_ran" = 0 ] && [ "$installed_said" != "$installed_rest" ] &&
			is_version "$installed_rest"; then
			installed=$installed_rest
		else
			shown "$installed_said"
			existing_ok=0
			soft_fail 1 "$binary_dir/tadoru prints \"$shown_text\" and exits $installed_ran for --version, and a build of this project prints tadoru and its version." \
				"it is not a build of this project, or it is broken. Move it away, then run this again."
		fi
	fi
	# The state of the service, as words of systemctl, such as active and enabled. The last
	# block of the install reads it.
	if [ "$have_unit" = 1 ] && command -v systemctl >/dev/null 2>&1; then
		service_active=$(systemctl is-active "$unit_name" 2>/dev/null) || :
		service_enabled=$(systemctl is-enabled "$unit_name" 2>/dev/null) || :
		case $service_active in *[!a-z-]*) service_active="" ;; esac
		case $service_enabled in *[!a-z-]*) service_enabled="" ;; esac
	fi
	if [ "$existing_ok" = 1 ]; then
		if [ -n "$installed" ] && [ "$have_unit" = 1 ]; then
			say "existing install: tadoru $installed and its unit, ${service_active:-state unknown} and ${service_enabled:-state unknown}"
		elif [ -n "$installed" ]; then
			say "existing install: tadoru $installed, and no unit $unit_file. The install puts the unit in place"
		elif [ "$have_unit" = 1 ]; then
			say "existing install: the unit $unit_file, and no binary $binary_dir/tadoru. The install puts the binary in place"
		else
			say "existing install: none"
		fi
	fi

	# The fetch runs as the user, in a directory of its own that every way out deletes. A signal
	# exits through the trap of EXIT too, with the code of the signal.
	trap 'if [ -n "$work" ]; then rm -rf -- "$work"; fi' EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 141' PIPE
	trap 'exit 143' TERM
	work=$(mktemp -d "$tmp_dir/tadoru-install.XXXXXXXX" 2>/dev/null) ||
		fail 1 "the temporary directory $tmp_dir takes no new directory." \
			"set TMPDIR to a directory that you can write, then run this again."
	# An absolute path, for the same reason as --from: a relative TMPDIR can hold a `:`.
	work_path=$(CDPATH='' cd -- "$work" 2>/dev/null && pwd) ||
		fail 1 "the temporary directory $work cannot be entered." "set TMPDIR to a directory that you can write, then run this again."
	work=$work_path

	# Fetch 1: the version. Without --version, the redirect of the latest release names it.
	if [ -n "$version" ]; then
		say "version: $version"
	else
		latest=$(fetch -I -o /dev/null -w '%{url_effective}' "$releases/latest") ||
			fetch_failed "$releases/latest" \
				"no release may be marked latest yet, or the repository is not public: pass --version V, or --from DIR with the files of a release."
		case $latest in
		"$releases/tag/v"*) version=${latest#"$releases/tag/v"} ;;
		esac
		if [ -z "$version" ] || ! is_version "$version"; then
			shown "$latest"
			fail 3 "no release of $repository is marked latest: its latest release leads to $shown_text." \
				"pass the version to install, such as --version 0.2.0-dev.42."
		fi
		say "version: $version, the latest release"
	fi
	tag="v$version"

	# The existing install against the version of this run, before anything is downloaded. The
	# same version with its unit changes nothing. An older one gives way only to --upgrade, after
	# a backup. A newer one never gives way: an older build does not open the files of a newer one.
	if [ -n "$installed" ]; then
		version_order "$installed" "$version"
		case $order in
		eq)
			if [ "$have_unit" = 1 ] && [ "$check_only" = 0 ]; then
				say "tadoru $version is installed. Nothing changed."
				if [ "$start" = 1 ]; then
					say "--start was not used: this version of the script does not start the service yet."
				fi
				exit 0
			fi
			;;
		lt)
			if [ "$upgrade" = 1 ]; then
				say "upgrade: tadoru $installed to $version"
			else
				soft_fail 1 "tadoru $installed is installed, and $version replaces it only with --upgrade." \
					"take a backup first, as the upgrade steps of the manual say: sudo -u tadoru tadoru backup --output DIR/before.tar.gz --passphrase-file DIR/passphrase, in a directory that only the tadoru account reads. Then run this again with --upgrade."
			fi
			;;
		gt)
			# A build of main is named by the order of versions and not by its run, so a newer
			# build can sort below an older one. Say so where both name their run.
			dev_run "$installed"
			installed_run=$dev_run_out
			dev_run "$version"
			if [ -n "$installed_run" ] && [ -n "$dev_run_out" ] &&
				number_order "$dev_run_out" "$installed_run" && [ "$order" = gt ]; then
				soft_fail 1 "tadoru $installed is installed, and $version comes before it in the order of versions, though its run number $dev_run_out is higher than $installed_run." \
					"a dev release can sort below an older one, and the script never goes back. To test it, run sh tadoru-install.sh --uninstall, which keeps the roots, then sh tadoru-install.sh --version $version."
			else
				soft_fail 1 "tadoru $installed is installed, and it is newer than $version." \
					"an older build does not open the files of a newer one, so the script never goes back, also with --upgrade. Install $installed or a newer version."
			fi
			;;
		esac
	fi

	# Fetch 2 and 3: the name of the archive of this machine, and SHA256SUMS first.
	archive="tadoru-$version-linux-$arch.tar.gz"
	if [ -n "$from" ]; then
		sums_file="$from/SHA256SUMS"
		archive_file="$from/$archive"
		[ -f "$sums_file" ] ||
			fail 3 "the directory $from has no file SHA256SUMS." "download SHA256SUMS of the release $tag into it, then run this again."
	else
		sums_file="$work/SHA256SUMS"
		archive_file="$work/$archive"
		fetch -o "$sums_file" "$releases/download/$tag/SHA256SUMS" ||
			fetch_failed "$releases/download/$tag/SHA256SUMS"
	fi

	# Each line is 64 lower-case hex digits, two spaces and a name with no control character. A
	# line of another form refuses the whole list, and exactly one line must name the archive.
	sum=""
	sum_count=0
	line_no=0
	line=""
	while IFS= read -r line || [ -n "$line" ]; do
		line_no=$((line_no + 1))
		sum_name=""
		sum_hash=${line%%' '*}
		sum_rest=${line#"$sum_hash"}
		case $sum_hash in
		*[!0123456789abcdef]*) sum_hash="" ;;
		esac
		case $sum_rest in
		'  '?*) sum_name=${sum_rest#'  '} ;;
		*) sum_hash="" ;;
		esac
		case $sum_name in
		*[[:cntrl:]]*) sum_hash="" ;;
		esac
		[ ${#sum_hash} = 64 ] ||
			sums_refused "line $line_no of SHA256SUMS is not 64 lower-case hex digits, two spaces and a name."
		if [ "$sum_name" = "$archive" ]; then
			sum=$sum_hash
			sum_count=$((sum_count + 1))
		fi
		line=""
	done <"$sums_file"
	case $sum_count in
	0) fail 1 "this release has no build for linux-$arch: SHA256SUMS of $tag names no $archive." \
		"install a release that has a build for this machine, with --version." ;;
	1) ;;
	*) sums_refused "SHA256SUMS names $archive on $sum_count lines." ;;
	esac
	say "SHA256SUMS: one line names $archive"

	# Fetch 4: the archive, and its checksum. The sum of standard input prints no name, so no
	# character of the path can change the line.
	if [ -z "$from" ]; then
		fetch -o "$archive_file" "$releases/download/$tag/$archive" ||
			fetch_failed "$releases/download/$tag/$archive"
	elif [ ! -f "$archive_file" ]; then
		fail 3 "the directory $from has no file $archive." "download $archive of the release $tag into it, then run this again."
	fi
	actual=$(sha256sum <"$archive_file" 2>/dev/null) || actual=""
	actual=${actual%%' '*}
	if [ "$actual" != "$sum" ]; then
		fail 4 "the SHA-256 of $archive is ${actual:-unknown}, and SHA256SUMS says $sum." \
			"the download is damaged or was changed. Nothing was installed. Run the line again."
	fi
	say "checksum: $archive matches SHA256SUMS"

	# Fetch 5: the signature. No release has one that this script can check yet.
	if [ "$require_signature" = 1 ]; then
		fail 4 "--require-signature is set, and this script cannot check a signature of $archive yet." \
			"run it again without --require-signature, or check the release by hand."
	fi
	say "signature: none checked. SHA256SUMS proves that the download is whole, not who made it"

	# Fetch 6: the form of the archive, before anything is unpacked. It holds exactly the four
	# files of a release, in the order of their names, each a regular file with no path part and
	# the mode of its file in a release: 0644 for the texts, 0755 for the programs.
	names=$(tar -tzf "$archive_file" 2>/dev/null) ||
		archive_refused "tar cannot list $archive."
	[ "$names" = "LICENSE${nl}install.sh${nl}tadoru${nl}tadoru.service" ] ||
		archive_refused "$archive does not hold exactly LICENSE, install.sh, tadoru and tadoru.service."
	listing=$(tar -tvzf "$archive_file" 2>/dev/null) ||
		archive_refused "tar cannot list $archive."
	entries=0
	entry_rest=$listing$nl
	while [ -n "$entry_rest" ]; do
		entry=${entry_rest%%"$nl"*}
		entry_rest=${entry_rest#*"$nl"}
		entries=$((entries + 1))
		case $entry in
		-*) ;;
		*) archive_refused "$archive holds an entry that is not a regular file." ;;
		esac
		case $entries in
		1 | 4) entry_mode='-rw-r--r-- ' ;;
		*) entry_mode='-rwxr-xr-x ' ;;
		esac
		case $entry in
		"$entry_mode"*) ;;
		*) archive_refused "entry $entries of $archive has another mode than its file in a release, ${entry_mode% }." ;;
		esac
	done
	[ "$entries" = 4 ] ||
		archive_refused "$archive lists $entries entries, and a release has 4."
	unpack=$(mktemp -d "$work/unpack.XXXXXXXX" 2>/dev/null) ||
		fail 1 "the temporary directory $work takes no new directory." "free some room there, then run this again."
	tar -x -z --no-same-owner -f "$archive_file" -C "$unpack" 2>/dev/null ||
		archive_refused "tar cannot unpack $archive."
	say "archive: the four files of a release"

	# Fetch 7: the binary runs here and prints the version line of the release, before anything
	# is written outside the temporary directory. A shell that cannot run a program exits 126,
	# which a temporary directory on a file system mounted noexec gives, or bash for a binary of
	# another machine. A code above 128 is a signal that stopped it: 128 and the signal in dash
	# and bash, 256 and the signal in ksh. The command substitution runs without `set -e`: bash in
	# POSIX mode keeps it there, and then gives 1 in place of 126. Its standard error is closed
	# first, so a line of the shell about the signal does not reach the terminal.
	set +e
	said=$(exec 2>/dev/null; timeout 30 "$unpack/tadoru" --version </dev/null)
	ran=$?
	set -e
	if [ "$ran" = 124 ]; then
		archive_refused "the binary of $archive did not answer --version in 30 seconds."
	fi
	if [ "$ran" = 126 ]; then
		fail 1 "the binary of $archive cannot run from the temporary directory $tmp_dir (exit 126), as on a file system mounted noexec, or for a binary of another machine." \
			"set TMPDIR to a directory that runs programs, such as TMPDIR=\"\$HOME/.cache\" sh tadoru-install.sh, then run this again."
	fi
	if [ "$ran" -gt 128 ]; then
		signal=$((ran - 128))
		[ "$ran" -le 256 ] || signal=$((ran - 256))
		fail 1 "the binary of $archive does not run on this machine: it stopped on signal $signal." \
			"build the server from a checkout on this machine. Nothing was installed."
	fi
	build=""
	case $said in
	"tadoru $version ("*")")
		build=${said#"tadoru $version ("}
		build=${build%")"}
		;;
	esac
	case $build in
	*[!0123456789abcdef]*) build="" ;;
	esac
	if [ "$ran" != 0 ] || [ ${#build} -lt 7 ] || [ ${#build} -gt 40 ]; then
		shown "$said"
		archive_refused "the binary of $archive prints \"$shown_text\" and exits $ran, and the release is tadoru $version with its commit."
	fi
	say "binary: $said runs on this machine"

	# --check-only stops here, with the code of the first refusal that it went past.
	if [ "$check_only" = 1 ]; then
		say "check only: tadoru $version, from $archive"
		say "check only: the install writes $binary_dir/tadoru, $unit_file, $config_root and $state_root"
		[ "$first_failure" != 0 ] || say "every check passed. Nothing was installed."
		exit "$first_failure"
	fi

	say "every check passed. The installer of the archive runs as root next"
	install_code=0
	install_step || install_code=$?
	if [ "$install_code" != 0 ]; then
		step_text="sh install.sh"
		if [ "$uid" != 0 ]; then
			step_text="sudo sh install.sh"
		fi
		# After the rename of the binary, a rerun of the same version sees it installed and
		# changes nothing, so an upgrade that stopped is finished by hand.
		if [ -n "$installed" ] && [ "$installed" != "$version" ]; then
			fail 5 "the install step ($step_text) of $archive exited $install_code, during the upgrade from $installed." \
				"it can have left the new $binary_dir/tadoru with the old unit, and a rerun with the same version then changes nothing. Fix what the lines above name, unpack $archive, and run sudo sh install.sh --binary ./tadoru in its directory, or put its tadoru.service in $unit_file and run sudo systemctl daemon-reload."
		fi
		fail 5 "the install step ($step_text) of $archive exited $install_code." \
			"it can have left a part of the install: the account, the roots, $binary_dir/tadoru or the unit. Fix what the lines above name, then run this again: the installer is safe to run twice."
	fi

	# The last block: what to run next. A running server keeps the old binary until a restart.
	case $service_active in
	'' | inactive | failed) service_runs=0 ;;
	*) service_runs=1 ;;
	esac
	if [ -n "$installed" ] && [ "$installed" != "$version" ] && [ "$service_runs" = 1 ]; then
		say "tadoru $version is installed in place of $installed. The running server keeps the old binary until a restart:"
		say_command "systemctl restart $unit_name"
	else
		say "tadoru $version is installed, and not started. Two commands start it:"
		say_command "systemctl enable $unit_name"
		say_command "systemctl start $unit_name"
		if [ -z "$installed" ] || [ "$installed" = "$version" ]; then
			say "the first start writes the configuration into $config_root, and a one-time setup token that this command prints:"
			say_command "cat $state_root/setup-token"
		fi
	fi
	if [ "$start" = 1 ]; then
		say "--start: this version of the script does not start the service yet. Run the commands above."
	fi
}

tadoru_install "$@"
