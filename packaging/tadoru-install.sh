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
# it: the signature of SHA256SUMS, then SHA256SUMS, the archive against its one line there, the files
# of the archive, and the version line of the binary. Only then does it ask for root, to run the installer that the
# archive holds. It starts the service only with --start: then, as root, it enables the service,
# starts or restarts it, waits for its health, and checks the binary that the process runs. sudo
# asks for the password at most for the install and for the commands of the service: the wait
# runs sudo -n, and ends where sudo would ask again.
#
# --uninstall downloads nothing. It reads what is installed with the same checks. Then, as root, it
# stops and disables the service, and removes the binary and the unit, and the copy of the binary that
# an install left where it stopped before its rename. It keeps the roots and the account, which hold
# the configuration and the state, and prints the commands that remove them.
#
# The body is one function that the last line calls. A shell that reads this file from a pipe
# runs nothing until that last line has arrived, so a download that stops part of the way runs
# no part of the script.
#
# The script uses no tool outside the ones that its checks name, so it needs no `cat`, `sed` or
# `awk`. It uses `openssl` where the machine has it, for the signature alone. It never changes the resolver of the machine.

set -eu

tadoru_install() {
	prog="tadoru-install"
	# GNU stat translates the type of a file that it prints, and the checks below compare it with the
	# English words. So every command of this script runs in the C locale.
	LC_ALL=C
	export LC_ALL
	# The owner and the repository of the releases. No argument and no variable of the
	# environment changes them.
	repository="bitcldr/tadoru"
	releases="https://github.com/$repository/releases"
	# The two public keys that can sign SHA256SUMS of a release: the base64 line of each PEM file, an
	# Ed25519 key in its SPKI form. A signature by either one passes. Only the release key signs, and the
	# standby key takes its place after a loss or a leak. An empty key is a placeholder, and then no
	# signature passes.
	release_key="MCowBQYDK2VwAyEACtfcatVYgwjDZHkCjmbb34IDQ9xSfKGTGYID/WY6NYo="
	standby_key="MCowBQYDK2VwAyEA6I3348oTdaGJVWVTor6PmzrxluxsIxzqAX22lQUt9Co="
	# The cutoff: the highest release that has no signature, without its `v`. Each later one has the file
	# SHA256SUMS.sig. Empty means that it is not set, and then each release needs a signature.
	unsigned_up_to="0.1.0-alpha.4"
	binary_dir="/usr/bin"
	unit_file="/etc/systemd/system/tadoru.service"
	unit_name="tadoru"
	config_root="/etc/tadoru"
	state_root="/var/lib/tadoru"
	# The directories of the programs of root, which the path of another user can lack.
	root_path="/usr/local/sbin:/usr/sbin:/sbin"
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
			'  --version V          The version to install, such as 0.2.0 or 0.2.0-alpha.1' \
			'  --start              After the install, enable the service, start or restart it, and wait for it' \
			'  --upgrade            Replace an install of an older version, after a backup' \
			'  --uninstall          Remove the service and the binary. Keeps the roots and the account' \
			'  --from DIR           Take SHA256SUMS, SHA256SUMS.sig and the archive from DIR. Needs --version' \
			'  --check-only         Make every check, then stop before root' \
			'  --require-signature  Fail where the signature of the release is missing or cannot be checked' \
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

	# The Debian package that holds a tool, for the message of a missing one.
	package_of() {
		case $1 in
		id | df | stat | env | timeout | sleep | install | sha256sum | mktemp | rm | head | wc) printf 'coreutils' ;;
		getconf | getent) printf 'libc-bin' ;;
		useradd) printf 'passwd' ;;
		systemctl | journalctl) printf 'systemd' ;;
		*) printf '%s' "$1" ;;
		esac
	}

	# need_tools HOW WHAT TOOL...: call HOW, fail or soft_fail, with the list of the tools that are
	# not on the path. A tool after the word --root is one that only root runs. The path of
	# another user often lacks the directories of such a tool, as on Debian 12, and root has
	# them, so its lookup adds root_path, in a subshell, so that the path of the script stays as
	# it is. need_ok is 1 where none is missing.
	need_tools() {
		need_how=$1
		need_what=$2
		shift 2
		missing=""
		need_root=0
		for tool in "$@"; do
			if [ "$tool" = --root ]; then
				need_root=1
				continue
			fi
			if [ "$need_root" = 1 ]; then
				(
					PATH="$PATH:$root_path"
					command -v "$tool"
				) >/dev/null 2>&1 || missing="$missing $tool ($(package_of "$tool"))"
			else
				command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool ($(package_of "$tool"))"
			fi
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
		stat_parse "$1"
	}

	# statn PATH: the same, with no link followed, so a link is read as a link.
	statn() {
		stat_out=$(stat -c '%F|%u|%a' "$1" 2>/dev/null) || return 1
		stat_parse "$1"
	}

	# stat_parse PATH: split stat_out into st_type, st_uid and st_mode.
	stat_parse() {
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

	# tmp_owner_ok PATH: refuse a directory on the way from TMPDIR up to / that is owned by neither root
	# nor the user, or that its group or others can write where it has no sticky bit. Another user who
	# can write there can rename the work directory and put theirs in its place.
	tmp_owner_ok() {
		statn "$1" ||
			fail 1 "stat cannot read the directory $1, and TMPDIR leads through it." \
				"this script cannot tell who can rename the work directory there. Set TMPDIR to a directory that you own, then run this again."
		if [ "$st_type" != directory ]; then
			fail 1 "$1 is a $st_type, not a directory, and TMPDIR leads through it." \
				"a link there can be pointed elsewhere while this script runs. Set TMPDIR to a directory that you own, then run this again."
		fi
		if [ "$st_uid" != 0 ] && [ "$st_uid" != "$uid" ]; then
			fail 1 "the directory $1 belongs to uid $st_uid, and TMPDIR leads through it." \
				"its owner can rename the work directory of this script and put another in its place. Set TMPDIR to a directory that you own, such as TMPDIR=\"\$HOME/.cache\" sh tadoru-install.sh, then run this again."
		fi
		if group_or_other_writes "$st_mode" && [ $((0$st_mode & 512)) -eq 0 ]; then
			fail 1 "the directory $1 has mode $st_mode, and TMPDIR leads through it." \
				"its group or others can rename the work directory of this script and put another in its place. Remove that right or set the sticky bit, or set TMPDIR to a directory that only you can write, then run this again."
		fi
	}

	# copy_in SRC DST MIN MAX: copy the regular file SRC (a link is followed) into DST, at most MAX bytes. A
	# file that is not a regular file, is smaller than MIN, or is larger than MAX is refused. head stops at MAX plus
	# one byte, so /dev/zero cannot fill the disk, and head opens the file under timeout, so a pipe that
	# never ends cannot block the shell. copy_size is the number of bytes in DST, or empty.
	copy_in() {
		copy_size=""
		[ -f "$1" ] || return 1
		timeout 120 head -c $(($4 + 1)) -- "$1" >"$2" 2>/dev/null || return 1
		[ -f "$2" ] && [ ! -L "$2" ] || return 1
		copy_size=$(wc -c <"$2" 2>/dev/null) || return 1
		[ "$((copy_size))" -ge "$3" ] && [ "$((copy_size))" -le "$4" ]
	}

	# walk_tmp DIR: tmp_owner_ok of DIR and of each directory above it. A directory that stat cannot read
	# refuses the run.
	walk_tmp() {
		wt_path=$1
		while :; do
			tmp_owner_ok "$wt_path"
			[ "$wt_path" != / ] || break
			wt_path=${wt_path%/*}
			[ -n "$wt_path" ] || wt_path=/
		done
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

	# fetch_failed URL [TODO [STATUS]]: the refusal of a download that failed, with the last line of its
	# errors. TODO is the second line, and an empty one says what to check. STATUS is the last HTTP status.
	fetch_failed() {
		fetch_said=""
		fetch_line=""
		while IFS= read -r fetch_line || [ -n "$fetch_line" ]; do
			[ -z "$fetch_line" ] || fetch_said=$fetch_line
			fetch_line=""
		done <"$work/fetch.err"
		shown "${fetch_said:-no error text}"
		fail 3 "the download of $1 failed${3:+ with the HTTP status $3}: $shown_text" \
			"${2:-check the network, and that the release exists, then run this again.} This script reads no ~/.curlrc: give a proxy as https_proxy=... sh tadoru-install.sh."
	}

	# sums_refused WHAT: the refusal of a SHA256SUMS that this script does not trust.
	sums_refused() {
		fail 4 "$1" "the list is damaged or was changed. Nothing was installed. Run the line again."
	}

	# is_key TEXT: the base64 line of an Ed25519 public key in its SPKI form: 60 characters, and the first
	# 16 name the algorithm.
	is_key() {
		case $1 in
		*[!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/=]*) return 1 ;;
		MCowBQYDK2VwAyEA*=) [ ${#1} = 60 ] ;;
		*) return 1 ;;
		esac
	}

	# run_openssl ARG...: openssl with a time limit, and with its own configuration, not one that a
	# variable of the caller names.
	run_openssl() (
		unset OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES
		exec timeout 30 openssl "$@" </dev/null
	)

	# work_failed: a file of the check cannot be written or read. That is a fault of this machine.
	work_failed() {
		fail 1 "a file in the temporary directory $work cannot be written or read." \
			"this says nothing about the release. Free some room there, then run this again."
	}

	# signed_by KEY FILE SIG: whether SIG is a signature of the bytes of FILE by KEY. Exit code 1 of
	# openssl is a no. Any other one, such as 124 of the time limit, is no answer and ends the run. openssl
	# also ends with 1 where it cannot read a file, so each file is read to its end first.
	signed_by() {
		{ printf '%s\n' '-----BEGIN PUBLIC KEY-----' "$1" '-----END PUBLIC KEY-----' >"$work/key.pem"; } 2>/dev/null ||
			work_failed
		for sig_input in "$work/key.pem" "$2" "$3"; do
			{ sha256sum <"$sig_input" >/dev/null; } 2>/dev/null || work_failed
		done
		sig_exit=0
		run_openssl pkeyutl -verify -pubin -inkey "$work/key.pem" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1 || sig_exit=$?
		case $sig_exit in
		0) return 0 ;;
		1) return 1 ;;
		esac
		fail 4 "openssl gave no answer about a signature: openssl pkeyutl -verify ended with exit code $sig_exit." \
			"this says nothing about the release. Run this again. If it stays so, repair the package openssl."
	}

	# signature_missing: the release has no SHA256SUMS.sig. It passes only where the user named a version
	# at the cutoff or below, and did not ask for a signature.
	signature_missing() {
		sig_old=0
		if is_version "$unsigned_up_to"; then
			version_order "$version" "$unsigned_up_to"
			[ "$order" = gt ] || sig_old=1
		fi
		if [ "$sig_old" = 0 ] && [ -n "$from" ]; then
			fail 4 "the directory $from has no file SHA256SUMS.sig, and each release after ${unsigned_up_to:-the first ones} has one." \
				"download SHA256SUMS.sig of the release $tag into it, then run this again. If the release page has none, do not install it."
		fi
		if [ "$sig_old" = 0 ]; then
			fail 4 "the release $tag has no SHA256SUMS.sig, and each release after ${unsigned_up_to:-the first ones} must have one." \
				"somebody can have removed the signature or changed the release. Nothing was installed. Do not install this release. Look for a note on $releases, or install another version with --version."
		fi
		if [ "$require_signature" = 1 ]; then
			fail 4 "--require-signature is set, and the release $tag is from before the signatures: it has no SHA256SUMS.sig." \
				"install a version after $unsigned_up_to with --version. Or run this again without --require-signature, where the checksum alone is enough for you."
		fi
		if [ "$picked" = 1 ]; then
			fail 4 "the latest release $tag has no SHA256SUMS.sig, and this script picks only a signed release by itself." \
				"$tag is from before the signatures. Where the checksum alone is enough for you, name it: --version $version. Or install a version after $unsigned_up_to."
		fi
		say "signature: none. The release $tag is from before the signatures. SHA256SUMS proves that the download is whole, not who made it"
	}

	# signature_unchecked WHY: this machine has no openssl that can check an Ed25519 signature.
	signature_unchecked() {
		if [ "$require_signature" = 1 ]; then
			fail 4 "--require-signature is set, and $1, so the signature of $tag cannot be checked." \
				"install OpenSSL 3.0 or later, as the Debian package openssl of Debian 12 has, then run this again. Or run it without --require-signature, and the checksum alone is checked."
		fi
		say "signature: not checked, because $1. SHA256SUMS proves that the download is whole, not who made it. To check it, install OpenSSL 3.0 or later, then run this again with --check-only --require-signature"
	}

	# check_signature: the signature of SHA256SUMS, before any line of it is read. sig_file is a file of 64
	# bytes in the temporary directory. A fixed signature that is good, TEST 2 of RFC 8032, must pass
	# first, and must fail for other bytes. So an openssl that cannot do Ed25519, or that says yes to
	# everything, is found before it judges the release. The private half of that key is public, so
	# nothing else here may trust it.
	check_signature() {
		if ! is_key "$release_key" || ! is_key "$standby_key"; then
			fail 4 "this copy of the script lacks a release key, so it cannot check the signature of $tag." \
				"it is not the script of a release. Download tadoru-install.sh of a release from $releases, then run that one."
		fi
		if ! command -v openssl >/dev/null 2>&1; then
			signature_unchecked "openssl is not installed"
			return 0
		fi
		# OpenSSL before 3.0 has no -rawin, and LibreSSL has none. Only a help that came to its end says so:
		# exit code 0, or 1 where a version knows no -help and prints its usage. A help that does not name
		# -sigfile is no help at all, such as the error of a missing library.
		sig_exit=0
		sig_help=$(run_openssl pkeyutl -help 2>&1) || sig_exit=$?
		case $sig_exit in 0 | 1) ;; *) sig_help="" ;; esac
		case $sig_help in
		*-sigfile*) ;;
		*)
			fail 4 "openssl does not work here: openssl pkeyutl -help did not print its options to the end (exit code $sig_exit)." \
				"run openssl version to see the error, and repair the package openssl. Then run this again."
			;;
		esac
		case $sig_help in
		*-rawin*) ;;
		*)
			signature_unchecked "the openssl of this machine has no -rawin, as OpenSSL before 3.0 and LibreSSL"
			return 0
			;;
		esac
		test_key="MCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="
		{
			printf 'r' >"$work/test" && printf 'x' >"$work/test.other" &&
				printf '\222\240\011\251\360\324\312\270\162\016\202\013\137\144\045\100\242\262\173\124\026\120\077\217\263\166\042\043\353\333\151\332\010\132\301\344\076\025\231\156\105\217\066\023\320\361\035\214\070\173\056\256\264\060\052\356\260\015\051\026\022\273\014\000' >"$work/test.sig"
		} 2>/dev/null || work_failed
		if ! signed_by "$test_key" "$work/test" "$work/test.sig" || signed_by "$test_key" "$work/test.other" "$work/test.sig"; then
			fail 4 "openssl cannot check an Ed25519 signature here: it gives a wrong answer for a known one." \
				"this says nothing about the release. Repair the package openssl or its configuration, then run this again."
		fi
		if signed_by "$release_key" "$sums_file" "$sig_file"; then
			say "signature: the release key signed SHA256SUMS"
		elif signed_by "$standby_key" "$sums_file" "$sig_file"; then
			say "signature: the standby release key signed SHA256SUMS"
		else
			fail 4 "SHA256SUMS.sig of $tag is not a signature of SHA256SUMS by a release key of this script." \
				"one of the two files is damaged or was changed, or a newer key signed the list. Nothing was installed. Do not install this release before you know why: compare the keys of the manual with the DNS record _release-key.tadorudns.com."
		fi
	}

	# archive_refused WHAT: the refusal of an archive that does not have the form of a release.
	archive_refused() {
		fail 4 "$1" "the archive is not a build of this release. Nothing was installed. Run the line again."
	}

	# installer_takes ARG: whether the installer of the archive knows ARG, read from the label of its
	# `case`. A release from before ARG refuses it as an unknown argument, and this script installs such
	# a release too.
	installer_takes() {
		while read -r installer_line || [ -n "$installer_line" ]; do
			[ "$installer_line" != "$1)" ] || return 0
		done <"$unpack/install.sh"
		return 1
	}

	# install_step: the installer of the archive, as root, with the binary of the archive. This
	# is the first command of the script that runs as root, and it comes after every check of the
	# fetch. `sh` runs the installer, so it needs no right to run from the temporary directory,
	# and the installer copies the binary without running it. With --start, the service starts next, so
	# the installer leaves out its block of the commands that start it.
	install_step() {
		set -- --binary "$unpack/tadoru"
		if [ "$start" = 1 ] && installer_takes --no-next-steps; then
			set -- "$@" --no-next-steps
		fi
		if [ "$uid" = 0 ]; then
			sh "$unpack/install.sh" "$@"
		else
			sudo sh "$unpack/install.sh" "$@"
		fi
	}

	# start_step MODE: the start of the service as root, the wait for its health, and the check
	# of the binary that its process runs. MODE restart comes after an install or an upgrade: it
	# enables the service, then restarts it, which starts a stopped service and makes a running
	# one take the new binary. MODE same comes where this version was installed already: a
	# service that is enabled and runs is left as it is, and any other is enabled and started,
	# never restarted. The wait never stops the service, and every command has a time limit. A
	# failure prints the last 20 lines of the log and exits 5, and the service stays installed.
	# start_started is 1 where this step started the service from a stop.
	start_step() {
		start_sudo="sudo "
		[ "$uid" != 0 ] || start_sudo=""
		start_started=0
		# The invocation of this start, once it is read, and whether the log of this start was read.
		start_invocation=""
		run_log_read=0
		# The commands of the service can ask for the password. The wait cannot, so its commands
		# run with sudo -n once the start is done.
		start_prompt=1

		# as_root COMMAND...: one command of the start as root. Only this step calls it, and only
		# with words of this script and values that it checked.
		as_root() {
			if [ "$uid" = 0 ]; then
				"$@"
			elif [ "$start_prompt" = 1 ]; then
				sudo "$@"
			else
				sudo -n "$@"
			fi
		}

		# start_log: the last 20 lines of the log of the service, read as root, on standard
		# output: of this start where its invocation is known, or of the unit. A line that holds a
		# byte that is not printable shows as a placeholder.
		start_log() {
			log_code=0
			if [ -n "$start_invocation" ]; then
				log_of="the log of this start of $unit_name"
				log_text=$(as_root timeout 30 journalctl "_SYSTEMD_INVOCATION_ID=$start_invocation" -n 20 --no-pager 2>&1 </dev/null) || log_code=$?
			else
				log_of="the log of $unit_name"
				log_text=$(as_root timeout 30 journalctl -u "$unit_name" -n 20 --no-pager 2>&1 </dev/null) || log_code=$?
			fi
			if [ "$log_code" != 0 ]; then
				# The last line of the errors names the cause, such as the refusal of sudo.
				log_said=${log_text##*"$nl"}
				shown "${log_said:-journalctl exited $log_code}"
				say "$log_of cannot be read as root, so it is not shown here: $shown_text"
				return 0
			fi
			if [ -z "$log_text" ]; then
				say "$log_of is empty"
				return 0
			fi
			say "the last 20 lines of $log_of:"
			log_rest=$log_text$nl
			while [ -n "$log_rest" ]; do
				shown "${log_rest%%"$nl"*}"
				log_rest=${log_rest#*"$nl"}
				printf '  %s\n' "$shown_text"
			done
		}

		# start_failed WHAT TODO: the log, then the two lines of the failure, and exit 5.
		start_failed() {
			start_log
			fail 5 "$1" "$2"
		}

		# start_command WORD...: systemctl WORD... of the service as root, with 300 seconds to
		# finish. systemctl prints its own errors above the two lines of the failure.
		start_command() {
			start_code=0
			as_root timeout 300 systemctl "$@" "$unit_name" </dev/null || start_code=$?
			if [ "$start_code" = 124 ]; then
				start_failed "systemctl $* $unit_name did not finish in 300 seconds." \
					"tadoru $version is installed, and systemd can still be at the job. Check with ${start_sudo}systemctl status $unit_name, then run this again with --start."
			fi
			if [ "$start_code" != 0 ]; then
				start_failed "systemctl $* $unit_name exited $start_code." \
					"tadoru $version is installed, and the start did not finish. Fix what the lines above name, then run this again with --start."
			fi
		}

		# start_cached [first]: exit 5 where sudo would ask for the password again, which the wait
		# cannot do. The first check may ask once, as the commands of the service do, where none
		# of them ran. Root needs no sudo.
		start_cached() {
			[ "$uid" != 0 ] || return 0
			if [ "${1:-}" = first ]; then
				cache_code=0
				as_root true </dev/null || cache_code=$?
				# From here on nothing asks for the password, the read of the log of a failure
				# neither.
				start_prompt=0
				if [ "$cache_code" != 0 ]; then
					start_failed "sudo true exited $cache_code, so the start cannot run its commands as root." \
						"tadoru $version is installed. Run this again with --start, and give the password of your account where sudo asks for it."
				fi
			fi
			cache_code=0
			sudo -n true </dev/null 2>/dev/null || cache_code=$?
			[ "$cache_code" != 0 ] || return 0
			if [ "${1:-}" = first ]; then
				start_failed "sudo -n true exited $cache_code right after sudo true: sudo keeps no password between commands here, so the wait cannot run." \
					"tadoru $version is installed and started. Check it with sudo tadoru health. To have the wait run, start this script as root: sudo sh tadoru-install.sh --start."
			fi
			start_failed "sudo -n true exited $cache_code: sudo asks for the password again, and the wait cannot ask for it." \
				"sudo keeps the password for a time, the timestamp_timeout of sudoers, and it was gone during the wait. tadoru $version is installed. Check the service with sudo tadoru health, or run this again with --start."
		}

		# start_run: the invocation of the service and its count of restarts, as systemd gives
		# them, in run_invocation and run_restarts, each empty where it does not read.
		start_run() {
			run_invocation=""
			run_restarts=""
			run_text=$(timeout 30 systemctl show -p InvocationID -p NRestarts "$unit_name" 2>/dev/null </dev/null) || run_text=""
			run_rest=$run_text$nl
			while [ -n "$run_rest" ]; do
				run_line=${run_rest%%"$nl"*}
				run_rest=${run_rest#*"$nl"}
				case $run_line in
				InvocationID=*) run_invocation=${run_line#InvocationID=} ;;
				NRestarts=*) run_restarts=${run_line#NRestarts=} ;;
				esac
			done
			case $run_invocation in *[!0123456789abcdef]*) run_invocation="" ;; esac
			[ ${#run_invocation} = 32 ] || run_invocation=""
			case $run_restarts in '' | *[!0123456789]*) run_restarts="" ;; esac
			[ ${#run_restarts} -le 9 ] || run_restarts=""
		}

		# migration_pending: pending is 1 where the log of this run of the service holds a
		# migrating line of a database with no migrated line after it. systemd names the run by
		# its invocation, so a line of an earlier start does not count. Where the log of the run
		# cannot be read, one line says so, and pending stays 0.
		migration_pending() {
			pending=0
			run_log_read=0
			journal=""
			journal_code=1
			if [ -n "$start_invocation" ]; then
				journal_code=0
				journal=$(as_root timeout 30 journalctl "_SYSTEMD_INVOCATION_ID=$start_invocation" -n 200 -o cat --no-pager 2>/dev/null </dev/null) || journal_code=$?
			fi
			if [ "$journal_code" != 0 ]; then
				say "wait: the log of this start cannot be read, so the wait cannot see a migration"
				return 0
			fi
			run_log_read=1
			journal_rest=$journal$nl
			while [ -n "$journal_rest" ]; do
				journal_line=${journal_rest%%"$nl"*}
				journal_rest=${journal_rest#*"$nl"}
				# The text form, then the JSON form, of the two lines of the open of a store.
				case $journal_line in
				*' state::open: migrating '*) pending=1 ;;
				*' state::open: migrated '*) pending=0 ;;
				*'"message":"migrating"'*)
					case $journal_line in *'"target":"state::open"'*) pending=1 ;; esac
					;;
				*'"message":"migrated"'*)
					case $journal_line in *'"target":"state::open"'*) pending=0 ;; esac
					;;
				esac
			done
		}

		case $1 in
		restart)
			say "start: systemctl enable $unit_name, then systemctl restart $unit_name"
			start_command enable
			start_command restart
			;;
		same)
			case $service_active in
			'' | inactive | failed) start_runs=0 ;;
			*) start_runs=1 ;;
			esac
			if [ "$service_enabled" = enabled ] && [ "$start_runs" = 1 ]; then
				say "start: the service is enabled and runs, so it is left as it is"
			else
				say "start: systemctl enable --now $unit_name, which starts a stopped service and restarts none"
				start_command enable --now
				[ "$start_runs" = 1 ] || start_started=1
			fi
			;;
		esac
		start_cached first
		start_prompt=0

		# The run that this start began. A crash and a restart by systemd give a new invocation
		# and one more restart, and the wait ends there, also while a migration seems to run.
		start_run
		start_invocation=$run_invocation
		start_restarts=$run_restarts

		# The wait. tadoru health every 2 seconds, and its end at 120 seconds. Where the log shows a
		# database that migrates then, the end moves on by 30 seconds at a time, and 120 seconds
		# after the migration is done, never past 30 minutes. The time is counted in pauses of 2
		# seconds, and each command has its own limit, so the wait always ends.
		say "wait: tadoru health every 2 seconds, for up to 120 seconds, and up to 30 minutes while a database migrates"
		polls=0
		deadline=60
		was_pending=0
		while :; do
			health_code=0
			health_said=$(as_root timeout 10 env -i "$binary_dir/tadoru" health 2>/dev/null </dev/null) || health_code=$?
			[ "$health_code" != 0 ] || break
			start_state=$(timeout 30 systemctl is-active "$unit_name" 2>/dev/null </dev/null) || :
			if [ "$start_state" = failed ]; then
				start_failed "the service $unit_name failed $((polls * 2)) seconds after the start: systemctl is-active says failed." \
					"tadoru $version stays installed. Fix what the log above names, then run ${start_sudo}systemctl restart $unit_name, or this again with --start."
			fi
			start_run
			restarted=""
			if [ -n "$start_restarts" ] && [ -n "$run_restarts" ] && [ "$run_restarts" -gt "$start_restarts" ]; then
				restarted="$((run_restarts - start_restarts)) times"
			elif [ -n "$start_invocation" ] && [ -n "$run_invocation" ] && [ "$run_invocation" != "$start_invocation" ]; then
				restarted="at least once"
			fi
			[ "$restarted" != "1 times" ] || restarted=once
			if [ -n "$restarted" ]; then
				start_failed "the service $unit_name restarted $restarted since the start, $((polls * 2)) seconds ago, so it stops as it starts." \
					"tadoru $version stays installed. A line of the log above names the cause, also where it follows a migrating line. Fix it, then run ${start_sudo}systemctl restart $unit_name, or this again with --start."
			fi
			if [ "$polls" -ge "$deadline" ]; then
				# sudo can ask for the password again during a long wait.
				start_cached
				migration_pending
				if [ "$pending" = 1 ] && [ "$polls" -lt 900 ]; then
					was_pending=1
					deadline=$((polls + 15))
					say "wait: a database migrates, after $((polls * 2)) seconds. Do not stop the server. The wait goes on for at most $(((900 - polls) * 2)) seconds more"
				elif [ "$pending" = 0 ] && [ "$was_pending" = 1 ] && [ "$polls" -lt 900 ]; then
					was_pending=0
					deadline=$((polls + 60))
					[ "$deadline" -le 900 ] || deadline=900
					say "wait: the migration is done, after $((polls * 2)) seconds. The server has $(((deadline - polls) * 2)) seconds more to answer"
				elif [ "$pending" = 1 ]; then
					start_failed "a database of the service still migrates after 30 minutes, and tadoru health gets no answer yet." \
						"the migration goes on, so do not stop the service. Watch the log with ${start_sudo}journalctl -u $unit_name -f until its migrated line, then check with ${start_sudo}tadoru health."
				elif [ "$run_log_read" = 1 ]; then
					start_failed "the service $unit_name gave no answer to tadoru health in $((polls * 2)) seconds after the start." \
						"tadoru $version stays installed, and the log of this start shows no migration that still runs. Fix what the log above names, then run ${start_sudo}systemctl restart $unit_name, or this again with --start."
				else
					start_failed "the service $unit_name gave no answer to tadoru health in $((polls * 2)) seconds after the start." \
						"tadoru $version stays installed. First look in the log above for a migrating line with no migrated line after it: then a database still migrates, so wait for that line, and do not stop or restart the service. Otherwise fix what the log names, then run ${start_sudo}systemctl restart $unit_name, or this again with --start."
				fi
			fi
			sleep 2
			polls=$((polls + 1))
		done
		shown "$health_said"
		say "health: $shown_text"

		# The served version. The process must run the file that is now the binary of the
		# install: the same device and inode as the binary, read through the link of the process.
		# A server that kept the old binary runs a file that the rename replaced. Nothing that a
		# process number names is run, so a number that another process took meanwhile only
		# fails the check.
		main_pid=$(timeout 30 systemctl show -p MainPID --value "$unit_name" 2>/dev/null </dev/null) || main_pid=""
		case $main_pid in
		'' | 0 | *[!0123456789]*)
			shown "$main_pid"
			start_failed "systemctl names no main process of $unit_name (MainPID is \"$shown_text\"), so the binary that it runs cannot be checked." \
				"tadoru $version stays installed. Check with ${start_sudo}systemctl status $unit_name, then run this again with --start."
			;;
		esac
		wanted=$(stat -L -c '%d:%i' "$binary_dir/tadoru" 2>/dev/null </dev/null) || wanted=""
		case $wanted in '' | *[!0123456789:]*) wanted="" ;; esac
		if [ -z "$wanted" ]; then
			start_failed "stat cannot read the device and the inode of $binary_dir/tadoru, so the binary that the service runs cannot be checked." \
				"tadoru $version is installed, and the service answers. Check $binary_dir/tadoru with ls -l, then run this again with --start."
		fi
		served=$(as_root stat -L -c '%d:%i' "/proc/$main_pid/exe" 2>/dev/null </dev/null) || served=""
		if [ "$served" != "$wanted" ]; then
			start_failed "the process $main_pid of $unit_name runs another file than the installed $binary_dir/tadoru, so it does not serve tadoru $version." \
				"a running server keeps the binary that it started with. Check that the unit runs $binary_dir/tadoru with ${start_sudo}systemctl cat $unit_name, then run ${start_sudo}systemctl restart $unit_name."
		fi
		say "served: the process $main_pid runs $binary_dir/tadoru, tadoru $version"
	}

	# remove_step: the removal as root, of what the read of the existing install found. The
	# service stops and is disabled, then the binary, the copy that an install left, and the unit
	# go, and systemd reloads its units. Each command names the binary, its copy, the unit or the
	# service, all fixed by this script, and none names a root or the account, so the configuration, the state and the account
	# stay. Each command that waits has a time limit. A failure is exit 5, and a second run
	# removes what is left.
	remove_step() {
		remove_sudo="sudo "
		[ "$uid" != 0 ] || remove_sudo=""

		# remove_as_root COMMAND...: one command of the removal as root. Only this step calls
		# it, and only with words and paths of this script.
		remove_as_root() {
			if [ "$uid" = 0 ]; then
				"$@"
			else
				sudo "$@"
			fi
		}

		# remove_run COMMAND...: one command of the removal, with no input. A failure, or no end
		# in time, is exit 5.
		remove_run() {
			remove_code=0
			remove_as_root "$@" </dev/null || remove_code=$?
			[ "$remove_code" != 0 ] || return 0
			if [ "$remove_code" = 124 ]; then
				fail 5 "the removal stopped: $remove_sudo$* did not finish in 300 seconds." \
					"systemd can still be at the job. Check with ${remove_sudo}systemctl status $unit_name, then run this again with --uninstall: it removes what is left. The roots and the account stay."
			fi
			fail 5 "the removal stopped: $remove_sudo$* exited $remove_code." \
				"the roots and the account stay, and so does what the removal did not reach yet. Fix what the lines above name, then run this again with --uninstall: it removes what is left."
		}

		if [ "$have_unit" = 1 ]; then
			say "remove: systemctl disable --now $unit_name, which stops the service"
			remove_run timeout 300 systemctl disable --now "$unit_name"
		fi
		if [ "$have_binary" = 1 ]; then
			say "remove: $binary_dir/tadoru"
			remove_run rm -f -- "$binary_dir/tadoru"
		fi
		if [ "$have_leftover" = 1 ]; then
			say "remove: $binary_dir/tadoru.new"
			remove_run rm -f -- "$binary_dir/tadoru.new"
		fi
		if [ "$have_unit" = 1 ]; then
			say "remove: $unit_file, then systemctl daemon-reload"
			remove_run rm -f -- "$unit_file"
			remove_run timeout 300 systemctl daemon-reload
			# A service that a kill left failed stays listed as failed until this. For one that
			# is not failed, systemd says that the unit is not loaded, which is the aim.
			say "remove: systemctl reset-failed $unit_name, so no failed state of the service stays"
			reset_code=0
			remove_as_root timeout 300 systemctl reset-failed "$unit_name" </dev/null 2>/dev/null || reset_code=$?
			if [ "$reset_code" != 0 ] && timeout 30 systemctl is-failed --quiet "$unit_name" </dev/null 2>/dev/null; then
				fail 5 "the removal stopped: ${remove_sudo}timeout 300 systemctl reset-failed $unit_name exited $reset_code, and systemd still lists the service as failed." \
					"the binary and the unit are gone, and the roots and the account stay. Run ${remove_sudo}systemctl reset-failed $unit_name, or reboot."
			fi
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
			"give MAJOR.MINOR.PATCH and an optional pre-release part, such as 0.2.0 or 0.2.0-alpha.1, with no v."
	fi
	# The removal takes no argument of an install, so a mistyped line never removes.
	if [ "$uninstall" = 1 ] && { [ -n "$version" ] || [ -n "$from" ] || [ "$start" = 1 ] || [ "$upgrade" = 1 ] || [ "$require_signature" = 1 ]; }; then
		fail 2 "--uninstall takes no --version, --from, --start, --upgrade or --require-signature." \
			"run sh tadoru-install.sh --uninstall alone, or with --check-only."
	fi
	[ -z "$from" ] || [ -n "$version" ] ||
		fail 2 "--from needs --version." "name the version of the files in the directory, such as --version 0.2.0."
	[ -z "$from" ] || [ -d "$from" ] ||
		fail 2 "--from $from is not a directory." "name the directory that holds SHA256SUMS, SHA256SUMS.sig and the archive."
	# An absolute path, so that tar never reads a name with a `:` as the archive of another host.
	if [ -n "$from" ]; then
		from=$(CDPATH='' cd -- "$from" 2>/dev/null && pwd -P) ||
			fail 2 "--from names a directory that this script cannot enter." "name a directory that you can read."
	fi

	# Check 1: the operating system.
	command -v uname >/dev/null 2>&1 ||
		fail 1 "uname is not installed, so this script cannot tell the system." "install the Debian package coreutils."
	os=$(uname -s 2>/dev/null) || fail 1 "uname -s failed." "this script cannot tell the system."
	case $os in
	Linux) ;;
	Darwin) fail 1 "this system is macOS, and this script installs on Linux with systemd only." "install it with Homebrew: brew install bitcldr/tap/tadoru. Or build the server from a checkout." ;;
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
	# --check-only goes on without. The removal fetches nothing, and needs its own two.
	if [ "$uninstall" = 1 ]; then
		need_tools soft_fail "of the removal" systemctl rm
	else
		if [ -n "$from" ]; then
			need_tools fail "of the fetch" tar gzip sha256sum mktemp rm head wc
		else
			need_tools fail "of the fetch" curl tar gzip sha256sum mktemp rm wc
		fi
		if [ "$start" = 1 ]; then
			need_tools soft_fail "of the install and the start" systemctl journalctl sleep --root install useradd
		else
			need_tools soft_fail "of the install" systemctl --root install useradd
		fi
	fi
	[ "$need_ok" = 0 ] || say "tools: present"

	# Check 7: root. As root the script uses no sudo. As another user it needs sudo, and it does
	# not call it here, so a refusal comes before any prompt for a password.
	uid=$(id -u 2>/dev/null) || fail 1 "id -u failed." "this script cannot tell who runs it."
	case $uid in '' | *[!0-9]*) fail 1 "id -u gave \"$uid\", which is not a number." "this script cannot tell who runs it." ;; esac
	# The directory of --from, in the same way. The script copies the files first, so a swap after the
	# copy changes nothing, but a swap before it does. Its owner counts too: an owner who is neither root
	# nor the user can replace the files whatever the mode is.
	if [ -n "$from" ] && statp "$from" &&
		{ group_or_other_writes "$st_mode" || { [ "$st_uid" != 0 ] && [ "$st_uid" != "$uid" ]; }; }; then
		printf '%s: warning: the directory %s of --from belongs to uid %s and has mode %s, so another user can write it.\n' "$prog" "$from" "$st_uid" "$st_mode" >&2
		printf '%s: warning: another user can replace the files there before this script copies them. Keep them in a directory that only you can write.\n' "$prog" >&2
	fi
	if [ "$uid" = 0 ]; then
		say "user: root, so no sudo"
	elif command -v sudo >/dev/null 2>&1; then
		say "user: uid $uid, with sudo"
	else
		soft_fail 1 "this script runs as uid $uid, and sudo is not installed." "run it as root, or install the Debian package sudo."
	fi

	# Check 8: the room, in the temporary directory and in the file system of the binary. The
	# removal writes nothing, so it needs no room.
	tmp_dir=${TMPDIR:-/tmp}
	if [ "$uninstall" = 0 ]; then
		need_room "$tmp_dir" "$need_tmp_kib" "the temporary directory" \
			"free some room there, or set TMPDIR to a directory with more room, then run this again."
		need_room "$binary_dir" "$need_bin_kib" "the directory of the binary" \
			"free some room on that file system, then run this again."
		say "disk: enough room"
	fi

	# Check 9: the owners of the paths. Each directory from / down to the directory of the binary,
	# and down to the parent of each root, belongs to root and is not writable by its group or by others.
	walk_owners "$binary_dir"
	walk_owners "${config_root%/*}"
	walk_owners "${state_root%/*}"
	walk_owners "${unit_file%/*}"
	say "paths: owned by root"
	# The work directory is made below TMPDIR, and root runs files from it. Each directory on the way
	# down to it must be safe before it is made. An absolute, physical path, so each directory above
	# it is read.
	# Every later step uses this physical path, so a link in TMPDIR cannot be pointed elsewhere after the walk.
	tmp_abs=""
	if [ "$uninstall" = 0 ]; then
		tmp_abs=$(CDPATH='' cd -- "$tmp_dir" 2>/dev/null && pwd -P) ||
			fail 1 "this script cannot enter the temporary directory $tmp_dir." \
				"set TMPDIR to a directory that you own, such as TMPDIR=\"\$HOME/.cache\" sh tadoru-install.sh, then run this again."
		walk_tmp "$tmp_abs"
		tmp_dir=$tmp_abs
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
	# dpkg-query exits 0 where a package owns the binary, 1 where none does, and 2 where it cannot tell.
	if [ "$have_binary" = 1 ] && [ "$existing_ok" = 1 ] && command -v dpkg-query >/dev/null 2>&1; then
		owner_code=0
		owner_said=$(dpkg-query -S "$binary_dir/tadoru" 2>/dev/null) || owner_code=$?
		case $owner_code in
		0)
			shown "${owner_said%%:*}"
			existing_ok=0
			soft_fail 1 "$binary_dir/tadoru belongs to the package $shown_text." \
				"this script never replaces a file of a package. Remove the package first, or keep it and do not run this script."
			;;
		1) ;;
		*)
			owner_said=$(dpkg-query -S "$binary_dir/tadoru" 2>&1 >/dev/null) || :
			# The first line alone: a text of more lines has a newline, which shown does not print.
			owner_said=${owner_said%%"$nl"*}
			shown "${owner_said:-no error text}"
			existing_ok=0
			soft_fail 1 "this script cannot tell whether a package owns $binary_dir/tadoru: dpkg-query -S exited $owner_code: $shown_text" \
				"a file of a package must stay. Repair the package database until dpkg-query -S $binary_dir/tadoru names a package or finds none, then run this again."
			;;
		esac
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
	# block of the install reads it, and so does --start where this version is installed.
	if [ "$have_unit" = 1 ] && command -v systemctl >/dev/null 2>&1; then
		service_active=$(systemctl is-active "$unit_name" 2>/dev/null) || :
		service_enabled=$(systemctl is-enabled "$unit_name" 2>/dev/null) || :
		case $service_active in *[!a-z-]*) service_active="" ;; esac
		case $service_enabled in *[!a-z-]*) service_enabled="" ;; esac
	fi
	# A half install: an install puts the other half in place, and a removal says what it found.
	puts_the_unit=". The install puts the unit in place"
	puts_the_binary=". The install puts the binary in place"
	if [ "$uninstall" = 1 ]; then
		puts_the_unit=""
		puts_the_binary=""
	fi
	if [ "$existing_ok" = 1 ]; then
		if [ -n "$installed" ] && [ "$have_unit" = 1 ]; then
			say "existing install: tadoru $installed and its unit, ${service_active:-state unknown} and ${service_enabled:-state unknown}"
		elif [ -n "$installed" ]; then
			say "existing install: tadoru $installed, and no unit $unit_file$puts_the_unit"
		elif [ "$have_unit" = 1 ]; then
			say "existing install: the unit $unit_file, and no binary $binary_dir/tadoru$puts_the_binary"
		else
			say "existing install: none"
		fi
	fi

	# The installer copies the binary to tadoru.new and renames that onto the binary, so a stop between
	# the two leaves the copy. The removal takes it only where it is what the installer writes: a
	# regular file, not a link, of root, that only root can write and no Debian package owns. A copy that
	# stopped at once is an empty file. Anything else at that name stays, with a warning.
	have_leftover=0
	if [ "$uninstall" = 1 ] && statn "$binary_dir/tadoru.new"; then
		leftover_ok=1
		case $st_type in
		"regular file" | "regular empty file") ;;
		*) leftover_ok=0 ;;
		esac
		if [ "$st_uid" != 0 ] || group_or_other_writes "$st_mode"; then leftover_ok=0; fi
		# dpkg-query exits 1 where no package owns the file, and 2 where it cannot tell.
		if command -v dpkg-query >/dev/null 2>&1; then
			owner_code=0
			dpkg-query -S "$binary_dir/tadoru.new" >/dev/null 2>&1 || owner_code=$?
			[ "$owner_code" = 1 ] || leftover_ok=0
		fi
		if [ "$leftover_ok" = 1 ]; then
			have_leftover=1
			say "leftover: $binary_dir/tadoru.new, the copy of an install that stopped before its rename"
		else
			shown "$st_type"
			printf '%s: warning: %s is not the copy that an install leaves, so it stays: a %s of uid %s with mode %s, or a file of a package, or its package cannot be read.\n' "$prog" "$binary_dir/tadoru.new" "$shown_text" "$st_uid" "$st_mode" >&2
			printf '%s: warning: check it with ls -l, and remove it by hand where you do not need it.\n' "$prog" >&2
		fi
	fi

	# The removal, of what the read above found. It downloads nothing and makes no temporary
	# directory. --check-only stops before root, and names what the removal would remove.
	if [ "$uninstall" = 1 ]; then
		removing=""
		[ "$have_binary" = 0 ] || removing="$binary_dir/tadoru"
		[ "$have_leftover" = 0 ] || removing="${removing:+$removing and }$binary_dir/tadoru.new"
		[ "$have_unit" = 0 ] || removing="${removing:+$removing and }$unit_file"
		if [ -z "$removing" ]; then
			[ "$first_failure" != 0 ] || say "every check passed. Nothing is installed, so nothing is removed."
			exit "$first_failure"
		fi
		if [ "$check_only" = 1 ]; then
			# A refused binary is no install that the removal takes.
			if [ "$existing_ok" = 0 ]; then
				:
			elif [ "$have_unit" = 1 ]; then
				say "check only: the removal stops and disables the service $unit_name, and removes $removing"
			else
				say "check only: the removal removes $removing"
			fi
			[ "$first_failure" != 0 ] || say "every check passed. Nothing was removed."
			exit "$first_failure"
		fi
		say "every check passed. The removal runs as root next"
		remove_step
		for removed in "$binary_dir/tadoru" "$binary_dir/tadoru.new" "$unit_file"; do
			# A file at the name of the copy that is no copy stays, as the warning above says.
			if [ "$removed" = "$binary_dir/tadoru.new" ] && [ "$have_leftover" = 0 ]; then continue; fi
			if statp "$removed"; then
				fail 5 "$removed is still there after the removal." \
					"the roots and the account stay. Check $removed with ls -l, then run this again with --uninstall."
			fi
		done
		say "removed: $removing${installed:+, so tadoru $installed is no longer installed}"
		say "the configuration in $config_root, the state in $state_root and the account tadoru stay. These commands remove them, and nothing brings them back:"
		say_command "rm -rf $config_root $state_root"
		say_command "userdel tadoru"
		exit 0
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
	# The work directory is a real directory, not a link, directly below the physical TMPDIR.
	[ ! -L "$work" ] ||
		fail 1 "the temporary directory $work is a link." "another user may have made it. Set TMPDIR to a directory that you own, then run this again."
	work_path=$(CDPATH='' cd -- "$work" 2>/dev/null && pwd -P) ||
		fail 1 "the temporary directory $work cannot be entered." "set TMPDIR to a directory that you can write, then run this again."
	work_parent=${work_path%/*}
	[ -n "$work_parent" ] || work_parent=/
	if [ "$work_parent" != "$tmp_abs" ]; then
		work=$work_path
		fail 1 "the temporary directory $work is not directly below $tmp_abs." \
			"something moved it while this script ran. Set TMPDIR to a directory that you own, then run this again."
	fi
	work=$work_path
	# Read the way down again now that the directory is there, with the same refusals.
	walk_tmp "$tmp_abs"
	# The work directory is the user's alone, so no other user can put a file in it.
	statn "$work" ||
		fail 1 "the temporary directory $work cannot be read." "set TMPDIR to a directory that you can write, then run this again."
	if [ "$st_type" != directory ] || [ "$st_uid" != "$uid" ] || [ "$st_mode" != 700 ]; then
		fail 1 "the temporary directory $work is a $st_type that belongs to uid $st_uid and has mode $st_mode, and it must be a directory of uid $uid with mode 700." \
			"another user may have made it. Set TMPDIR to a directory that you own, then run this again."
	fi

	# Fetch 1: the version. Without --version, the redirect of the latest release names it, and picked is 1.
	picked=0
	if [ -n "$version" ]; then
		say "version: $version"
	else
		picked=1
		latest=$(fetch -I -o /dev/null -w '%{url_effective}' "$releases/latest") ||
			fetch_failed "$releases/latest" \
				"no release may be marked latest yet, or the repository is not public: pass --version V, or --from DIR with the files of a release."
		case $latest in
		"$releases/tag/v"*) version=${latest#"$releases/tag/v"} ;;
		esac
		if [ -z "$version" ] || ! is_version "$version"; then
			shown "$latest"
			fail 3 "no release of $repository is marked latest: its latest release leads to $shown_text." \
				"pass the version to install, such as --version 0.2.0-alpha.1."
		fi
		say "version: $version, the latest release"
	fi
	tag="v$version"

	# The existing install against the version of this run, before anything is downloaded. The
	# same version with its unit installs nothing, and --start then starts a service that does
	# not run. An older one gives way only to --upgrade, after a backup. A newer one never gives
	# way: an older build does not open the files of a newer one.
	if [ -n "$installed" ]; then
		version_order "$installed" "$version"
		case $order in
		eq)
			if [ "$have_unit" = 1 ] && [ "$check_only" = 0 ]; then
				if [ "$start" = 1 ]; then
					say "tadoru $version is installed, so this run installs nothing"
					say "no file was downloaded, and no signature was checked"
					start_step same
					say "tadoru $version runs, and it answers"
					if [ "$start_started" = 1 ]; then
						say "where this was its first start, it wrote the configuration into $config_root, and a one-time setup token that this command prints:"
						say_command "cat $state_root/setup-token"
					fi
					exit 0
				fi
				say "tadoru $version is installed. Nothing changed."
				say "no file was downloaded, and no signature was checked"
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
			# A pre-release is for a test, so name the way across for it: the removal keeps the
			# roots, and a person takes it on purpose.
			case $installed in
			*-*)
				soft_fail 1 "tadoru $installed is installed, and it is newer than $version." \
					"an older build does not open the files of a newer one, so the script never goes back, also with --upgrade. $installed is a pre-release: to test $version, run sh tadoru-install.sh --uninstall, which keeps the roots, then sh tadoru-install.sh --version $version."
				;;
			*)
				soft_fail 1 "tadoru $installed is installed, and it is newer than $version." \
					"an older build does not open the files of a newer one, so the script never goes back, also with --upgrade. Install $installed or a newer version."
				;;
			esac
			;;
		esac
	fi

	# Fetch 2: the name of the archive of this machine, and SHA256SUMS first.
	archive="tadoru-$version-linux-$arch.tar.gz"
	if [ -n "$from" ]; then
		# The files are copied first, and every later step reads the copies, so another user who can
		# write the directory cannot change a file between the check and the use.
		[ -f "$from/SHA256SUMS" ] ||
			fail 3 "the directory $from has no file SHA256SUMS." "download SHA256SUMS of the release $tag into it, then run this again."
		sums_file="$work/SHA256SUMS"
		archive_file="$work/$archive"
		copy_in "$from/SHA256SUMS" "$sums_file" 0 1048576 ||
			fail 3 "$from/SHA256SUMS cannot be copied into the temporary directory $work: it must be a regular file of at most 1 MiB." \
				"check the file and that the temporary directory has room, then run this again."
	else
		sums_file="$work/SHA256SUMS"
		archive_file="$work/$archive"
		fetch -o "$sums_file" "$releases/download/$tag/SHA256SUMS" ||
			fetch_failed "$releases/download/$tag/SHA256SUMS"
	fi

	# Fetch 3: the signature of SHA256SUMS. The file is there only with the last HTTP status 200, and the
	# release has none only with 404. Anything else is a failed download, so a broken network never passes
	# for a release without a signature. The largest size is far above 64 bytes, because curl also holds the
	# page of a 404 to it.
	sig_url="$releases/download/$tag/SHA256SUMS.sig"
	sig_file="$work/SHA256SUMS.sig"
	sig_there=1
	if [ -z "$from" ]; then
		# An older curl makes no file for an empty answer.
		{ printf '' >"$sig_file"; } 2>/dev/null || work_failed
		sig_exit=0
		sig_code=$(fetch --max-filesize 1048576 -o "$sig_file" -w '%{http_code}' "$sig_url") || sig_exit=$?
		case $sig_exit/$sig_code in
		0/200) ;;
		22/404) sig_there=0 ;;
		*) fetch_failed "$sig_url" "" "$sig_code" ;;
		esac
	elif [ ! -e "$from/SHA256SUMS.sig" ] && [ ! -L "$from/SHA256SUMS.sig" ]; then
		sig_there=0
	elif ! copy_in "$from/SHA256SUMS.sig" "$sig_file" 0 64 && [ "$((${copy_size:-0}))" != 65 ]; then
		# A 65th byte is a file that is too large, which the size below refuses.
		fail 3 "$from/SHA256SUMS.sig cannot be copied into the temporary directory $work: it must be a regular file of 64 bytes." \
			"check the file and that the temporary directory has room, then run this again."
	fi
	if [ "$sig_there" = 0 ]; then
		signature_missing
	else
		if [ ! -r "$sums_file" ] || [ ! -r "$sig_file" ] || ! sig_size=$(wc -c <"$sig_file" 2>/dev/null); then
			work_failed
		fi
		sig_size=$((sig_size))
		if [ "$sig_size" != 64 ]; then
			[ "$sig_size" -lt 64 ] || sig_size="more than 64"
			fail 4 "SHA256SUMS.sig of $tag has $sig_size bytes, and a signature has 64." \
				"the file is damaged or was changed. Nothing was installed. Run the line again, and do not install this release where it stays so."
		fi
		check_signature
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
	elif [ ! -f "$from/$archive" ]; then
		fail 3 "the directory $from has no file $archive." "download $archive of the release $tag into it, then run this again."
	else
		copy_in "$from/$archive" "$archive_file" 1 536870912 ||
			fail 3 "$from/$archive cannot be copied into the temporary directory $work: it must be a regular file of 1 byte to 512 MiB." \
				"check the file and that the temporary directory has room, then run this again."
	fi
	actual=$(sha256sum <"$archive_file" 2>/dev/null) || actual=""
	actual=${actual%%' '*}
	if [ "$actual" != "$sum" ]; then
		fail 4 "the SHA-256 of $archive is ${actual:-unknown}, and SHA256SUMS says $sum." \
			"the download is damaged or was changed. Nothing was installed. Run the line again."
	fi
	say "checksum: $archive matches SHA256SUMS"

	# Fetch 5: the form of the archive, before anything is unpacked. It holds exactly the four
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

	# Fetch 6: the binary runs here and prints the version line of the release, before anything
	# is written outside the temporary directory. A shell that cannot run a program exits 126,
	# which a temporary directory on a file system mounted noexec gives, or bash for a binary of
	# another machine. A code above 128 is a signal that stopped it: 128 and the signal in dash
	# and bash, 256 and the signal in ksh. The command substitution runs without `set -e`: bash in
	# POSIX mode keeps it there, and then gives 1 in place of 126. Its standard error is closed
	# first, so a line of the shell about the signal does not reach the terminal. The last `exit`
	# keeps that line in the substitution: without it, dash runs timeout in place of the
	# substitution, and the outer shell, whose standard error is open, writes the line.
	set +e
	said=$(exec 2>/dev/null; timeout 30 "$unpack/tadoru" --version </dev/null; exit)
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
		# The installer writes the unit before it renames the binary, so a stop leaves the new unit
		# with the old binary, and a run with --upgrade installs again.
		if [ -n "$installed" ] && [ "$installed" != "$version" ]; then
			fail 5 "the install step ($step_text) of $archive exited $install_code, during the upgrade from $installed." \
				"it can have left the new unit in $unit_file with the old $binary_dir/tadoru. Fix what the lines above name, then run this again with --upgrade, which installs again while the binary is the old one."
		fi
		fail 5 "the install step ($step_text) of $archive exited $install_code." \
			"it can have left a part of the install: the account, the roots, $binary_dir/tadoru or the unit. Fix what the lines above name, then run this again: the installer is safe to run twice."
	fi

	# With --start, the start, and the command that prints the setup token of a new install. That
	# command also comes before the start: the wait can end before the server answers, and a second run
	# then finds a service that runs and names no token.
	if [ "$start" = 1 ]; then
		say "tadoru $version is installed. --start enables the service, and starts it or restarts it"
		if [ -z "$installed" ] || [ "$installed" = "$version" ]; then
			say "the first start writes a one-time setup token. This command prints it once the server runs, also where this script stops before that:"
			say_command "cat $state_root/setup-token"
		fi
		start_step restart
		say "tadoru $version runs, and it answers"
		if [ -z "$installed" ] || [ "$installed" = "$version" ]; then
			say "out of the box the server answers on 127.0.0.1:5300 and forwards nothing. Name the address of this machine in $config_root/node.toml to answer the rest of your network."
			say "the first start writes the configuration into $config_root, and a one-time setup token that this command prints:"
			say_command "cat $state_root/setup-token"
		fi
		exit 0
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
}

tadoru_install "$@"
