#!/bin/sh
#
# The guards, the recovery and the cleanup of the jobs that test a release on the self-hosted runner.
# See "The self-hosted runner" in docs/18-ops-polish/01-packaging-final.md.
#
#   packaging/runner.sh tools NAME...            each NAME is on the PATH
#   packaging/runner.sh disk MIN_GB DIR...       the file system of each DIR has MIN_GB free
#   packaging/runner.sh recover                  remove what a test left, then check that nothing is left
#   packaging/runner.sh foreign                  refuse an object with a name of the tests that no test made
#   packaging/runner.sh ports PORT...            no listener holds a PORT on the loopback or a wildcard
#   packaging/runner.sh host                     sudo without a password, and a running systemd
#   packaging/runner.sh claim                    mark the next install as one that a test made
#   packaging/runner.sh disposable               make the marker of a disposable host, as a test
#   packaging/runner.sh tmpfs MB                 mount a tmpfs of MB for the tests, and print its path
#   packaging/runner.sh emulation IMAGE          the runner runs arm64 programs under QEMU
#   packaging/runner.sh cargo-config TOP         no cargo configuration outside the checkout TOP
#   packaging/runner.sh builders PREFIX CURRENT  remove the old BuildKit builders of the release
#
# A test made a Docker object where the object carries the label key `org.tadoru.test`, or where
# it is a tag of the repository `tadoru-test`. A test made the install of the service where the
# marker /etc/tadoru-packaging-test is there. A test made the marker of a disposable host where
# its record is in /var/lib/tadoru-root-tests, and a test made the tmpfs mounted on
# /var/lib/tadoru-root-tests/small-tmpfs. Only the job root-tests of scheduled.yml uses that
# directory, and the unit tadoru-root-tests.scope runs its tests. The script removes nothing else,
# and never removes an object by its name alone. A refusal prints `::error::` lines and exits 1. A
# query of Docker,
# systemd, ss or df that fails is a refusal too, never an empty answer.
#
# TEST_LABEL is the label of the job, `org.tadoru.test=<run>.<attempt>.<job>`. TADORU_RUNNER_ROOT
# goes in front of each path of the file system. It is empty on the runner, and only the tests of
# tadoru/tests/packaging.rs set it.

set -u

root=${TADORU_RUNNER_ROOT:-}
key=org.tadoru.test
repository=tadoru-test
marker="$root/etc/tadoru-packaging-test"
# The marker of decision 822, which allows the destructive host tests, and the directory of the
# root tests: the record that a test made that marker, and the mount point of the small tmpfs. The
# paths are fixed, so a recovery finds what a killed job left.
disposable="$root/etc/tadoru-disposable-test-host"
scratch="$root/var/lib/tadoru-root-tests"
record="$scratch/disposable-test-host"
tmpfs="$scratch/small-tmpfs"
# The transient unit that runs the root tests and every process that they start. The job root-tests
# alone starts it, with `systemd-run --scope --unit=tadoru-root-tests`, and only after it made the
# directory above. A recovery stops it by this exact name before it unmounts the tmpfs.
tests_unit=tadoru-root-tests.scope
# The owner of the directories /etc and /var/lib. It is root on the runner, and only the tests of
# tadoru/tests/packaging.rs set another one.
owner=${TADORU_RUNNER_OWNER:-0}
# The paths that the install of the job `unit` writes, and the file that its change through the
# socket writes.
paths="/etc/systemd/system/tadoru.service /etc/systemd/system/multi-user.target.wants/tadoru.service /usr/bin/tadoru /usr/bin/tadoru.new /etc/tadoru /var/lib/tadoru /run/tadoru /tmp/server.toml"
# The names that the test jobs give their containers and their volumes.
containers="tadoru tadoru-host tadoru-53 tadoru-arm64 tadoru-source"
volumes="tadoru-data tadoru-arm64-data tadoru-source-data"

error() {
    printf '::error::%s\n' "$*"
}

fail() {
    error "$@"
    exit 1
}

# Whether a label value read from Docker is there. A missing key reads as empty or `<no value>`.
labelled() {
    [ -n "$1" ] && [ "$1" != "<no value>" ]
}

# Reads the label of the container or volume ($1) named $2 into `label`. The status is 0 where
# Docker read it, 1 where the object is not there, and 2 where Docker failed, which it reports.
# The label is the standard output alone: Docker can print a warning on its error output and
# still answer.
read_label() {
    if [ "$1" = container ]; then
        set -- container "$2" "{{ index .Config.Labels \"$key\" }}"
    else
        set -- volume "$2" "{{ index .Labels \"$key\" }}"
    fi
    label=
    if said=$(docker "$1" inspect --format "$3" "$2" 2>/dev/null); then
        label=$said
        return 0
    fi
    said=$(docker "$1" inspect --format "$3" "$2" 2>&1 >/dev/null)
    case "$said" in
    *[Nn]"o such"*) return 1 ;;
    esac
    error "docker cannot inspect the $1 $2: $said"
    return 2
}

# The labelled containers, the labelled volumes and the tags of the tests, into `listed`. The
# status is 1 where Docker failed, which it reports.
list_containers() {
    listed=$(docker ps -aq --filter "label=$key") || {
        error "docker cannot list the containers of the tests"
        return 1
    }
}

list_volumes() {
    listed=$(docker volume ls -q --filter "label=$key") || {
        error "docker cannot list the volumes of the tests"
        return 1
    }
}

list_tags() {
    said=$(docker image ls --format '{{.Repository}}:{{.Tag}}' "$repository") || {
        error "docker cannot list the images of the tests"
        return 1
    }
    listed=
    for tag in $said; do
        case "$tag" in
        *:"<none>") ;;
        *) listed="$listed $tag" ;;
        esac
    done
}

# The state of the unit tadoru.service: `load` (`not-found` where no unit is there), `enablement`
# and `activity`. The status is 1 where systemctl failed, which it reports.
unit_state() {
    said=$(systemctl show tadoru.service --property=LoadState --property=UnitFileState \
        --property=ActiveState 2>/dev/null) || {
        error "systemctl cannot show tadoru.service"
        return 1
    }
    load=$(printf '%s\n' "$said" | sed -n 's/^LoadState=//p')
    enablement=$(printf '%s\n' "$said" | sed -n 's/^UnitFileState=//p')
    activity=$(printf '%s\n' "$said" | sed -n 's/^ActiveState=//p')
    [ -n "$load" ] || {
        error "systemctl gives no state of tadoru.service"
        return 1
    }
}

# Whether the name $1 is in the database $2 of getent. The status is 0 where it is, 1 where it is
# not, and 2 where getent failed, which it reports.
known() {
    getent "$2" "$1" >/dev/null 2>&1
    case $? in
    0) return 0 ;;
    2) return 1 ;;
    *)
        error "getent cannot read the $2 database"
        return 2
        ;;
    esac
}

tools() {
    missing=0
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || {
            error "$tool is missing on this runner"
            missing=1
        }
    done
    [ "$missing" = 0 ] || exit 1
}

disk() {
    [ $# -ge 2 ] || fail "usage: runner.sh disk MIN_GB DIR..."
    floor=$1
    shift
    case "$floor" in
    '' | *[!0-9]*) fail "runner.sh disk: '$floor' is not a number of GB" ;;
    esac
    low=0
    for dir in "$@"; do
        said=$(df -Pk "$dir") || fail "runner.sh disk: df cannot read $dir"
        free=$(printf '%s\n' "$said" | awk 'NR == 2 { print $4 }')
        case "$free" in
        '' | *[!0-9]*) fail "runner.sh disk: no free space for $dir" ;;
        esac
        if [ "$free" -lt $((floor * 1024 * 1024)) ]; then
            error "the file system of $dir has $((free / 1024 / 1024)) GB free, and this job needs $floor GB"
            low=1
        fi
    done
    if [ "$low" = 1 ]; then
        error "clear space by hand: docker image prune, docker builder prune, rm -rf ~/.cargo/registry/cache"
        exit 1
    fi
}

# The Docker objects of the tests. Each removal is tried, and an object that is gone counts as
# removed. The label is read again right before each removal.
recover_docker() {
    if list_containers; then
        for id in $listed; do
            read_label container "$id" || continue
            labelled "$label" || continue
            if ! docker rm -f -v "$id" >/dev/null; then
                if read_label container "$id"; then
                    error "the container $id of a test ($label) cannot be removed"
                fi
            fi
        done
    fi
    if list_volumes; then
        for volume in $listed; do
            read_label volume "$volume" || continue
            labelled "$label" || continue
            if ! docker volume rm -f "$volume" >/dev/null; then
                if read_label volume "$volume"; then
                    error "the volume $volume of a test ($label) cannot be removed"
                fi
            fi
        done
    fi
    if list_tags; then
        for tag in $listed; do
            docker image rm "$tag" >/dev/null || error "the image $tag of a test cannot be removed"
        done
    fi
}

# What a test left in Docker. Each object is named. A listing that fails counts as left.
left_docker() {
    if list_containers; then
        for id in $listed; do
            error "a container of a test is left: $id"
        done
    fi
    if list_volumes; then
        for volume in $listed; do
            error "a volume of a test is left: $volume"
        done
    fi
    if list_tags; then
        for tag in $listed; do
            error "an image of a test is left: $tag"
        done
    fi
}

# What is left of an install of the service: the paths, the account, the group and a unit
# tadoru.service of any place, loaded, enabled or running. Each part is named, and the status is
# 1 where one is there or where a query failed.
left_install() {
    status=0
    for path in $paths; do
        if [ -e "$root$path" ] || [ -L "$root$path" ]; then
            error "$path is there"
            status=1
        fi
    done
    for database in passwd group; do
        known tadoru "$database"
        case $? in
        0)
            error "the $database entry tadoru is there"
            status=1
            ;;
        2) status=1 ;;
        esac
    done
    if unit_state; then
        if [ "$load" != not-found ] || [ -n "$enablement" ] || [ "$activity" = active ]; then
            error "the unit tadoru.service is there: $load, ${enablement:-no file state}, $activity"
            status=1
        fi
    else
        status=1
    fi
    return "$status"
}

# The install that a test made. Each step is tried, whatever the others did. A unit, a file, an
# account or a group that is gone counts as removed. The marker goes only after an inspection
# finds nothing.
recover_install() {
    [ -e "$marker" ] || return 0
    sudo -n true 2>/dev/null || fail "a test install is left, and this job has no sudo to remove it"
    if ! sudo systemctl stop tadoru && systemctl is-active --quiet tadoru; then
        error "the service tadoru does not stop"
    fi
    if ! sudo systemctl disable tadoru && systemctl is-enabled --quiet tadoru; then
        error "the service tadoru cannot be disabled"
    fi
    sudo rm -f "$root/etc/systemd/system/tadoru.service" || error "the unit file cannot be removed"
    sudo systemctl daemon-reload || error "systemd does not reload its units"
    if ! sudo systemctl reset-failed tadoru && systemctl is-failed --quiet tadoru; then
        error "the failed state of tadoru stays"
    fi
    sudo rm -f "$root/usr/bin/tadoru" "$root/usr/bin/tadoru.new" || error "the binary cannot be removed"
    for path in /etc/tadoru /var/lib/tadoru /run/tadoru /tmp/server.toml; do
        sudo rm -rf "$root$path" || error "$path cannot be removed"
    done
    known tadoru passwd
    case $? in
    0) sudo userdel tadoru || error "the account tadoru cannot be removed" ;;
    esac
    known tadoru group
    case $? in
    0) sudo groupdel tadoru || error "the group tadoru cannot be removed" ;;
    esac
}

# Whether a file system is mounted on the small tmpfs. The status is 0 where one is, 1 where none
# is, and 2 where the table of mounts cannot be read, which it reports.
mounted() {
    said=$(cat "$root/proc/self/mounts") || {
        error "the table of mounts cannot be read"
        return 2
    }
    printf '%s\n' "$said" | awk -v at="$tmpfs" '$2 == at { found = 1 } END { exit !found }'
}

# Whether the directory $1 is a directory of root and not a symbolic link. Each path that the
# root tests use is under such a directory, so no other user can put a link in its place.
# Otherwise it reports, and the status is 1.
owned_by_root() {
    if [ -L "$1" ] || [ ! -d "$1" ]; then
        error "$1 is not a directory, or it is a symbolic link"
        return 1
    fi
    # The third field of `ls -ldn` is the number of the owner.
    said=$(ls -ldn "$1") || {
        error "the owner of $1 cannot be read"
        return 1
    }
    [ "$(printf '%s\n' "$said" | awk '{ print $3 }')" = "$owner" ] || {
        error "$1 does not belong to root"
        return 1
    }
}

# Whether each path of the root tests that is there has the type that a test gives it: the
# directory of the root tests and the mount point are directories, the record and the marker are
# files, and none is a symbolic link. A path of another type is not a test's. Otherwise it reports,
# and the status is 1.
scratch_types() {
    owned_by_root "$(dirname "$disposable")" || return 1
    owned_by_root "$(dirname "$scratch")" || return 1
    for path in "$scratch" "$tmpfs" "$record" "$disposable"; do
        if [ -L "$path" ]; then
            error "$path is a symbolic link, and no test made it"
            return 1
        fi
    done
    if [ -e "$scratch" ]; then
        owned_by_root "$scratch" || return 1
    fi
    if [ -e "$tmpfs" ] && [ ! -d "$tmpfs" ]; then
        error "$tmpfs is not a directory, and no test made it"
        return 1
    fi
    for path in "$record" "$disposable"; do
        if [ -e "$path" ] && [ ! -f "$path" ]; then
            error "$path is not a file, and no test made it"
            return 1
        fi
    done
}

# The state of the unit of the root tests: `load` (`not-found` where no unit is there) and
# `activity`. The status is 1 where systemctl failed, which it reports.
tests_state() {
    said=$(systemctl show "$tests_unit" --property=LoadState --property=ActiveState 2>/dev/null) || {
        error "systemctl cannot show $tests_unit"
        return 1
    }
    load=$(printf '%s\n' "$said" | sed -n 's/^LoadState=//p')
    activity=$(printf '%s\n' "$said" | sed -n 's/^ActiveState=//p')
    [ -n "$load" ] || {
        error "systemctl gives no state of $tests_unit"
        return 1
    }
}

# Stops the unit of the root tests where it is loaded, and waits until it has no process left. A
# test that a cancel killed leaves the servers that it started in this unit, and a server on the
# tmpfs keeps it busy. The status is 1 where the unit still runs, which it reports.
stop_tests() {
    tests_state || return 1
    [ "$load" = loaded ] || return 0
    sudo systemctl stop "$tests_unit" || error "the unit $tests_unit cannot be stopped"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        tests_state || return 1
        case "$load:$activity" in
        not-found:* | *:inactive) return 0 ;;
        *:failed)
            # A failed unit keeps its name, and the next run of the tests could not use it.
            sudo systemctl reset-failed "$tests_unit" || {
                error "the failed unit $tests_unit cannot be reset"
                return 1
            }
            return 0
            ;;
        esac
        sleep 1
    done
    error "the unit $tests_unit still runs. Stop it by hand: sudo systemctl kill --signal=KILL $tests_unit"
    return 1
}

# What the root tests left: the marker of a disposable host that the record says a test made, the
# processes of the tests, and the small tmpfs. The marker goes first, since it allows the
# destructive tests, and before its record, so a marker never stays without its record. A marker
# with no record is not a test's, and stays. Then the unit of the tests stops, so no process of a
# test keeps the tmpfs busy. A tmpfs that stays mounted fails the recovery.
recover_scratch() {
    [ -e "$scratch" ] || [ -L "$scratch" ] || return 0
    sudo -n true 2>/dev/null || {
        error "what the root tests left is there, and this job has no sudo to remove it"
        return
    }
    scratch_types || return
    if [ -e "$record" ]; then
        sudo rm -f "$disposable" || error "the marker $disposable cannot be removed"
        if [ -e "$disposable" ]; then
            error "the marker $disposable stays"
            return
        fi
        sudo rm -f "$record" || {
            error "the record $record cannot be removed"
            return
        }
    fi
    stop_tests || return
    mounted
    case $? in
    0)
        # Only the tmpfs that the command tmpfs mounts goes. Another file system at this path is not a
        # test's, and it stays.
        printf '%s\n' "$said" | awk -v at="$tmpfs" '$1 == "tadoru-test-tmpfs" && $2 == at && $3 == "tmpfs" { found = 1 } END { exit !found }' || {
            error "a file system that no test made is mounted on $tmpfs"
            return
        }
        sudo umount "$tmpfs" || error "the tmpfs $tmpfs cannot be unmounted"
        mounted
        case $? in
        1) ;;
        0)
            error "the tmpfs $tmpfs stays mounted. Find what holds it with: sudo fuser -vm $tmpfs"
            return
            ;;
        *) return ;;
        esac
        ;;
    1) ;;
    *) return ;;
    esac
    if [ -d "$tmpfs" ]; then
        sudo rmdir "$tmpfs" || {
            error "$tmpfs is not empty, and no test made what is in it"
            return
        }
    fi
    sudo rmdir "$scratch" || error "$scratch holds a file that no test made"
}

recover() {
    out=$(
        recover_scratch
        recover_docker
        recover_install
        left_docker
        if [ -e "$marker" ]; then
            left_install
        fi
    )
    status=$?
    [ -z "$out" ] || printf '%s\n' "$out"
    case "$out" in
    *::error::*) status=1 ;;
    esac
    [ "$status" = 0 ] || exit 1
    if [ -e "$marker" ]; then
        sudo rm -f "$marker" || fail "the marker $marker cannot be removed"
    fi
    echo "recover: nothing of a test is left"
}

foreign() {
    refused=0
    for name in $containers; do
        read_label container "$name"
        case $? in
        0)
            if ! labelled "$label"; then
                error "a container named $name is there, and no test made it"
                refused=1
            fi
            ;;
        2) refused=1 ;;
        esac
    done
    for name in $volumes; do
        read_label volume "$name"
        case $? in
        0)
            if ! labelled "$label"; then
                error "a volume named $name is there, and no test made it"
                refused=1
            fi
            ;;
        2) refused=1 ;;
        esac
    done
    if [ ! -e "$marker" ] && ! left_install; then
        error "an install of tadoru is there, and no test made it"
        refused=1
    fi
    [ "$refused" = 0 ] || exit 1
}

# Each listener of the protocol (u or t), as its local address and port, into `listed`.
listeners() {
    said=$(ss -Hln"$1") || fail "ss cannot list the listeners"
    listed=$(printf '%s\n' "$said" | awk '{ print $4 }')
}

ports() {
    [ $# -ge 1 ] || fail "usage: runner.sh ports PORT..."
    held=0
    for port in "$@"; do
        for protocol in u t; do
            listeners "$protocol"
            for address in $listed; do
                # A listener bound to one device reads `address%device:port`.
                host=$(printf '%s' "${address%:*}" | sed 's/%.*//')
                case "$host" in
                127.0.0.1 | 0.0.0.0 | '*' | '[::]') ;;
                *) continue ;;
                esac
                if [ "${address##*:}" = "$port" ]; then
                    error "$address holds port $port ($protocol)"
                    held=1
                fi
            done
        done
    done
    [ "$held" = 0 ] || exit 1
}

host() {
    sudo -n true 2>/dev/null || fail "the runner user has no sudo without a password"
    first=$(ps -p 1 -o comm=)
    [ "$first" = systemd ] || fail "PID 1 is '$first', not systemd"
    state=$(systemctl is-system-running 2>/dev/null)
    case "$state" in
    running | degraded) ;;
    *) fail "systemd is '$state', not running or degraded" ;;
    esac
    # root runs them, through sudo, whose path has the directories of system programs.
    sudo -n sh -c 'command -v useradd && command -v userdel' >/dev/null \
        || fail "useradd or userdel is missing for root"
}

claim() {
    sudo touch "$marker" || fail "the marker $marker cannot be made"
}

# The record comes before the marker, so a job that is killed between the two leaves a record that
# a recovery removes, and never a marker without a record. A marker that is already there is not
# a test's: the recovery at the start of the job removed each marker that a test made.
disposable() {
    scratch_types || exit 1
    [ ! -e "$disposable" ] || fail "$disposable is there, and no test made it"
    sudo mkdir -p "$scratch" || fail "$scratch cannot be made"
    sudo touch "$record" || fail "the record $record cannot be made"
    sudo touch "$disposable" || fail "the marker $disposable cannot be made"
}

# The mount point is fixed, so a recovery finds a tmpfs that a killed job left. The tmpfs belongs
# to the user of the job, so the tests run without root.
tmpfs() {
    [ $# -eq 1 ] || fail "usage: runner.sh tmpfs MB"
    case "$1" in
    '' | *[!0-9]*) fail "runner.sh tmpfs: '$1' is not a number of MB" ;;
    esac
    # A size of 0 is a tmpfs with no limit, which a test that fills it would fill to the end of the
    # memory.
    if ! [ "$1" -ge 1 ] 2>/dev/null || ! [ "$1" -le 1024 ] 2>/dev/null; then
        fail "runner.sh tmpfs: '$1' is not from 1 to 1024 MB"
    fi
    scratch_types || exit 1
    mounted
    case $? in
    0) fail "a tmpfs is mounted on $tmpfs, and the recovery at the start of the job left it" ;;
    2) exit 1 ;;
    esac
    sudo mkdir -p "$tmpfs" || fail "$tmpfs cannot be made"
    sudo mount -t tmpfs -o "size=${1}m" tadoru-test-tmpfs "$tmpfs" || fail "a tmpfs cannot be mounted on $tmpfs"
    sudo chown "$(id -u):$(id -g)" "$tmpfs" || fail "$tmpfs cannot be given to the user of the job"
    echo "$tmpfs"
}

emulation() {
    [ $# -eq 1 ] || fail "usage: runner.sh emulation IMAGE"
    setup="this runner cannot run arm64 programs. Set up QEMU user emulation as 'The self-hosted runner' in docs/18-ops-polish/01-packaging-final.md says"
    entry="$root/proc/sys/fs/binfmt_misc/qemu-aarch64"
    [ -f "$entry" ] || fail "$setup: there is no $entry"
    [ "$(sed -n 1p "$entry")" = enabled ] || fail "$setup: qemu-aarch64 is not enabled"
    flags=$(sed -n 's/^flags: *//p' "$entry")
    case "$flags" in
    *F*) ;;
    *) fail "$setup: qemu-aarch64 has the flags '$flags', without F" ;;
    esac
    case "${TEST_LABEL:-}" in
    "$key="?*) ;;
    *) fail "TEST_LABEL is not a label $key=..." ;;
    esac
    machine=$(docker run --rm --label "$TEST_LABEL" --platform linux/arm64 "$1" uname -m)
    [ "$machine" = aarch64 ] || fail "$setup: an arm64 container says '$machine'"
}

cargo_config() {
    [ $# -eq 1 ] || fail "usage: runner.sh cargo-config TOP"
    top=$1
    found=0
    home=${CARGO_HOME:-$HOME/.cargo}
    for file in "$home/config" "$home/config.toml"; do
        if [ -e "$file" ] || [ -L "$file" ]; then
            error "$file is a cargo configuration outside the checkout"
            found=1
        fi
    done
    dir=$top
    while [ "$dir" != / ] && [ -n "$dir" ]; do
        dir=$(dirname "$dir")
        for file in "$dir/.cargo/config" "$dir/.cargo/config.toml"; do
            if [ -e "$file" ] || [ -L "$file" ]; then
                error "$file is a cargo configuration outside the checkout"
                found=1
            fi
        done
    done
    [ "$found" = 0 ] || exit 1
}

builders() {
    [ $# -eq 2 ] || fail "usage: runner.sh builders PREFIX CURRENT"
    status=0
    said=$(docker buildx ls --format '{{.Name}}') || fail "docker cannot list its builders"
    for name in $(printf '%s\n' "$said" | sed 's/^[\\_ ]*//; s/[ *]*$//'); do
        case "$name" in
        "$1"*) ;;
        *) continue ;;
        esac
        [ "$name" != "$2" ] || continue
        # A node of a builder is listed too, and its name is no builder.
        if ! found=$(docker buildx inspect "$name" 2>&1); then
            case "$found" in
            *"no builder"*) continue ;;
            esac
            error "docker cannot inspect the builder $name: $found"
            status=1
            continue
        fi
        if docker buildx rm --force "$name"; then
            echo "removed the builder $name"
        else
            error "the builder $name cannot be removed"
            status=1
        fi
    done
    [ "$status" = 0 ] || exit 1
}

[ $# -ge 1 ] || fail "usage: runner.sh tools|disk|recover|foreign|ports|host|claim|disposable|tmpfs|emulation|cargo-config|builders ..."
command=$1
shift
case "$command" in
tools) tools "$@" ;;
disk) disk "$@" ;;
recover) recover ;;
foreign) foreign ;;
ports) ports "$@" ;;
host) host ;;
claim) claim ;;
disposable) disposable ;;
tmpfs) tmpfs "$@" ;;
emulation) emulation "$@" ;;
cargo-config) cargo_config "$@" ;;
builders) builders "$@" ;;
*) fail "runner.sh: no command '$command'" ;;
esac
