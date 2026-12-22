#!/bin/sh
#
# Writes the Homebrew formula of a release to standard output.
#
#   packaging/release/homebrew-formula.sh VERSION SUMS [BASE]
#
# VERSION is the version of the release, SUMS its SHA256SUMS, and BASE the address of the directory
# that holds its archives. Without BASE, it is the address of the published release. The formula
# takes each digest from SUMS, so Homebrew installs only the bytes that the release was tested
# with. It refuses a SUMS that does not name each archive once.

set -eu

fail() {
	echo "homebrew-formula.sh: $*" >&2
	exit 1
}

[ $# -eq 2 ] || [ $# -eq 3 ] || fail "usage: homebrew-formula.sh VERSION SUMS [BASE]"
version=$1
sums=$2
base=${3:-https://github.com/bitcldr/tadoru/releases/download/v$version}

# The version goes into Ruby text, so it holds the bytes of a release version alone.
case $version in
'' | *[!0-9A-Za-z.-]*) fail "'$version' is not the version of a release" ;;
esac
case $base in
*[!0-9A-Za-z.:/_-]*) fail "'$base' is not an address that a formula can hold" ;;
esac
[ -f "$sums" ] || fail "there is no file $sums"

# The digest of the archive of one target, from its one line.
digest() {
	name="tadoru-$version-$1.tar.gz"
	found=$(awk -v name="$name" '$2 == name { print $1 }' "$sums")
	case $found in
	*[!0-9a-f]*) fail "SHA256SUMS does not name $name once" ;;
	esac
	[ "${#found}" -eq 64 ] || fail "SHA256SUMS does not name $name once"
	printf '%s\n' "$found"
}
macos_arm64=$(digest macos-arm64)
linux_arm64=$(digest linux-arm64)
linux_amd64=$(digest linux-amd64)

# The first address is the one of macOS, and `on_linux` puts its own in its place. So an Intel Mac,
# which has no build, reads a formula with an address, and `depends_on` tells the person why it does
# not install. The service raises its limit of open files to that of the systemd unit, because launchd
# and systemd give a service of a user far less.
cat <<EOF2
class Tadoru < Formula
  desc "DNS server for a home network that blocks ads and serves local names"
  homepage "https://tadorudns.com"
  url "$base/tadoru-$version-macos-arm64.tar.gz"
  version "$version"
  sha256 "$macos_arm64"
  license "Apache-2.0"

  on_macos do
    depends_on arch: :arm64
    depends_on macos: :ventura
  end

  on_linux do
    on_arm do
      url "$base/tadoru-$version-linux-arm64.tar.gz"
      sha256 "$linux_arm64"
    end
    on_intel do
      url "$base/tadoru-$version-linux-amd64.tar.gz"
      sha256 "$linux_amd64"
    end
  end

  def install
    bin.install "tadoru"
    (libexec/"tadoru-service").write <<~SH
      #!/bin/sh
      ulimit -n 16384
      exec "#{opt_bin}/tadoru" --data-dir "#{var}/tadoru" --runtime-dir "#{var}/tadoru/run"
    SH
    chmod 0755, libexec/"tadoru-service"
  end

  def caveats
    <<~EOS
      The service keeps its configuration and its state in:
        #{var}/tadoru
      After its first start, this file holds the one-time setup token:
        #{var}/tadoru/state/setup-token
      A command needs the same directories, for example:
        tadoru health --data-dir #{var}/tadoru --runtime-dir #{var}/tadoru/run
      The service answers on 127.0.0.1:5300. It runs as your user, which cannot use port 53.
    EOS
  end

  service do
    run opt_libexec/"tadoru-service"
    keep_alive successful_exit: false
    throttle_interval 10
    log_path var/"log/tadoru.log"
    error_log_path var/"log/tadoru.log"
  end

  test do
    assert_match "tadoru #{version} (", shell_output("#{bin}/tadoru --version")
  end
end
EOF2
