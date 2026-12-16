#!/usr/bin/env bash
set -euo pipefail
src=$1
arch=$2
rev=99133fe12df3d2227b037842ec240e15d6e91034
[[ "$(uname -s)" == Darwin && "$(uname -m)" == "$arch" && "$(id -u)" != 0 ]]
[[ "$(git -C "$src" rev-parse HEAD)" == "$rev" ]]
testdir=$(cd "$(dirname "$0")" && pwd)
if [[ ${GITHUB_ACTIONS:-} == true ]]; then echo "::add-matcher::$testdir/compiler-errors.json"; fi
out="$PWD/mac-test-results"
scratch=$(mktemp -d "${RUNNER_TEMP:?}/vin-macos.XXXXXXXX")
mkdir -p "$out" "$scratch/build" "$scratch/payload"
cd "$src"
git apply "$testdir/darwin-builder.patch"
case "$arch" in
  x86_64) cpu=x86_64; minimum=10.14 ;;
  arm64) cpu=aarch64; minimum=11.0 ;;
  *) echo "Unexpected runner architecture: $arch"; exit 1 ;;
esac
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
test -d "$SDKROOT"
export MACOSX_DEPLOYMENT_TARGET="$minimum"
echo "=== Native build environment ==="
sw_vers
xcrun clang --version
xcrun --sdk macosx --show-sdk-version
df -h "$scratch"

missing=()
for tool in autoconf automake libtool pkgconf make; do
    if ! brew list --versions "$tool" >/dev/null 2>&1; then missing+=("$tool"); fi
done
if (( ${#missing[@]} )); then brew install "${missing[@]}"; fi
export PATH="$(brew --prefix make)/libexec/gnubin:$(brew --prefix libtool)/libexec/gnubin:$PATH"
triple="$cpu-apple-darwin$(uname -r | cut -d. -f1)"
host=$(sh depends/config.sub "$triple")
echo "=== Build pinned dependencies for $host ==="
gmake -C depends -j2 BUILD="$host" HOST="$host" NO_QT=1 darwin_native_packages= \
    darwin_CPPFLAGS=-D_LIBCPP_ENABLE_CXX17_REMOVED_UNARY_BINARY_FUNCTION \
    "openssl_config_opts_${cpu}_darwin=darwin64-${arch}-cc AR=$(xcrun -f ar) RANLIB=$(xcrun -f ranlib)" \
    "bdb_cflags_darwin=-Wno-error=implicit-int -Wno-error=implicit-function-declaration" \
    OSX_SDK="$SDKROOT" OSX_MIN_VERSION="$minimum"

prefix="$src/depends/$host"
export CONFIG_SITE="$prefix/share/config.site"
test -s "$CONFIG_SITE" || { echo "STOP - depends did not produce $CONFIG_SITE"; exit 1; }
# A previous release config named this absolute wrapper even when it was absent.
if grep -q 'native/bin/ccache' "$CONFIG_SITE" && [[ ! -x "$prefix/native/bin/ccache" ]]; then
    command -v ccache >/dev/null || brew install ccache
    mkdir -p "$prefix/native/bin"
    ln -sfn "$(command -v ccache)" "$prefix/native/bin/ccache"
fi
bash ./autogen.sh
cd "$scratch/build"
"$src/configure" --build="$host" --host="$host" --prefix="$prefix" \
    --without-gui --disable-tests --disable-bench
gmake -C src -j2 xcoind xcoin-cli
install -m 755 src/xcoind "$scratch/payload/vin-centd"
install -m 755 src/xcoin-cli "$scratch/payload/vin-cent-cli"
for exe in "$scratch"/payload/*; do
    xcrun lipo -verify_arch "$arch" "$exe"
    otool -L "$exe"
    # The test package contains only these two programs. Other dylibs must be supplied by macOS.
    otool -L "$exe" | awk 'NR>1 && $1 !~ /^\/(usr\/lib|System\/Library)\// {print "Unbundled dependency:", $0; bad=1} END {exit bad}'
done
# Use a dedicated core-test install path on the disposable runner.
dest="/Library/Application Support/VIN-CENT/CorePackageTest"
pkg="$out/VIN-CENT-1.0.0-regtest-core-$arch.pkg"
pkgbuild --root "$scratch/payload" --install-location "$dest" \
    --identifier io.dyov.vin-cent.regtest.coretest --version 1.0.0 "$pkg"
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
    echo "STOP - automatic installation is for the disposable hosted test runner."; exit 1;
}
sudo /usr/sbin/installer -pkg "$pkg" -target /
for exe in vin-centd vin-cent-cli; do cmp "$scratch/payload/$exe" "$dest/$exe"; done
python3 "$testdir/smoke.py" "$dest" "$scratch"
cd "$out"
shasum -a 256 "$(basename "$pkg")" > SHA256SUMS
shasum -a 256 -c SHA256SUMS
echo "PASS - $arch core package installed and tested on $(sw_vers -productVersion)"
