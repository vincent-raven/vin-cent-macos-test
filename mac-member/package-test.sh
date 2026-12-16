#!/bin/bash
set -Eeuo pipefail
trap 'echo "::error title=Mac Member Node test::Failed at package-test.sh line $LINENO"' ERR
arch=$1
[[ $(uname -s) == Darwin && $(uname -m) == "$arch" && $(id -u) != 0 ]]
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
root=$PWD
work=$(mktemp -d "$RUNNER_TEMP/vin-member.XXXXXXXX")
core="VIN-CENT-1.0.0-regtest-core-$arch.pkg"
sum=$(awk -v f="$core" '$2==f {print $1}' mac-member/core-SHA256SUMS)
[[ ${#sum} == 64 ]]
(cd core-download && printf '%s  %s\n' "$sum" "$core" | shasum -a 256 -c -)
pkgutil --expand-full "$root/core-download/$core" "$work/expanded"
app="$work/payload/Applications/VIN-CENT Member Node.app"
installed="/Applications/VIN-CENT Member Node.app"
res="$app/Contents/Resources"
mkdir -p "$(dirname "$app")" "$root/member-results"
osacompile -o "$app" mac-member/window.applescript
plutil -replace CFBundleIdentifier -string io.dyov.vin-cent.member-regtest.app "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string 1.0.0 "$app/Contents/Info.plist"
install -m 755 mac-member/node-control "$res/node-control"
install -m 755 mac-member/pair-client "$res/pair-client"
for exe in vin-centd vin-cent-cli; do
    binary=$(find "$work/expanded" -type f -name "$exe")
    test -f "$binary"
    xcrun lipo "$binary" -verify_arch "$arch"
    install -m 755 "$binary" "$res/$exe"
done
icons="$work/member.iconset"
mkdir "$icons"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        suffix=''
        if [[ $scale == 2 ]]; then suffix=@2x; fi
        pixels=$((size*scale))
        sips -z "$pixels" "$pixels" assets/brand/vin-cent-coin.png --out "$icons/icon_${size}x${size}${suffix}.png" >/dev/null
    done
done
iconutil -c icns "$icons" -o "$res/member.icns"
plutil -replace CFBundleIconFile -string member.icns "$app/Contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
pkg="$root/member-results/VIN-CENT-Member-Node-1.0.0-regtest-$arch-pairing-test.pkg"
pkgbuild --root "$work/payload" --install-location / --identifier io.dyov.vin-cent.member-regtest.pairing-test --version 1.0.0 "$pkg"
sudo /usr/sbin/installer -pkg "$pkg" -target /
ctl="$installed/Contents/Resources/node-control"
for exe in vin-centd vin-cent-cli; do cmp "$res/$exe" "$installed/Contents/Resources/$exe"; done
job="gui/$(id -u)/io.dyov.vin-cent.member-regtest"
plist="$HOME/Library/LaunchAgents/io.dyov.vin-cent.member-regtest.plist"
launchctl print "gui/$(id -u)" >/dev/null
[[ $("$ctl" status) == Stopped ]]
trap '"$ctl" stop >/dev/null 2>&1 || true' EXIT
"$ctl" start
[[ $("$ctl" status) == Running ]]
[[ $(plutil -extract RunAtLoad raw -o - "$plist") == true ]]
launchctl print "$job" >/dev/null
"$ctl" stop
[[ $("$ctl" status) == Stopped && ! -e "$plist" ]]
if launchctl print "$job" >/dev/null 2>&1; then exit 1; fi
"$ctl" start
[[ $("$ctl" status) == Running ]]
"$ctl" stop
[[ $("$ctl" status) == Stopped ]]
cmp mac-member/pair-client "$installed/Contents/Resources/pair-client"
python3 mac-member/test-pair.py "$installed/Contents/Resources/pair-client"
osadecompile "$installed/Contents/Resources/Scripts/main.scpt" >/dev/null
open "$installed"
for i in {1..20}; do
    if pgrep -f "^$installed/Contents/MacOS/applet( |$)" >/dev/null; then break; fi
    sleep 1
done
pgrep -f "^$installed/Contents/MacOS/applet( |$)" >/dev/null
cd "$root/member-results"
shasum -a 256 "$(basename "$pkg")" > SHA256SUMS
shasum -a 256 -c SHA256SUMS
echo "PASS - $arch installed app launches; Start, startup setting, Stop and restart verified."
