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
plutil -insert CFBundleURLTypes -json '[{"CFBundleURLName":"io.dyov.vin-cent.member-regtest","CFBundleURLSchemes":["vin-cent"],"CFBundleTypeRole":"Viewer"}]' "$app/Contents/Info.plist"
install -m 755 mac-member/member-presence "$res/member-presence"
label=io.dyov.vin-cent.member-regtest.presence
agent="$work/payload/Library/LaunchAgents/$label.plist"
mkdir -p "$(dirname "$agent")"
plutil -create xml1 "$agent"
plutil -insert Label -string "$label" "$agent"
plutil -insert ProgramArguments -array "$agent"
plutil -insert ProgramArguments.0 -string "$installed/Contents/Resources/member-presence" "$agent"
plutil -insert LimitLoadToSessionType -string Aqua "$agent"
plutil -insert RunAtLoad -bool YES "$agent"
plutil -insert KeepAlive -bool YES "$agent"
chmod 644 "$agent"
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
pkg="$root/member-results/VIN-CENT-Member-Node-1.0.0-regtest-$arch-menu-test.pkg"
pkgbuild --scripts "$root/mac-member/pkg-scripts" --ownership recommended --root "$work/payload" --install-location / --identifier io.dyov.vin-cent.member-regtest.menu-test --version 1.0.0 "$pkg"
sudo /usr/sbin/installer -pkg "$pkg" -target /
ctl="$installed/Contents/Resources/node-control"
for exe in vin-centd vin-cent-cli; do cmp "$res/$exe" "$installed/Contents/Resources/$exe"; done
job="gui/$(id -u)/io.dyov.vin-cent.member-regtest"
plist="$HOME/Library/LaunchAgents/io.dyov.vin-cent.member-regtest.plist"
launchctl print "gui/$(id -u)" >/dev/null
[[ $("$ctl" status) == Stopped ]]
python3 mac-member/test-presence.py stopped
trap '"$ctl" stop >/dev/null 2>&1 || true' EXIT
"$ctl" start
[[ $("$ctl" status) == Running ]]
[[ $(plutil -extract RunAtLoad raw -o - "$plist") == true ]]
launchctl print "$job" >/dev/null
python3 mac-member/test-presence.py running
"$ctl" stop
[[ $("$ctl" status) == Stopped && ! -e "$plist" ]]
if launchctl print "$job" >/dev/null 2>&1; then exit 1; fi
"$ctl" start
[[ $("$ctl" status) == Running ]]
"$ctl" stop
[[ $("$ctl" status) == Stopped ]]
python3 mac-member/test-presence.py stopped
cmp mac-member/pair-client "$installed/Contents/Resources/pair-client"
python3 mac-member/test-pair.py "$installed/Contents/Resources/pair-client"
# Exercise the installed helper's linked response in this disposable runner account.
pair_dir="$HOME/Library/Application Support/VIN-CENT/Member-Regtest/data/meco-regtest"
(
    umask 077
    set -C
    printf '%064d' 1 > "$pair_dir/dyov.io.credential"
    printf '1' > "$pair_dir/dyov.io.account"
)
"$ctl" start
python3 mac-member/test-presence.py running 1
"$ctl" stop
python3 mac-member/test-presence.py stopped 1
osadecompile "$installed/Contents/Resources/Scripts/main.scpt" >/dev/null
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$installed"
open 'vin-cent://open'
for i in {1..20}; do
    if pgrep -f "^$installed/Contents/MacOS/applet( |$)" >/dev/null; then break; fi
    sleep 1
done
pgrep -f "^$installed/Contents/MacOS/applet( |$)" >/dev/null
cd "$root/member-results"
shasum -a 256 "$(basename "$pkg")" > SHA256SUMS
shasum -a 256 -c SHA256SUMS
echo "PASS - $arch installed app launches; Start, startup setting, Stop and restart verified."
