#!/usr/bin/env bash
# Builds the bordercrypt devbench XCTest package for Google Cloud's Developer
# Device Platform (runs on macOS with Xcode; `xcodegen` is installed with
# Homebrew if missing).
#
# Same app as build.sh, built by xcodebuild as the host of one XCTest
# (Tests/DevbenchTests.swift) that runs the suite. Nothing is signed by
# xcodebuild (no Apple developer account needed); every bundle is ad-hoc
# signed afterwards, the app with development-style entitlements, which the
# service's re-signing accepts.
#
# Output: build/devbench-xctest.zip  (Debug-iphoneos/ + the .xctestrun file,
# the package format of Firebase Test Lab and Device Run).
set -euo pipefail
cd "$(dirname "$0")"

echo "==> Rust staticlib (aarch64-apple-ios, release)"
(cd ../harness && cargo build --release --target aarch64-apple-ios --lib)

command -v xcodegen >/dev/null 2>&1 || { echo "==> brew install xcodegen"; HOMEBREW_NO_AUTO_UPDATE=1 brew install xcodegen; }

rm -rf build/dd build/xcodegen build/devbench-xctest.zip devbench.xcodeproj
mkdir -p build/xcodegen

echo "==> xcodegen"
xcodegen generate --spec project.yml --quiet

echo "==> xcodebuild build-for-testing (unsigned)"
xcodebuild build-for-testing \
    -project devbench.xcodeproj -scheme devbench \
    -destination 'generic/platform=iOS' \
    -derivedDataPath build/dd \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
    -quiet

PRODUCTS=build/dd/Build/Products
APP="$PRODUCTS/Debug-iphoneos/devbench.app"
XCTESTRUN="$(ls "$PRODUCTS"/*.xctestrun | head -1)"
[ -d "$APP" ] && [ -f "$XCTESTRUN" ] || { echo "build products missing" >&2; exit 1; }

echo "==> verify platform/SDK of the Mach-O and that the harness is linked statically"
xcrun vtool -show-build "$APP/devbench" | grep -q 'platform IOS' || { echo "binary is not built for iOS" >&2; exit 1; }
for bin in "$APP/devbench" "$APP/PlugIns/devbenchTests.xctest/devbenchTests"; do
    if otool -L "$bin" | grep -q libdevbench; then
        echo "$bin links libdevbench.dylib instead of the static archive" >&2; exit 1
    fi
done

echo "==> ad-hoc codesign (nested bundles first, then the app with entitlements)"
cat > build/entitlements.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>application-identifier</key>
    <string>A1B2C3D4E5.org.bordercrypt.devbench</string>
    <key>com.apple.developer.team-identifier</key>
    <string>A1B2C3D4E5</string>
    <key>get-task-allow</key>
    <true/>
</dict>
</plist>
EOF
find "$APP" -depth \( -name '*.framework' -o -name '*.dylib' -o -name '*.xctest' \) -print0 |
    while IFS= read -r -d '' item; do codesign --force --sign - "$item"; done
codesign --force --sign - --entitlements build/entitlements.plist "$APP"
codesign --verify --deep --verbose=1 "$APP"

echo "==> package"
(cd "$PRODUCTS" && zip -q -r "$OLDPWD/build/devbench-xctest.zip" Debug-iphoneos "$(basename "$XCTESTRUN")" -x '*.dSYM/*')
unzip -l build/devbench-xctest.zip | tail -1
echo "==> done: $(pwd)/build/devbench-xctest.zip"
