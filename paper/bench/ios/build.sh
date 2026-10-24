#!/usr/bin/env bash
# Builds the bordercrypt devbench game-loop .ipa (runs on macOS with Xcode).
#
# No Xcode project needed: the Rust core is a static lib, the app is a single
# Swift file compiled with swiftc, and the bundle is assembled by hand with an
# ad-hoc code signature (Firebase Test Lab re-signs uploaded apps).
#
# Output: build/devbench.ipa
set -euo pipefail
cd "$(dirname "$0")"

echo "==> Rust staticlib (aarch64-apple-ios, release)"
(cd ../harness && cargo build --release --target aarch64-apple-ios --lib)

rm -rf build
mkdir -p build/Payload/devbench.app

echo "==> swiftc"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
case "$SDK" in *iPhoneOS*) ;; *) echo "not an iPhoneOS SDK: $SDK" >&2; exit 1;; esac
# The link step takes its sysroot from SDKROOT when the environment sets it
# (GitHub's macOS runners export the macOS SDK), which yields a binary built
# against the macOS SDK that Test Lab rejects; pin it to the iOS SDK.
SDKROOT="$SDK" swiftc -O -parse-as-library main.swift \
    -target arm64-apple-ios16.0 \
    -sdk "$SDK" \
    ../harness/target/aarch64-apple-ios/release/libdevbench.a \
    -o build/Payload/devbench.app/devbench
echo "==> verify platform/SDK of the Mach-O"
xcrun vtool -show-build build/Payload/devbench.app/devbench
xcrun vtool -show-build build/Payload/devbench.app/devbench | grep -q 'platform IOS' \
    || { echo "binary is not built for iOS" >&2; exit 1; }
xcrun vtool -show-build build/Payload/devbench.app/devbench \
    | grep -q "sdk *$(xcrun --sdk iphoneos --show-sdk-version)" \
    || { echo "binary not linked against the iOS SDK" >&2; exit 1; }

echo "==> bundle"
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version)"
BUILD_VERSION="$(xcrun --sdk iphoneos --show-sdk-build-version)"
cp Info.plist build/Info.plist
plutil -insert DTPlatformVersion -string "$SDK_VERSION" build/Info.plist
plutil -insert DTSDKName -string "iphoneos$SDK_VERSION" build/Info.plist
plutil -insert DTSDKBuild -string "$BUILD_VERSION" build/Info.plist
plutil -insert DTPlatformBuild -string "$BUILD_VERSION" build/Info.plist
plutil -insert DTXcode -string "1600" build/Info.plist
plutil -insert DTXcodeBuild -string "$BUILD_VERSION" build/Info.plist
plutil -insert BuildMachineOSBuild -string "$(sw_vers -buildVersion)" build/Info.plist
plutil -convert binary1 build/Info.plist -o build/Payload/devbench.app/Info.plist
rm -f build/Info.plist

printf 'APPL????' > build/Payload/devbench.app/PkgInfo

echo "==> ad-hoc codesign (with development-style entitlements)"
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
codesign --force --sign - --entitlements build/entitlements.plist \
    build/Payload/devbench.app

echo "==> ipa"
(cd build && zip -q -r devbench.ipa Payload)
echo "==> done: $(pwd)/build/devbench.ipa"
