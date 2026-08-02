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
swiftc -O -parse-as-library main.swift \
    -target arm64-apple-ios16.0 \
    -sdk "$SDK" \
    ../harness/target/aarch64-apple-ios/release/libdevbench.a \
    -o build/Payload/devbench.app/devbench

echo "==> bundle"
plutil -convert binary1 Info.plist -o build/Payload/devbench.app/Info.plist

echo "==> ad-hoc codesign"
codesign --force --sign - build/Payload/devbench.app

echo "==> ipa"
(cd build && zip -q -r devbench.ipa Payload)
echo "==> done: $(pwd)/build/devbench.ipa"
