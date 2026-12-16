#!/usr/bin/env bash
# Builds the bordercrypt devbench game-loop APK without Gradle.
#
# Requirements: Android SDK (build-tools 34, platform android-34, NDK 27),
# JDK with javac, Rust with the aarch64-linux-android target.
#
# Output: build/devbench.apk (signed with a locally generated debug key).
set -euo pipefail
cd "$(dirname "$0")"

SDK="${ANDROID_HOME:-$HOME/android-sdk}"
BT="$SDK/build-tools/34.0.0"
PLATFORM="$SDK/platforms/android-34/android.jar"
NDK="$SDK/ndk/27.2.12479018"
LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
AR="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"

echo "==> Rust cdylib (aarch64-linux-android, release)"
(cd ../harness && \
    CC_aarch64_linux_android="$LINKER" \
    AR_aarch64_linux_android="$AR" \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$LINKER" \
    cargo build --release --target aarch64-linux-android --lib)

rm -rf build
mkdir -p build/classes build/stage/lib/arm64-v8a
cp ../harness/target/aarch64-linux-android/release/libdevbench.so build/stage/lib/arm64-v8a/

echo "==> javac"
javac -classpath "$PLATFORM" -source 17 -target 17 -d build/classes \
    java/org/bordercrypt/bench/MainActivity.java

echo "==> d8"
"$BT/d8" --release --lib "$PLATFORM" --output build/stage \
    $(find build/classes -name '*.class')

echo "==> aapt2 link"
"$BT/aapt2" link -o build/unsigned.apk --manifest AndroidManifest.xml -I "$PLATFORM"

echo "==> package dex + native lib"
(cd build/stage && zip -q -r ../unsigned.apk classes.dex lib)

echo "==> zipalign"
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk

echo "==> sign"
if [ ! -f build/debug.keystore ]; then
    keytool -genkeypair -keystore build/debug.keystore -alias devbench \
        -storepass devbench -keypass devbench -keyalg RSA -keysize 2048 \
        -validity 10000 -dname "CN=bordercrypt devbench" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks build/debug.keystore --ks-pass pass:devbench \
    --key-pass pass:devbench --out build/devbench.apk build/aligned.apk
rm -f build/unsigned.apk build/aligned.apk

echo "==> done: $(pwd)/build/devbench.apk"
