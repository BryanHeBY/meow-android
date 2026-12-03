#!/usr/bin/env bash
# Stage the Full APK built with the pinned MeowZ release.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
profile=${1:-debug}
if [[ "$profile" != debug && "$profile" != release ]]; then
    echo "Usage: $0 [debug|release]" >&2
    exit 2
fi
out="build/editions/$profile"
mkdir -p "$out"
./gradlew ":mobile:assemble${profile^}" -PTARGET_ABI=arm64 "-PCARGO_PROFILE=$profile"
dir="mobile/build/outputs/apk/$profile"
apk=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["elements"][0]["outputFile"])' \
    "$dir/output-metadata.json")
suffix=""
if [[ "$apk" == *-unsigned.apk ]]; then suffix="-unsigned"; fi
cp -- "$dir/$apk" "$out/meowz-android-full-arm64-v8a-$profile$suffix.apk"
printf 'APK outputs: %s\n' "$out"
