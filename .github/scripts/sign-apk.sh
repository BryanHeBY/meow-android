#!/usr/bin/env bash
# Signs an aligned, unsigned APK with the meowz-android release key, and refuses the
# result unless it carries the release certificate.
#
# The key is the `release` environment's secrets (RELEASE_KEYSTORE_BASE64,
# RELEASE_KEYSTORE_PASSWORD, RELEASE_KEY_PASSWORD), which only `main` and
# `v*` tags can read. The jobs that run this are handed the
# built APK as an artifact, so the Gradle and cargo build scripts never share
# a runner with the key.
#
# usage: sign-apk.sh <aligned.apk> <out.apk>
set -euo pipefail

in=$1
out=$2
: "${RELEASE_KEYSTORE_BASE64:?no release key: run in the release environment}"
: "${RELEASE_KEY_ALIAS:?set the fork's key alias in the release environment}"
: "${RELEASE_CERT_SHA256:?set the fork's certificate fingerprint in the release environment}"
expected_cert=${RELEASE_CERT_SHA256//:/}
expected_cert=${expected_cert,,}
if [[ ! $expected_cert =~ ^[0-9a-f]{64}$ ]]; then
  echo '::error::RELEASE_CERT_SHA256 must be a SHA-256 certificate fingerprint'
  exit 1
fi

bt=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
ks=$(mktemp -p "${RUNNER_TEMP:-/tmp}")
trap 'rm -f "$ks"' EXIT
base64 -d <<<"$RELEASE_KEYSTORE_BASE64" >"$ks"

# No v4 `.idsig` beside the APK: that is only for `adb install --incremental`.
"$bt/apksigner" sign --ks "$ks" --ks-pass env:RELEASE_KEYSTORE_PASSWORD \
  --ks-key-alias "$RELEASE_KEY_ALIAS" --key-pass env:RELEASE_KEY_PASSWORD \
  --v4-signing-enabled false --out "$out" "$in"

# Every signer's certificate, whatever the line calls the signer: build-tools
# 36 prints "Signer #1 certificate ...", 37 "V3.0 Signer: certificate ...".
certs=$("$bt/apksigner" verify --print-certs "$out")
signed_with=$(sed -n 's/.*certificate SHA-256 digest: //p' <<<"$certs" | tr '[:upper:]' '[:lower:]' | tr -d ':' | sort -u)
if [ "$signed_with" != "$expected_cert" ]; then
  rm -f "$out"
  echo "$certs"
  echo "::error::signed with ${signed_with:-no certificate}; expected $expected_cert"
  exit 1
fi
ls -l "$out"
