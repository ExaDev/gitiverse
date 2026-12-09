#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "Usage: $0 <version> <out_dir> [--ad-hoc|--unsigned]" >&2
  exit 1
fi

VERSION="${1#v}"
OUT_DIR="$2"
AD_HOC="false"
if [ "$#" -eq 3 ]; then
  case "$3" in
    --ad-hoc|--unsigned)
      AD_HOC="true"
      ;;
    *)
      echo "error: unknown option '$3' (expected --ad-hoc or --unsigned)" >&2
      exit 1
      ;;
  esac
fi

if [[ ! "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "error: invalid semantic version '$1'" >&2
  exit 1
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "error: scripts/build-macos-app.sh must run on macOS" >&2
  exit 1
fi

SCRIPT_DIR="$(CDPATH='' cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)"
SRC_DIR="$REPO_ROOT/macos/GitiverseHandler"

mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH='' cd "$OUT_DIR" && pwd)"
APP_DIR="$OUT_DIR/Gitiverse.app"

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
TMP_KEYCHAIN=""
ORIG_KEYCHAINS_FILE="$TMP_DIR/orig_keychains"

cleanup() {
  if [ -n "$TMP_KEYCHAIN" ]; then
    if [ -s "$ORIG_KEYCHAINS_FILE" ]; then
      orig_list=()
      while IFS= read -r kc; do
        [ -n "$kc" ] && orig_list+=("$kc")
      done < "$ORIG_KEYCHAINS_FILE"
      security list-keychains -d user -s "${orig_list[@]}" >/dev/null 2>&1 || true
    fi
    security delete-keychain "$TMP_KEYCHAIN" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

swiftc -O -target arm64-apple-macos13.0 \
  "$SRC_DIR/main.swift" \
  -framework AppKit \
  -o "$TMP_DIR/GitiverseHandler-arm64"

swiftc -O -target x86_64-apple-macos13.0 \
  "$SRC_DIR/main.swift" \
  -framework AppKit \
  -o "$TMP_DIR/GitiverseHandler-x86_64"

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

lipo -create \
  "$TMP_DIR/GitiverseHandler-arm64" \
  "$TMP_DIR/GitiverseHandler-x86_64" \
  -output "$APP_DIR/Contents/MacOS/GitiverseHandler"
chmod 755 "$APP_DIR/Contents/MacOS/GitiverseHandler"

lipo_info="$(lipo -info "$APP_DIR/Contents/MacOS/GitiverseHandler")"
echo "$lipo_info"
case "$lipo_info" in
  *arm64*x86_64*|*x86_64*arm64*) ;;
  *)
    echo "error: expected universal arm64 + x86_64 binary, got: $lipo_info" >&2
    exit 1
    ;;
esac

sed "s/@VERSION@/$VERSION/g" "$SRC_DIR/Info.plist.in" > "$APP_DIR/Contents/Info.plist"
printf 'APPL????' > "$APP_DIR/Contents/PkgInfo"
plutil -lint "$APP_DIR/Contents/Info.plist"
plutil -lint "$SRC_DIR/entitlements.plist"

if [ "$AD_HOC" = "true" ]; then
  codesign --force --deep --sign - "$APP_DIR"
  codesign --verify --deep --strict --verbose=2 "$APP_DIR"
  FINAL_ZIP="$OUT_DIR/Gitiverse-macos.zip"
  rm -f "$FINAL_ZIP" "$FINAL_ZIP.sha256"
  ditto -c -k --keepParent "$APP_DIR" "$FINAL_ZIP"
  (cd "$OUT_DIR" && shasum -a 256 "Gitiverse-macos.zip" > "Gitiverse-macos.zip.sha256")
  echo "Built ad-hoc signed Cask archive at $FINAL_ZIP"
  exit 0
fi

for var in \
  APPLE_DEVELOPER_ID_CERT_P12 \
  APPLE_DEVELOPER_ID_PASSWORD \
  APPLE_NOTARY_KEY_P8 \
  APPLE_NOTARY_KEY_ID \
  APPLE_NOTARY_ISSUER_ID
do
  if [ -z "${!var:-}" ]; then
    echo "error: missing required signing secret '$var'" >&2
    exit 1
  fi
done

P12_PATH="$TMP_DIR/devid.p12"
P8_PATH="$TMP_DIR/notary.p8"
TMP_KEYCHAIN="$TMP_DIR/build.keychain-db"
KC_PASS="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"

python3 - "$P12_PATH" "$P8_PATH" <<'PYEOF'
import base64
import binascii
import os
import pathlib
import sys

p12_out = pathlib.Path(sys.argv[1])
p8_out = pathlib.Path(sys.argv[2])

p12_raw = os.environ["APPLE_DEVELOPER_ID_CERT_P12"].strip()
try:
    p12_bytes = base64.b64decode(p12_raw, validate=False)
except binascii.Error as exc:
    raise SystemExit(f"error: failed to decode APPLE_DEVELOPER_ID_CERT_P12: {exc}") from exc
p12_out.write_bytes(p12_bytes)
p12_out.chmod(0o600)

p8_raw = os.environ["APPLE_NOTARY_KEY_P8"].strip()
if p8_raw.startswith("-----BEGIN "):
    p8_bytes = (p8_raw + "\n").encode("utf-8")
else:
    try:
        p8_bytes = base64.b64decode(p8_raw, validate=False)
    except binascii.Error as exc:
        raise SystemExit(f"error: failed to decode APPLE_NOTARY_KEY_P8: {exc}") from exc
p8_out.write_bytes(p8_bytes)
p8_out.chmod(0o600)
PYEOF

: > "$ORIG_KEYCHAINS_FILE"
while IFS= read -r line; do
  cleaned="$(printf '%s' "$line" | sed -E 's/^[[:space:]]*"//; s/"[[:space:]]*$//')"
  if [ -n "$cleaned" ]; then
    printf '%s\n' "$cleaned" >> "$ORIG_KEYCHAINS_FILE"
  fi
done < <(security list-keychains -d user)

security create-keychain -p "$KC_PASS" "$TMP_KEYCHAIN"
security set-keychain-settings -lut 21600 "$TMP_KEYCHAIN"
security unlock-keychain -p "$KC_PASS" "$TMP_KEYCHAIN"
if [ -s "$ORIG_KEYCHAINS_FILE" ]; then
  orig_list=()
  while IFS= read -r kc; do
    [ -n "$kc" ] && orig_list+=("$kc")
  done < "$ORIG_KEYCHAINS_FILE"
  security list-keychains -d user -s "$TMP_KEYCHAIN" "${orig_list[@]}"
else
  security list-keychains -d user -s "$TMP_KEYCHAIN"
fi

security import "$P12_PATH" \
  -k "$TMP_KEYCHAIN" \
  -P "$APPLE_DEVELOPER_ID_PASSWORD" \
  -T /usr/bin/codesign \
  -T /usr/bin/security
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KC_PASS" "$TMP_KEYCHAIN" >/dev/null

IDENTITY_OUTPUT="$(security find-identity -v -p codesigning "$TMP_KEYCHAIN")"
IDENTITY="$(printf '%s\n' "$IDENTITY_OUTPUT" | awk '/Developer ID Application/ { print $2; exit }')"
if [ -z "$IDENTITY" ]; then
  IDENTITY="$(printf '%s\n' "$IDENTITY_OUTPUT" | awk '/^[[:space:]]*[0-9]+\)/ { print $2; exit }')"
fi
if [ -z "$IDENTITY" ]; then
  echo "error: no valid codesigning identity found in temporary keychain" >&2
  exit 1
fi

codesign --force --options runtime --timestamp \
  --entitlements "$SRC_DIR/entitlements.plist" \
  --sign "$IDENTITY" \
  --keychain "$TMP_KEYCHAIN" \
  "$APP_DIR"

SUBMIT_ZIP="$TMP_DIR/Gitiverse-submit.zip"
NOTARY_JSON="$TMP_DIR/notary-result.json"
ditto -c -k --keepParent "$APP_DIR" "$SUBMIT_ZIP"
xcrun notarytool submit "$SUBMIT_ZIP" \
  --key "$P8_PATH" \
  --key-id "$APPLE_NOTARY_KEY_ID" \
  --issuer "$APPLE_NOTARY_ISSUER_ID" \
  --wait \
  --output-format json > "$NOTARY_JSON"

NOTARY_STATUS="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("status", ""))' "$NOTARY_JSON")"
NOTARY_ID="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("id", ""))' "$NOTARY_JSON")"
if [ "$NOTARY_STATUS" != "Accepted" ]; then
  echo "error: Apple notarisation failed with status '$NOTARY_STATUS' (id: $NOTARY_ID)" >&2
  if [ -n "$NOTARY_ID" ]; then
    xcrun notarytool log "$NOTARY_ID" \
      --key "$P8_PATH" \
      --key-id "$APPLE_NOTARY_KEY_ID" \
      --issuer "$APPLE_NOTARY_ISSUER_ID" >&2 || true
  fi
  exit 1
fi

xcrun stapler staple "$APP_DIR"

FINAL_ZIP="$OUT_DIR/Gitiverse-macos.zip"
rm -f "$FINAL_ZIP" "$FINAL_ZIP.sha256"
ditto -c -k --keepParent "$APP_DIR" "$FINAL_ZIP"

codesign --verify --deep --strict --verbose=2 "$APP_DIR"
spctl --assess --type execute --verbose=2 "$APP_DIR"

(cd "$OUT_DIR" && shasum -a 256 "Gitiverse-macos.zip" > "Gitiverse-macos.zip.sha256")
echo "Built signed and notarised Cask archive at $FINAL_ZIP"
