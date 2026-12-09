#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <version> <cask_zip_sha256>" >&2
    exit 1
fi

VERSION="${1#v}"
CASK_SHA="$2"

if [ -z "$VERSION" ]; then
    echo "error: version must not be empty" >&2
    exit 1
fi

if [ -z "$CASK_SHA" ]; then
    echo "error: sha256 digest argument must not be empty" >&2
    exit 1
fi

SCRIPT_DIR="$(CDPATH='' cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)"
CASK_PATH="$REPO_ROOT/Casks/gitiverse.rb"
TMP_PATH="$CASK_PATH.tmp.$$"

mkdir -p "$REPO_ROOT/Casks"

cat > "$TMP_PATH" <<EOF
cask "gitiverse" do
  version "$VERSION"
  sha256 "$CASK_SHA"

  url "https://github.com/ExaDev/gitiverse/releases/download/v#{version}/Gitiverse-macos.zip"
  name "Gitiverse"
  desc "Native gitiverse:// URL handler for Gitiverse"
  homepage "https://github.com/ExaDev/gitiverse"

  depends_on formula: "exadev/gitiverse/gitiverse"
  depends_on macos: ">= :ventura"

  app "Gitiverse.app"

  caveats <<~EOS
    Gitiverse.app is ad-hoc signed rather than Apple notarised.
    Install with --no-quarantine, or clear the quarantine attribute after installation:
      xattr -dr com.apple.quarantine /Applications/Gitiverse.app
  EOS
end
EOF

mv "$TMP_PATH" "$CASK_PATH"
