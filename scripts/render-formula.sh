#!/bin/sh
set -eu

if [ "$#" -ne 5 ]; then
    echo "Usage: $0 <version> <macos_arm_sha> <macos_x86_sha> <linux_arm_sha> <linux_x86_sha>" >&2
    exit 1
fi

VERSION="${1#v}"
MACOS_ARM_SHA="$2"
MACOS_X86_SHA="$3"
LINUX_ARM_SHA="$4"
LINUX_X86_SHA="$5"

if [ -z "$VERSION" ]; then
    echo "error: version must not be empty" >&2
    exit 1
fi

for digest in "$MACOS_ARM_SHA" "$MACOS_X86_SHA" "$LINUX_ARM_SHA" "$LINUX_X86_SHA"; do
    if [ -z "$digest" ]; then
        echo "error: sha256 digest argument must not be empty" >&2
        exit 1
    fi
done

SCRIPT_DIR="$(CDPATH='' cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)"
FORMULA_PATH="$REPO_ROOT/Formula/gitiverse.rb"
TMP_PATH="$FORMULA_PATH.tmp.$$"

mkdir -p "$REPO_ROOT/Formula"

cat > "$TMP_PATH" <<EOF
class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "$VERSION"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v$VERSION/gitiverse-aarch64-macos.tar.gz"
      sha256 "$MACOS_ARM_SHA"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v$VERSION/gitiverse-x86_64-macos.tar.gz"
      sha256 "$MACOS_X86_SHA"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v$VERSION/gitiverse-aarch64-linux.tar.gz"
      sha256 "$LINUX_ARM_SHA"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v$VERSION/gitiverse-x86_64-linux.tar.gz"
      sha256 "$LINUX_X86_SHA"
    end
  end
EOF

cat >> "$TMP_PATH" <<'EOF'

  head do
    depends_on "rust" => :build
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args(path: "crates/gitiverse-cli")
      system "cargo", "install", *std_cargo_args(path: "crates/git-remote-gitiverse")
    else
      bin.install "gitiverse", "git-remote-gitiverse"
    end
  end

  service do
    run [opt_bin/"gitiverse", "daemon"]
    keep_alive true
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/gitiverse --version")
    caps = shell_output("printf \"capabilities\\n\" | #{bin}/git-remote-gitiverse gitiverse://test")
    assert_match "fetch", caps
    assert_match "push", caps
  end
end
EOF

mv "$TMP_PATH" "$FORMULA_PATH"
