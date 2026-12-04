class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.1.0"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.1.0/gitiverse-aarch64-macos.tar.gz"
      sha256 "d2b11efd5edced23693c6afb7520dc923f61d67503c5555a27f6d889cdd1e758"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.1.0/gitiverse-x86_64-macos.tar.gz"
      sha256 "76eee20eee4c8c94e7759682f3409b46731b3c5ac3e943a69d721119b6e98f00"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.1.0/gitiverse-aarch64-linux.tar.gz"
      sha256 "cc9859fda6aa53c43053bf157482a8f5e3fbe41afc53471dd3bd12d508a4bc3a"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.1.0/gitiverse-x86_64-linux.tar.gz"
      sha256 "5a73549ba926bc136eb32d7496e6527bbbbddfcba69eab09eec04a0fae1f3ba6"
    end
  end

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
