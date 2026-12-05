class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.2.0"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.2.0/gitiverse-aarch64-macos.tar.gz"
      sha256 "a8a63be605bcb1cda19d29ca2c478ccbefd7c2bf8960f842fbdecaa0f997e429"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.2.0/gitiverse-x86_64-macos.tar.gz"
      sha256 "db4f58bc2f27e9bc346e7785b6f568e735272c452be6592ab4094b883fdd814e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.2.0/gitiverse-aarch64-linux.tar.gz"
      sha256 "eda2245908c6350dc4654060633fc5b2ad23e826965b8bec1f8dffe9231a83ef"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.2.0/gitiverse-x86_64-linux.tar.gz"
      sha256 "48456f84716a19da3d5a37800b18758f766b210e2a067a68232a21e4a823f447"
    end
  end

  head do
    depends_on "rust" => :build
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args(path: "crates/gitiverse")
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
