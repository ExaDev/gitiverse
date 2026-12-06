class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.3.3"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.3/gitiverse-aarch64-macos.tar.gz"
      sha256 "e9e7a381001a5a3b70cec38d55a5f1be86b47753ab007e9a402e67579f39086f"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.3/gitiverse-x86_64-macos.tar.gz"
      sha256 "c62351f21ea4fbfc7e0b67de60d06167806e675c6fc61574716f58e808ac8767"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.3/gitiverse-aarch64-linux.tar.gz"
      sha256 "e92a5de446e24e2ed197df6891c3028ffafed717c9e07370c231d42465f216b3"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.3/gitiverse-x86_64-linux.tar.gz"
      sha256 "3fd6dfb2440a61682edbd577beacbfa3ba864b6a0350752763f1db0a688e6616"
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
