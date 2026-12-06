class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.3.4"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.4/gitiverse-aarch64-macos.tar.gz"
      sha256 "5abf7035c20c64b423d821d98757e1637354632d2611355197519a998223df0c"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.4/gitiverse-x86_64-macos.tar.gz"
      sha256 "346f4d986bdfe1a2c4eaf0d898ae9a96d2d553e2c465af94f253edda3e577977"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.4/gitiverse-aarch64-linux.tar.gz"
      sha256 "364ab1c6fdf83e113b864580f190e005c5ebfecc5b85ec5b67edbae17a1d75b7"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.4/gitiverse-x86_64-linux.tar.gz"
      sha256 "df1761834eb5f7aa3b2d8d55b093ec546720f49c6d2800cbd3f2ea77108b5088"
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
