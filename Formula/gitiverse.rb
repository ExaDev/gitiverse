class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.3.2"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.2/gitiverse-aarch64-macos.tar.gz"
      sha256 "b2c6d1b5ae40d7593534caf1c4070777c30c7626bc8cdde1d49c85cb853ef680"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.2/gitiverse-x86_64-macos.tar.gz"
      sha256 "e4d023968582e02ab1411f24d09f2d1864d52c6ae764c129cf799574fd24f2ae"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.2/gitiverse-aarch64-linux.tar.gz"
      sha256 "b66452b6060674c0ef0493971f6daaeedf0fb52da0baceda6ba1094980ddb4cc"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.2/gitiverse-x86_64-linux.tar.gz"
      sha256 "c3601984deea80f6f51e0efb8f1a4971c63b2a931af6be7f3f9bc0905f4ebed7"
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
