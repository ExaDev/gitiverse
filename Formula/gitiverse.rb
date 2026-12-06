class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.3.1"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.1/gitiverse-aarch64-macos.tar.gz"
      sha256 "f4a7af2ab1cec0db07a184f3730fc537dc595aad02047b11854944617ac454c8"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.1/gitiverse-x86_64-macos.tar.gz"
      sha256 "12a757c707fd347ec0fb78fad2e1ad229bf5a4562fa7cf56489ae838169fe038"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.1/gitiverse-aarch64-linux.tar.gz"
      sha256 "63f353a7c92595dc4b24845ca50ec88e301e506be6fa5a6fd40208700e10ab60"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.1/gitiverse-x86_64-linux.tar.gz"
      sha256 "3186541f6f09a437903ed2b5ee423ef0082bfc7e0877fcb2e95f13e92e2ab3d0"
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
