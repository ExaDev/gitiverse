class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.3.0"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.0/gitiverse-aarch64-macos.tar.gz"
      sha256 "e19e6d82d936043a56b4ffa324c8a886850395a3ffc00b5f1084f602c8f7972f"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.0/gitiverse-x86_64-macos.tar.gz"
      sha256 "aefbaff9fcdbd5a4c45d97717b8e25d6f77c3f90127fa6d83e21e8a866518f01"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.0/gitiverse-aarch64-linux.tar.gz"
      sha256 "53a53fbd07c0042646da379a73c5edd8e59017c33d5d0a9f1808587b7fe9082f"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.0/gitiverse-x86_64-linux.tar.gz"
      sha256 "0020ae23dd31926a1fb7adc92a61f7c3217235e22de91b5261ca518353ecda0e"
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
