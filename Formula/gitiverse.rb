class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.3.5"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.5/gitiverse-aarch64-macos.tar.gz"
      sha256 "b1197063d644bec43a7f3fa1625bc2e16f438304954adc1037b10cd6bb2866eb"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.5/gitiverse-x86_64-macos.tar.gz"
      sha256 "75596d27b3f02ff3c382af473a1ab257030f2928b5d6b8fe1ac5ed2a8a95b0f9"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.5/gitiverse-aarch64-linux.tar.gz"
      sha256 "8dce21807ead46a07cdbaf59c8138312962193210e107deedf3efa831f7484a8"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.5/gitiverse-x86_64-linux.tar.gz"
      sha256 "8f0a3dc4865a0defb2c7af74243852369ef5faa7f036c5e7b6fea21c486604c2"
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
