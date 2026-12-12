class Gitiverse < Formula
  desc "Decentralised peer-to-peer Git forge built on wire-mesh"
  homepage "https://github.com/ExaDev/gitiverse"
  version "0.3.6"
  license "MIT"
  head "https://github.com/ExaDev/gitiverse.git", branch: "main"

  depends_on "git"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.6/gitiverse-aarch64-macos.tar.gz"
      sha256 "38317e110284b787b745a820133a48e9d3bd0ff9767559474658d2d7d57644eb"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.6/gitiverse-x86_64-macos.tar.gz"
      sha256 "0c3aba2cfb5e707908ade9e5be3647694e268c58cfb06d1ebd2b62a9d7df3266"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.6/gitiverse-aarch64-linux.tar.gz"
      sha256 "2db2bb6eec05d74700630535ee3710b27b7f90de2ea2b46aa791769dadf8cd79"
    else
      url "https://github.com/ExaDev/gitiverse/releases/download/v0.3.6/gitiverse-x86_64-linux.tar.gz"
      sha256 "27de1096ec35c750292bd67700ad0105868d5e386b724236581cab72be049c00"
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
