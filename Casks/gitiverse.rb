cask "gitiverse" do
  version "0.3.6"
  sha256 "9e6ab31263793a810b22ed6ed583c06d9cd6d999b5c6fe86fb5c82e6f93453d4"

  url "https://github.com/ExaDev/gitiverse/releases/download/v#{version}/Gitiverse-macos.zip"
  name "Gitiverse"
  desc "Native gitiverse:// URL handler for Gitiverse"
  homepage "https://github.com/ExaDev/gitiverse"

  depends_on formula: "exadev/gitiverse/gitiverse"
  depends_on macos: ">= :ventura"

  app "Gitiverse.app"

  caveats <<~EOS
    Gitiverse.app is ad-hoc signed rather than Apple notarised.
    Install with --no-quarantine, or clear the quarantine attribute after installation:
      xattr -dr com.apple.quarantine /Applications/Gitiverse.app
  EOS
end
