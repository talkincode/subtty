class Subtty < Formula
  desc "Ultra-lightweight Windows remote CLI, file transfer & Agent-native desktop over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.2.1"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.2.1/subtty-v0.2.1-darwin-arm64.tar.gz"
    sha256 "4d3ce67ee720e2f8b3e63a25f05832b07573c920695f1f924e57570f9d7d839e"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.2.1/subtty-v0.2.1-linux-arm64.tar.gz"
      sha256 "f7146d71fe4661c86b4206ae5271438a0beea413192e41e6036ef6757df3defd"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.2.1/subtty-v0.2.1-linux-amd64.tar.gz"
      sha256 "d9dd639797748baf8240586c7c543847753b5542218ceb54320b57300034a598"
    end
  end

  def install
    bin.install "subtty"
    pkgshare.install "skills/subtty/SKILL.md" if File.exist?("skills/subtty/SKILL.md")
  end

  def caveats
    <<~EOS
      To install the built-in Agent skill into ~/.agents/skills/subtty/SKILL.md:
        subtty skill install
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/subtty --version")
  end
end
