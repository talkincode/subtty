class Subtty < Formula
  desc "Ultra-lightweight Windows remote CLI & ConPTY agent over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.1.2"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.1.2/subtty-v0.1.2-darwin-arm64.tar.gz"
    sha256 "b67ffde6429ef5f0bd455e5dca6bd6938a5ec2aae8d81664ee2a4923e4c5149e"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.1.2/subtty-v0.1.2-linux-arm64.tar.gz"
      sha256 "f6ac115b7687ac8088d4a999c2f53f024f893361cba83245747bc39dd15f1aef"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.1.2/subtty-v0.1.2-linux-amd64.tar.gz"
      sha256 "71b68cc45e097f5b5743825d68438b0bb4883002c18a152043718713f71d4c0c"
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
