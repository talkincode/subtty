class Subtty < Formula
  desc "Cross-platform remote CLI, tunnel, file sync & Agent-native desktop (Windows/macOS/Linux) over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.4.0"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.4.0/subtty-v0.4.0-darwin-arm64.tar.gz"
    sha256 "b64cf61b5adcdc4bc35f51ea9985f6728a3b23d7d6745faf1b7c2700c33f9f6f"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.4.0/subtty-v0.4.0-linux-arm64.tar.gz"
      sha256 "f048a9c23e87f0999b3be9515f86f1292b854be4ddbde07d44a75c28a3377870"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.4.0/subtty-v0.4.0-linux-amd64.tar.gz"
      sha256 "dc02d64d3f0c5e316d209b57d2d5541f43df26e835a51c8f6d5a474807075963"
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
