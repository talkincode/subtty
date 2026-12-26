class Subtty < Formula
  desc "Ultra-lightweight Windows remote CLI, file transfer & Agent-native desktop over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.2.0"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.2.0/subtty-v0.2.0-darwin-arm64.tar.gz"
    sha256 "dac708044504dcd0f143f1b1aadd2778b4e29c2263a1437d96019f67d5e22d9d"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.2.0/subtty-v0.2.0-linux-arm64.tar.gz"
      sha256 "37e1502757ce3f702148698e4bf09459c94fca7f1e733175fc8141189ae272e7"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.2.0/subtty-v0.2.0-linux-amd64.tar.gz"
      sha256 "175dfdfee887a89b8f39ad4e94f99f1950a696391bdf1e7324bd2c942c8b0c5c"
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
