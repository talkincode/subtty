class Subtty < Formula
  desc "Cross-platform remote CLI, tunnel, file sync & Agent-native desktop (Windows/macOS/Linux) over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.7.2"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.7.2/subtty-v0.7.2-darwin-arm64.tar.gz"
    sha256 "d43c2013509fabb721f55d03fbf3312b491a26c31d28e4839280bb3b245a4358"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.7.2/subtty-v0.7.2-linux-arm64.tar.gz"
      sha256 "4e1fd7c34ee35f4715c866e79502270fca4f1d6c75d27a5a4c6c215e9fdd74f9"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.7.2/subtty-v0.7.2-linux-amd64.tar.gz"
      sha256 "ea0b31703718c9b4f5bde0e7992250c971cac3ef26fe984f00b1fed4f4dc0342"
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
