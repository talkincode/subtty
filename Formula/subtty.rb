class Subtty < Formula
  desc "Cross-platform remote CLI, tunnel, file sync & Agent-native desktop (Windows/macOS/Linux) over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.8.0"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.8.0/subtty-v0.8.0-darwin-arm64.tar.gz"
    sha256 "e27b64454dc502717ba111a8bdc87f625b04d540a3f1bf9001b45d21a06719b5"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.8.0/subtty-v0.8.0-linux-arm64.tar.gz"
      sha256 "bf1898db59d8f86fb0fbff75d9af167052fd4b6689e238d8f70e23c6204a011c"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.8.0/subtty-v0.8.0-linux-amd64.tar.gz"
      sha256 "0b57cd301cea65555514971243d30301314532460d25a3e676e88427214c60dc"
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
