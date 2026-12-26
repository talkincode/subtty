class Subtty < Formula
  desc "Cross-platform remote CLI, tunnel, file sync & Agent-native desktop (Windows/macOS/Linux) over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.4.2"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.4.2/subtty-v0.4.2-darwin-arm64.tar.gz"
    sha256 "8ad840d13aa615d90118c6c303dd3621db1b5e86657cd49f9f6db16254cffdb7"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.4.2/subtty-v0.4.2-linux-arm64.tar.gz"
      sha256 "67ede2024630f0bc563c4350d118301256b5fe856ae789cfacfca0081f9af93e"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.4.2/subtty-v0.4.2-linux-amd64.tar.gz"
      sha256 "7092336aec433b58aaccb018ab9d0d69d405abe9afeccc7b84e175382c511edf"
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
