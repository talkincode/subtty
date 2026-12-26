class Subtty < Formula
  desc "Cross-platform remote CLI, tunnel, file sync & Agent-native desktop (Windows/macOS/Linux) over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.4.1"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.4.1/subtty-v0.4.1-darwin-arm64.tar.gz"
    sha256 "b365f2a126f23ba2f99b29ab1376a13fc6a2fdd737905aa3b319c1beaa73ddae"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.4.1/subtty-v0.4.1-linux-arm64.tar.gz"
      sha256 "e462f654d7f73ff37d33f2b0117ab9ca0622b4ce4ae0b2ef21875f2de3cd04ff"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.4.1/subtty-v0.4.1-linux-amd64.tar.gz"
      sha256 "8c39bb51f78e4299734a8e9120a8fe5db697aaae2e8e4e9e64573c816acbfc5e"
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
