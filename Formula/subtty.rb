class Subtty < Formula
  desc "Cross-platform remote CLI, tunnel, file sync & Agent-native desktop (Windows/macOS/Linux) over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.4.14"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.4.14/subtty-v0.4.14-darwin-arm64.tar.gz"
    sha256 "08d441758acf1f13ee27b55ab08798bd7ef9e3ca4fabf8c736808c07f4a71398"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.4.14/subtty-v0.4.14-linux-arm64.tar.gz"
      sha256 "0d9703b3c1e6061faf3bb719142a735caf77bdbd24dc11b1bf07ba7e29721998"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.4.14/subtty-v0.4.14-linux-amd64.tar.gz"
      sha256 "36f416bd89a5705cc750e0f2ca18d21e4f568d2bd770786884cc0cf8488b64d1"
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
