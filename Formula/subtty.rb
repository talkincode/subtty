class Subtty < Formula
  desc "Cross-platform remote CLI, file transfer & Agent-native desktop (Windows/macOS/Linux) over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.3.0"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.3.0/subtty-v0.3.0-darwin-arm64.tar.gz"
    sha256 "885b72257d926cac2483f8ed134a2be072e19cd1f0a955603ee33c653eae6d33"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.3.0/subtty-v0.3.0-linux-arm64.tar.gz"
      sha256 "dec48d10de4abb044a8a3f2d4dd1f308784366e1308c07cfa4bfb91b79517734"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.3.0/subtty-v0.3.0-linux-amd64.tar.gz"
      sha256 "61ff867b3c0dda6ad108b5be4e5a5d62a43370acf962230ab2c77f62c7a84c54"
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
