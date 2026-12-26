class Subtty < Formula
  desc "Ultra-lightweight Windows remote CLI, file transfer & Agent-native desktop over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.2.2"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.2.2/subtty-v0.2.2-darwin-arm64.tar.gz"
    sha256 "5c760f045b1cdc216c45e274826c086706fcb74e60eb1a414b4dcd889d9b21a0"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.2.2/subtty-v0.2.2-linux-arm64.tar.gz"
      sha256 "b25c912c3a28847a0057a52c767af2e77baf4bdaa9431b16c60086e78110eefe"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.2.2/subtty-v0.2.2-linux-amd64.tar.gz"
      sha256 "f5bf790edfbe7a9decf474c1e0768c253b6c043b48e83e915c2a3f686952c136"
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
