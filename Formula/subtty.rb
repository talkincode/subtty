class Subtty < Formula
  desc "Ultra-lightweight Windows remote CLI & ConPTY agent over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.1.3"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.1.3/subtty-v0.1.3-darwin-arm64.tar.gz"
    sha256 "9295855c6fc53c5c81be6fc67bbd939a34ea976bc7bdf18c8dd1543e1305737a"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.1.3/subtty-v0.1.3-linux-arm64.tar.gz"
      sha256 "03da912746cb246e04769dd86fa909ab63bb660cfd63712b8f7dc3e3b8587d8c"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.1.3/subtty-v0.1.3-linux-amd64.tar.gz"
      sha256 "944acd068d93036cbd0edff70bf1fb9cb302d5379469742d33237974c95975fc"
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
