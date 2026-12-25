class Subtty < Formula
  desc "Ultra-lightweight Windows remote CLI & ConPTY agent over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.1.1"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.1.1/subtty-v0.1.1-darwin-arm64.tar.gz"
    sha256 "eb5cc96369def43c1c18285b88b4339ff1952a994b8291d18fcab5f20a087971"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.1.1/subtty-v0.1.1-linux-arm64.tar.gz"
      sha256 "9bd136a4dd3945415ee219fa29983a13a71be9d75c21b8e1a49f18cb9779d0a9"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.1.1/subtty-v0.1.1-linux-amd64.tar.gz"
      sha256 "2da6dfa26a44f7a1d5ef4a18de79ff5e31e761f24f22d270f62c73793e96d514"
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
