require "download_strategy"

class SubttyGitHubPrivateReleaseStrategy < CurlDownloadStrategy
  def initialize(url, name, version, **meta)
    super
    @owner = "talkincode"
    @repo = "subtty"
    if url =~ %r{github\.com/([^/]+)/([^/]+)/releases/download/([^/]+)/(.+)$}
      @owner = Regexp.last_match(1)
      @repo = Regexp.last_match(2)
      @tag = Regexp.last_match(3)
      @filename = Regexp.last_match(4)
    end
  end

  def _fetch(url:, resolved_url:, timeout:)
    token = ENV["HOMEBREW_GITHUB_API_TOKEN"].to_s.strip
    if token.empty? && which("gh")
      token = Utils.safe_popen_read("gh", "auth", "token").strip
    end

    if token.empty?
      curl_download url, to: temporary_path, timeout: timeout
      return
    end

    release_json = Utils.safe_popen_read(
      "curl", "-fsSL",
      "-H", "Authorization: Bearer #{token}",
      "-H", "Accept: application/vnd.github+json",
      "https://api.github.com/repos/#{@owner}/#{@repo}/releases/tags/#{@tag}"
    )
    release = JSON.parse(release_json)
    asset = release.fetch("assets", []).find { |a| a["name"] == @filename }
    raise CurlDownloadStrategyError, "Release asset #{@filename} not found in #{@tag}" unless asset

    curl_download asset["url"],
                  "--header", "Authorization: Bearer #{token}",
                  "--header", "Accept: application/octet-stream",
                  to: temporary_path,
                  timeout: timeout
  end
end

class Subtty < Formula
  desc "Ultra-lightweight Windows remote CLI & ConPTY agent over Subnetra Wire v1"
  homepage "https://github.com/talkincode/subtty"
  version "0.1.1"
  license "MIT"

  on_macos do
    url "https://github.com/talkincode/subtty/releases/download/v0.1.1/subtty-v0.1.1-darwin-arm64.tar.gz",
        using: SubttyGitHubPrivateReleaseStrategy
    sha256 "eb5cc96369def43c1c18285b88b4339ff1952a994b8291d18fcab5f20a087971"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/talkincode/subtty/releases/download/v0.1.1/subtty-v0.1.1-linux-arm64.tar.gz",
          using: SubttyGitHubPrivateReleaseStrategy
      sha256 "9bd136a4dd3945415ee219fa29983a13a71be9d75c21b8e1a49f18cb9779d0a9"
    else
      url "https://github.com/talkincode/subtty/releases/download/v0.1.1/subtty-v0.1.1-linux-amd64.tar.gz",
          using: SubttyGitHubPrivateReleaseStrategy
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
