# Homebrew formula for AgentKit (https://github.com/emcee777/agentkit)
# Update `url` and `sha256` on each tagged release.
class Agentkit < Formula
  desc "Pure-Rust, zero-unsafe AI coding agent tooling suite (8 binaries)"
  homepage "https://github.com/emcee777/agentkit"
  license any_of: ["MIT", "Apache-2.0"]
  version "1.0.3"

  url "https://github.com/emcee777/agentkit/archive/refs/tags/v1.0.3.tar.gz"
  sha256 "e9e02f80afc62052e0289254032f2283c606042d5e8f5d964f31cfe6dd869d20"

  depends_on "rust" => :build

  def install
    system "cargo", "build", "--workspace", "--release", "--locked"
    %w[
      agentkit
      agentshield
      agentlog
      agentmeter
      agentpost
      agentgraph
      agentmem
      agentmux
    ].each do |tool|
      bin.install "target/release/#{tool}"
    end
  end

  test do
    assert_match "AgentShield", shell_output("#{bin}/agentshield doctor")
    system "#{bin}/agentkit", "demo", "--no-color"
    %w[
      agentkit
      agentshield
      agentlog
      agentmeter
      agentpost
      agentgraph
      agentmem
      agentmux
    ].each do |tool|
      system "#{bin}/#{tool}", "--version"
    end
  end
end
