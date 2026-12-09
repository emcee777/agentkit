# Homebrew formula for AgentKit (https://github.com/emcee777/agentkit)
# Update `url` and `sha256` on each tagged release.
class Agentkit < Formula
  desc "Pure-Rust, zero-unsafe AI coding agent tooling suite (8 binaries)"
  homepage "https://github.com/emcee777/agentkit"
  license any_of: ["MIT", "Apache-2.0"]
  version "1.0.2"

  url "https://github.com/emcee777/agentkit/archive/refs/tags/v1.0.2.tar.gz"
  sha256 "943979c2d46a16ac6dd0cea907ed4e06d42f426c27edc751b87863e2c3c1115c"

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
