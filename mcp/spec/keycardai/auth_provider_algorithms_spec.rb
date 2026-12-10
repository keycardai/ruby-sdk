# frozen_string_literal: true

RSpec.describe Keycardai::MCP::AuthProvider do
  it "rejects unsupported signing algorithms at construction" do
    expect { described_class.new(zone_url: "https://acme.test", algorithms: ["unknown"]) }
      .to raise_error(Keycardai::OAuth::ConfigurationError, /unimplemented algorithms: unknown/)
  end

  it "keeps the validated allowlist when the caller changes the original list" do
    algorithms = [+"RS256"]
    provider = described_class.new(zone_url: "https://acme.test", algorithms: algorithms)
    algorithms.first.replace("unknown")
    algorithms.clear

    expect(Keycardai::OAuth::TokenVerifier).to receive(:new) do |**options|
      expect(options.fetch(:algorithms)).to eq(["RS256"])
      expect(options.fetch(:algorithms)).to be_frozen
      expect(options.fetch(:algorithms).first).to be_frozen
    end
    provider.token_verifier
  end
end
