# frozen_string_literal: true

RSpec.shared_examples "supplied token metadata" do |first_row|
  let(:supplied_endpoint) { "https://tokens.example.test/custom" }

  def supplied_metadata(endpoint = supplied_endpoint)
    Keycardai::OAuth::AuthorizationServerMetadata.new(issuer: zone.issuer, token_endpoint: endpoint)
  end

  it "#{first_row}: posts directly and passes the selected issuer and endpoint to the credential" do
    [nil, "#{zone.issuer}/"].each do |issuer|
      http = token_http
      credential = Keycardai::OAuth::WorkloadIdentity.new(source: -> { "assertion" }, client_id: "client")
      expect_supplied_authentication(credential, issuer || zone.issuer)
      token_client = described_class.new(issuer: issuer, metadata: supplied_metadata, credential: credential,
                                         http_client: http)
      request(token_client)

      expect(http.calls.map { |call| [call.verb, call.url] }).to eq([[:post, supplied_endpoint]])
      expect(http.calls.first.params["client_assertion"]).to eq("assertion")
    end
  end

  include_examples "supplied token metadata validation", first_row
  include_examples "supplied token endpoint requests", first_row
  include_examples "supplied token endpoint redirect", first_row
end

RSpec.shared_examples "supplied token metadata validation" do |first_row|
  it "#{first_row + 1}: rejects mismatched issuers without sending a request" do
    http = token_http
    expect do
      described_class.new(issuer: "https://other.example.test", metadata: supplied_metadata, http_client: http)
    end.to raise_error(Keycardai::OAuth::ConfigurationError)
    expect(http.requests).to be_empty
  end
end

RSpec.shared_examples "supplied token endpoint requests" do |first_row|
  { 2 => nil, 4 => "http://tokens.example.test/custom" }.each do |offset, endpoint|
    it "#{first_row + offset}: rejects a missing or insecure token endpoint without sending a request" do
      http = token_http
      expect do
        described_class.new(metadata: supplied_metadata(endpoint), http_client: http)
      end.to raise_error(Keycardai::OAuth::ConfigurationError)
      expect(http.requests).to be_empty
    end
  end

  it "#{first_row + 3}: caches issuer-only discovery across token requests" do
    http = token_http
    token_client = client(http)
    2.times { request(token_client) }

    expect(http.requests).to eq([zone.metadata_url, zone.token_url, zone.token_url])
  end

  it "#{first_row + 4}a: posts to a supplied loopback HTTP endpoint" do
    endpoint = "http://127.0.0.1/custom"
    http = token_http
    request(described_class.new(metadata: supplied_metadata(endpoint), http_client: http))

    expect(http.calls.map { |call| [call.verb, call.url] }).to eq([[:post, endpoint]])
  end
end

RSpec.shared_examples "supplied token endpoint redirect" do |first_row|
  it "#{first_row + 4}b: returns a typed HTTP error without following a token redirect" do
    http = FakeHTTPClient.new do
      Keycardai::OAuth::HTTP::Response.new(
        status: 302, headers: { "location" => "https://other.example.test/token" },
        body: '{"error":"invalid_request"}'
      )
    end

    expect do
      request(described_class.new(metadata: supplied_metadata, http_client: http))
    end.to raise_error(Keycardai::OAuth::HTTPError) { |error| expect(error.status).to eq(302) }
    expect(http.requests).to eq([supplied_endpoint])
  end
end
