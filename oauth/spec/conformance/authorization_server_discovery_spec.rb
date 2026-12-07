# frozen_string_literal: true

# Conformance suite for keycard-sdk-spec specs/oauth-client/authorization-server-discovery.md.
# Each example maps to a row of the spec's Unit Tests table.
RSpec.describe "Authorization server discovery" do
  let(:zone) { ZoneFixture.new }

  def discover(http)
    Keycardai::OAuth.fetch_authorization_server_metadata(zone.issuer, http_client: http)
  end

  it "11: only cache-backed discovery paces later fetches" do
    clock = FakeClock.new
    responses = [
      Keycardai::OAuth::HTTP::Response.new(status: 503, headers: { "Retry-After" => ["5"] }, body: "{}"),
      json_response(zone.metadata), json_response(zone.metadata)
    ]
    http = zone.http_client(zone.metadata_url => -> { responses.shift })
    ring = Keycardai::OAuth::JWKSKeyring.new(http_client: http, clock: clock)

    expect { ring.key(zone.issuer, "kid-1", "RS256") }.to raise_error(Keycardai::OAuth::JWKSDiscoveryError)
    expect { ring.key(zone.issuer, "kid-1", "RS256") }.to raise_error(Keycardai::OAuth::JWKSDiscoveryError)
    expect(http.request_count(zone.metadata_url)).to eq(1)
    expect(discover(http).issuer).to eq(zone.issuer)
    clock.sleep(5)
    expect(ring.key(zone.issuer, "kid-1", "RS256")).not_to be_nil
  end

  it "1: returns metadata with issuer and endpoint fields for a well-formed document" do
    metadata = discover(zone.http_client)

    expect(metadata.issuer).to eq(zone.issuer)
    expect(metadata.token_endpoint).to eq(zone.token_url)
    expect(metadata.jwks_uri).to eq(zone.jwks_url)
    expect(metadata.authorization_endpoint).to eq("#{zone.issuer}/oauth/authorize")
  end

  it "2: succeeds when the response issuer matches the request, ignoring a trailing slash" do
    http = zone.http_client(zone.metadata_url => lambda {
      json_response(zone.metadata.merge("issuer" => "#{zone.issuer}/"))
    })

    expect(discover(http).issuer).to eq("#{zone.issuer}/")
  end

  it "3: raises issuer_mismatch when the response issuer differs from the request" do
    http = zone.http_client(zone.metadata_url => lambda {
      json_response(zone.metadata.merge("issuer" => "https://evil.test"))
    })

    expect { discover(http) }.to raise_error(Keycardai::OAuth::ProtocolError) { |e| expect(e.code).to eq("issuer_mismatch") }
  end

  it "4: raises an HTTP error on a non-2xx response" do
    http = zone.http_client(zone.metadata_url => -> { json_response({}, status: 500) })

    expect { discover(http) }.to raise_error(Keycardai::OAuth::HTTPError) { |e| expect(e.status).to eq(500) }
  end

  it "5: raises a typed protocol error on malformed JSON or a missing issuer" do
    malformed = zone.http_client(
      zone.metadata_url => -> { Keycardai::OAuth::HTTP::Response.new(status: 200, headers: {}, body: "not json") }
    )
    missing_issuer = zone.http_client(zone.metadata_url => -> { json_response({ "token_endpoint" => zone.token_url }) })

    expect { discover(malformed) }
      .to raise_error(Keycardai::OAuth::ProtocolError) { |e| expect(e.code).to eq("invalid_metadata") }
    expect { discover(missing_issuer) }
      .to raise_error(Keycardai::OAuth::ProtocolError) { |e| expect(e.code).to eq("invalid_metadata") }
  end

  it "6: preserves unknown fields beyond the standard set" do
    http = zone.http_client(zone.metadata_url => -> { json_response(zone.metadata.merge("x_vendor_field" => "kept")) })

    expect(discover(http)["x_vendor_field"]).to eq("kept")
  end

  it "7: types the OIDC userinfo_endpoint and end_session_endpoint when the document carries them" do
    http = zone.http_client(zone.metadata_url => -> { json_response(zone.metadata(oidc: true)) })

    metadata = discover(http)

    expect(metadata.userinfo_endpoint).to eq(zone.userinfo_url)
    expect(metadata.end_session_endpoint).to eq(zone.end_session_url)
    # Fields beyond the spec's typed set stay reachable through the document.
    expect(metadata["scopes_supported"]).to eq(%w[openid profile])
  end

  it "8: leaves the OIDC fields absent, without error, when the document omits them" do
    metadata = discover(zone.http_client)

    expect(metadata.userinfo_endpoint).to be_nil
    expect(metadata.end_session_endpoint).to be_nil
  end

  [
    { row: "9", name: "types device_authorization_endpoint when the document has it", device: true,
      expected: "https://acme.test/oauth/device_authorization" },
    { row: "10", name: "leaves device_authorization_endpoint nil, without error, when the document omits it",
      device: false, expected: nil }
  ].each do |example|
    it "#{example[:row]}: #{example[:name]}" do
      http = zone.http_client(zone.metadata_url => -> { json_response(zone.metadata(device: example[:device])) })

      expect(discover(http).device_authorization_endpoint).to eq(example[:expected])
    end
  end

  it "12: types both revocation fields when the document carries them" do
    endpoint = "#{zone.issuer}/revoke"
    methods = %w[client_secret_basic client_secret_post private_key_jwt none]
    http = zone.http_client(zone.metadata_url => lambda {
      json_response(zone.metadata.merge("revocation_endpoint" => endpoint,
                                        "revocation_endpoint_auth_methods_supported" => methods))
    })

    metadata = discover(http)

    expect(metadata.revocation_endpoint).to eq(endpoint)
    expect(metadata.revocation_endpoint_auth_methods_supported).to eq(methods)
  end

  it "13: leaves both revocation fields nil when the document omits them" do
    metadata = discover(zone.http_client)

    expect(metadata.revocation_endpoint).to be_nil
    expect(metadata.revocation_endpoint_auth_methods_supported).to be_nil
  end

  it "14: types both introspection fields and preserves the signing algorithms in the raw document" do
    endpoint = "#{zone.issuer}/introspect"
    methods = %w[client_secret_basic client_secret_post private_key_jwt]
    algorithms = %w[RS256 ES256 ES384 ES512]
    http = zone.http_client(zone.metadata_url => lambda {
      json_response(zone.metadata.merge("introspection_endpoint" => endpoint,
                                        "introspection_endpoint_auth_methods_supported" => methods,
                                        "introspection_endpoint_auth_signing_alg_values_supported" => algorithms))
    })

    metadata = discover(http)

    expect(metadata.introspection_endpoint).to eq(endpoint)
    expect(metadata.introspection_endpoint_auth_methods_supported).to eq(methods)
    expect(metadata["introspection_endpoint_auth_signing_alg_values_supported"]).to eq(algorithms)
  end

  it "15: leaves both introspection fields nil when the document omits them" do
    metadata = discover(zone.http_client)

    expect(metadata.introspection_endpoint).to be_nil
    expect(metadata.introspection_endpoint_auth_methods_supported).to be_nil
  end

  it "raises a configuration error for an empty issuer" do
    expect { Keycardai::OAuth.fetch_authorization_server_metadata("", http_client: zone.http_client) }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
  end
end
