# frozen_string_literal: true

require "tmpdir"

# Conformance suite for keycard-sdk-spec
# specs/oauth-client/authorization-code-pkce.md at spec-version 11. Each example
# maps to a row of the spec's Unit Tests table. Rows 8 to 11,
# 19, and 22 belong to the two-call web-app flow, which this gem does not ship;
# rows 12 to 14 are pinned on the building blocks that flow composes. Row 15 is
# the refresh step, hosted as refresh_authorization. Row 16 is refresh with a
# credential (spec-version 5). Rows 17, 18, 20, and 21 are the code exchange
# with a credential (spec-version 6).
RSpec.describe "Authorization code with PKCE" do
  let(:zone) { ZoneFixture.new }
  let(:token_payload) { { "access_token" => "at_user", "token_type" => "Bearer" } }

  def token_http(payload = token_payload, status: 200)
    FakeHTTPClient.new do |url, _params|
      url == zone.metadata_url ? json_response(zone.metadata) : json_response(payload, status: status)
    end
  end

  def token_call(http)
    http.calls.find { |call| call.url == zone.token_url }
  end

  def exchange(http, **options)
    defaults = { code: "auth-code", code_verifier: "verifier", redirect_uri: "http://127.0.0.1:8765/callback" }
    Keycardai::OAuth.exchange_authorization_code(zone.issuer, http_client: http, **defaults, **options)
  end

  [
    ["explicit", "", { scope: "openid offline_access" }, ["openid offline_access"]],
    ["foreground", "?scope=openid%20offline_access", { scope: "openid" }, ["openid"]],
    ["omitted", "", {}, []],
    ["inherited", "?scope=openid%20offline_access", {}, ["openid offline_access"]]
  ].each do |name, query, options, expected|
    it "36: sends or preserves #{name} scope for authorize and authenticate" do
      endpoint = "#{zone.issuer}/oauth/authorize#{query}"
      direct = Keycardai::OAuth.build_authorize_url(
        endpoint, client_id: "cid", redirect_uri: "http://127.0.0.1/callback", code_challenge: "challenge", **options
      )
      discovery = FakeHTTPClient.new do |_url, _params|
        json_response(zone.metadata.merge("authorization_endpoint" => endpoint))
      end
      browser_url = nil
      stopped = Class.new(StandardError)
      browser = lambda do |url|
        browser_url = url
        raise stopped
      end

      expect do
        Keycardai::OAuth.authenticate(
          issuer: zone.issuer, client_id: "cid", port: 0, http_client: discovery, browser_opener: browser, **options
        )
      end.to raise_error(stopped)

      [direct, browser_url].each do |url|
        expect(URI.decode_www_form(URI(url).query).filter_map { |key, value| value if key == "scope" }).to eq(expected)
      end
    end
  end

  [
    ["offline scope without a refresh token", { "scope" => "openid offline_access" }, %w[openid offline_access]],
    ["foreground scope with a refresh token", { "scope" => "openid", "refresh_token" => "rt" }, ["openid"]],
    ["no scope with a refresh token", { "refresh_token" => "rt" }, nil]
  ].each do |name, fields, expected|
    it "36: reports #{name} from the token response" do
      result = exchange(token_http(token_payload.merge(fields)), client_id: "cid")

      expect(result.scope).to eq(expected)
      expect(result.refresh_token).to eq(fields["refresh_token"])
    end
  end

  it "1: generates a 43-128 character unreserved-character verifier" do
    default_verifier = Keycardai::OAuth::PKCE.generate_code_verifier
    shortest = Keycardai::OAuth::PKCE.generate_code_verifier(length: 43)

    expect(default_verifier.length).to eq(128)
    expect(shortest.length).to eq(43)
    expect(default_verifier).to match(/\A[A-Za-z0-9\-._~]+\z/)
    expect { Keycardai::OAuth::PKCE.generate_code_verifier(length: 42) }.to raise_error(ArgumentError)
    expect { Keycardai::OAuth::PKCE.generate_code_verifier(length: 129) }.to raise_error(ArgumentError)
  end

  it "2: derives the S256 challenge as BASE64URL(SHA-256(verifier))" do
    # Test vector from RFC 7636 appendix B.
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

    challenge = Keycardai::OAuth::PKCE.generate_code_challenge(verifier)

    expect(challenge).to eq("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    expect(Keycardai::OAuth::PKCE.generate_code_challenge(verifier, method: "plain")).to eq(verifier)
  end

  it "3: builds the authorize URL with the PKCE and scope parameters" do
    pair = Keycardai::OAuth::PKCE.generate_pair
    url = Keycardai::OAuth.build_authorize_url(
      "#{zone.issuer}/oauth/authorize",
      client_id: "cid", redirect_uri: "http://127.0.0.1:8765/callback",
      code_challenge: pair.code_challenge, code_challenge_method: pair.code_challenge_method,
      scope: "openid profile"
    )

    uri = URI(url)
    params = URI.decode_www_form(uri.query).to_h
    expect("#{uri.scheme}://#{uri.host}#{uri.path}").to eq("#{zone.issuer}/oauth/authorize")
    expect(params).to include(
      "response_type" => "code",
      "client_id" => "cid",
      "redirect_uri" => "http://127.0.0.1:8765/callback",
      "code_challenge" => pair.code_challenge,
      "code_challenge_method" => "S256",
      "scope" => "openid profile"
    )
    expect(URI.decode_www_form(uri.query).map(&:first)).not_to include("resource")
  end

  it "3a: preserves endpoint parameters and replaces inherited SDK parameters" do
    url = Keycardai::OAuth.build_authorize_url(
      "https://as.example/authorize?tenant=acme&client_id=x&client%5Fid=y",
      client_id: "sdk-client", redirect_uri: "https://app.example.com/callback", code_challenge: "challenge"
    )

    params = URI.decode_www_form(URI(url).query).group_by(&:first).transform_values { |pairs| pairs.map(&:last) }
    expect(params).to include("tenant" => ["acme"], "client_id" => ["sdk-client"])
    expect(params.values.map(&:length)).to all(eq(1))
  end

  it "3b: replaces inherited resources with distinct SDK resources in order" do
    endpoint = "https://as.example/authorize?resource=https://old"
    options = { client_id: "sdk-client", redirect_uri: "https://app.example.com/callback", code_challenge: "challenge" }

    [[%w[a b], %w[a b]], [%w[a b a], %w[a b]], [[], ["https://old"]]].each do |resources, expected|
      url = Keycardai::OAuth.build_authorize_url(endpoint, **options, resources: resources)
      pairs = URI.decode_www_form(URI(url).query)
      expect(pairs.filter_map { |name, value| value if name == "resource" }).to eq(expected)
    end
  end

  it "4: exchanges a code with grant_type, code, code_verifier, and redirect_uri in the body" do
    http = token_http
    response = exchange(http)

    expect(token_call(http).params).to include(
      "grant_type" => "authorization_code",
      "code" => "auth-code",
      "code_verifier" => "verifier",
      "redirect_uri" => "http://127.0.0.1:8765/callback"
    )
    expect(response.access_token).to eq("at_user")
  end

  it "5: a public client sends client_id in the body with no Basic header" do
    http = token_http
    exchange(http, client_id: "cid")

    call = token_call(http)
    expect(call.params).to include("client_id" => "cid")
    expect(call.headers).not_to have_key("Authorization")
  end

  it "6: a confidential client authenticates with HTTP Basic and omits client_id from the body" do
    http = token_http
    exchange(http, client_id: "cid", client_secret: "csecret")

    call = token_call(http)
    expect(call.headers["Authorization"]).to eq("Basic #{["cid:csecret"].pack("m0")}")
    expect(call.params).not_to have_key("client_id")
  end

  it "7: surfaces an OAuth error response as a typed error with its fields" do
    http = token_http({ "error" => "invalid_grant", "error_description" => "code already used" }, status: 400)

    expect { exchange(http) }
      .to raise_error(Keycardai::OAuth::OAuthError) { |e|
        expect(e.error).to eq("invalid_grant")
        expect(e.error_description).to eq("code already used")
        expect(e).to have_attributes(status: 400, retryable?: false)
      }
  end

  it "12: builds the authorize URL with one resource parameter per resources entry" do
    pair = Keycardai::OAuth::PKCE.generate_pair
    resources = ["https://api.acme.test", "https://files.acme.test"]
    url = Keycardai::OAuth.build_authorize_url(
      "#{zone.issuer}/oauth/authorize",
      client_id: "cid", redirect_uri: "http://127.0.0.1:8765/callback",
      code_challenge: pair.code_challenge, code_challenge_method: pair.code_challenge_method,
      resources: resources
    )

    pairs = URI.decode_www_form(URI(url).query)
    expect(pairs.filter_map { |name, value| value if name == "resource" }).to eq(resources)
  end

  it "13: rejects the removed single-resource argument on the authorize URL builder" do
    pair = Keycardai::OAuth::PKCE.generate_pair

    expect do
      Keycardai::OAuth.build_authorize_url(
        "#{zone.issuer}/oauth/authorize",
        client_id: "cid", redirect_uri: "http://127.0.0.1:8765/callback",
        code_challenge: pair.code_challenge, code_challenge_method: pair.code_challenge_method,
        resource: "https://api.acme.test"
      )
    end.to raise_error(ArgumentError, /resource/)
  end

  it "14: the code exchange sends no resource parameter and takes none" do
    http = token_http
    exchange(http)

    expect(token_call(http).params).not_to have_key("resource")
    expect { exchange(http, resource: "https://api.acme.test") }.to raise_error(ArgumentError, /resource/)
  end

  it "rejects a client_secret without a client_id" do
    expect { exchange(token_http, client_secret: "csecret") }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
  end

  it "17: a code exchange with a credential sends its headers and form fields, and no subject_token_type" do
    credential = Keycardai::OAuth::ClientSecret.new("cid", "csecret")
    http = token_http
    exchange(http, credential: credential)

    call = token_call(http)
    expect(call.params).to eq(
      "grant_type" => "authorization_code", "code" => "auth-code", "code_verifier" => "verifier",
      "redirect_uri" => "http://127.0.0.1:8765/callback"
    )
    expect(call.headers["Authorization"]).to eq("Basic #{["cid:csecret"].pack("m0")}")

    workload = Keycardai::OAuth::WorkloadIdentity.new(source: -> { "platform-token" }, client_id: "app_123")
    http = token_http
    exchange(http, credential: workload)

    call = token_call(http)
    expect(call.params).to include(
      "grant_type" => "authorization_code", "code" => "auth-code", "code_verifier" => "verifier",
      "redirect_uri" => "http://127.0.0.1:8765/callback", "client_assertion" => "platform-token",
      "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_id" => "app_123"
    )
    expect(call.params).not_to have_key("subject_token_type")
    expect(call.headers).not_to have_key("Authorization")
  end

  it "18: a credential with client_id or client_secret, or without client authentication, fails before any request" do
    credential = Keycardai::OAuth::ClientSecret.new("cid", "csecret")
    no_client_auth = Object.new
    http = token_http

    expect { exchange(http, credential: credential, client_id: "cid") }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
    expect { exchange(http, credential: credential, client_id: "cid", client_secret: "csecret") }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
    expect { exchange(http, credential: no_client_auth) }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
    expect(http.calls).to be_empty
  end

  it "20: a code exchange with a WebIdentity credential carries its assertion with aud = token_endpoint" do
    Dir.mktmpdir do |dir|
      credential = Keycardai::OAuth::WebIdentity.new(client_id: "client_abc", key_id: "k", storage_dir: dir)
      http = token_http
      exchange(http, credential: credential)

      call = token_call(http)
      claims = decode_jwt_part(call.params.fetch("client_assertion").split(".")[1])
      expect(claims).to include("aud" => zone.token_url, "iss" => "client_abc")
      expect(call.headers).not_to have_key("Authorization")
    end
  end

  it "21: a failing client authentication raises the credential's error and sends no token request" do
    credential = Keycardai::OAuth::WorkloadIdentity.new(source: -> { raise IOError, "no token" }, client_id: "acr_123")
    http = token_http

    expect { exchange(http, credential: credential) }
      .to raise_error(Keycardai::OAuth::WorkloadIdentityRuntimeError)
    expect(token_call(http)).to be_nil
  end
  def refresh(http, **options)
    Keycardai::OAuth.refresh_authorization(zone.issuer, refresh_token: "rt1", client_id: "cid", http_client: http,
                                                        **options)
  end

  [
    ["explicit offline scope", { scopes: ["offline_access"] }, "openid", ["offline_access"]],
    ["explicit multiple scopes", { scopes: %w[openid offline_access] }, "offline_access", ["openid offline_access"]],
    ["empty scopes", { scopes: [] }, "offline_access", []],
    ["omitted scopes", {}, "offline_access", []]
  ].each do |name, options, prior_scope, expected|
    it "37: refreshes with #{name} and leaves missing response scope unset" do
      http = FakeHTTPClient.new do |url, params|
        if url == zone.metadata_url
          json_response(zone.metadata)
        elsif params.to_h.fetch("grant_type") == "authorization_code"
          json_response(token_payload.merge("scope" => prior_scope, "refresh_token" => "rt"))
        else
          json_response({ "access_token" => "renewed", "refresh_token" => "rotated" })
        end
      end
      grant = exchange(http, client_id: "cid")
      expect(grant.scope).to eq([prior_scope])

      result = refresh(http, refresh_token: grant.refresh_token, **options)

      refresh_call = http.calls.select { |call| call.url == zone.token_url }.last
      expect(refresh_call.params.to_h).to include("grant_type" => "refresh_token", "refresh_token" => "rt")
      expect(refresh_call.params.filter_map { |key, value| value if key == "scope" }).to eq(expected)
      expect(result).to have_attributes(access_token: "renewed", refresh_token: "rotated", scope: nil)
    end
  end

  it "15: sends one resource parameter per entry and space-joins scopes" do
    http = token_http
    refresh(http, resources: ["https://a.acme.test", "https://b.acme.test"], scopes: %w[read write])

    params = token_call(http).params
    expect(params.filter_map { |key, value| value if key == "resource" }).to eq(["https://a.acme.test", "https://b.acme.test"])
    expect(params.to_h["scope"]).to eq("read write")
  end

  it "15: returns the rotated refresh token, nil when the server kept the old one" do
    rotated = refresh(token_http({ "access_token" => "at2", "token_type" => "Bearer", "refresh_token" => "rt2" }))
    expect(rotated.access_token).to eq("at2")
    expect(rotated.refresh_token).to eq("rt2")

    expect(refresh(token_http).refresh_token).to be_nil
  end

  it "15: invalid_grant is an OAuthError with the code" do
    http = token_http({ "error" => "invalid_grant", "error_description" => "expired" }, status: 400)

    expect { refresh(http) }.to raise_error(Keycardai::OAuth::OAuthError) { |e|
      expect(e.error).to eq("invalid_grant")
      expect(e).not_to be_retryable
    }
  end

  # A credential that returns both a header and form fields, so the tests see
  # each one merged into the request. It records the issuer and endpoint of
  # every call.
  recording_credential = Class.new do
    attr_reader :calls

    def initialize
      @calls = []
    end

    def client_authentication(issuer:, endpoint:)
      @calls << [issuer, endpoint]
      Keycardai::OAuth::ClientAuthentication.new(headers: { "X-Client-Auth" => "header" },
                                                 params: { "client_assertion" => "assertion" })
    end
  end

  base_params = [%w[grant_type refresh_token], %w[refresh_token rt1], ["resource", "https://a.acme.test"]]
  jwt_bearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

  # Each way to authenticate a refresh, with the exact form fields and
  # headers it sends. No row sends subject_token_type.
  [
    { row: "15", name: "a public client_id",
      options: -> { { client_id: "cid" } },
      params: base_params + [%w[client_id cid]],
      headers: { "Accept" => "application/json" } },
    { row: "15", name: "a client_id and client_secret",
      options: -> { { client_id: "cid", client_secret: "csecret" } },
      params: base_params,
      headers: { "Accept" => "application/json", "Authorization" => "Basic #{["cid:csecret"].pack("m0")}" } },
    { row: "16", name: "a credential with a header and form fields",
      options: -> { { credential: recording_credential.new } },
      params: base_params + [%w[client_assertion assertion]],
      headers: { "Accept" => "application/json", "X-Client-Auth" => "header" },
      calls: [["https://acme.test", "https://acme.test/oauth/token"]] },
    { row: "16", name: "a WorkloadIdentity credential",
      options: lambda {
        { credential: Keycardai::OAuth::WorkloadIdentity.new(source: -> { "platform-token" }, client_id: "acr_123") }
      },
      params: base_params + [%w[client_id acr_123], %w[client_assertion platform-token],
                             ["client_assertion_type", jwt_bearer]],
      headers: { "Accept" => "application/json" } },
    { row: "16", name: "a ClientSecret credential",
      options: -> { { credential: Keycardai::OAuth::ClientSecret.new("cid", "csecret") } },
      params: base_params,
      headers: { "Accept" => "application/json", "Authorization" => "Basic #{["cid:csecret"].pack("m0")}" } }
  ].each do |example|
    it "#{example[:row]}: refresh with #{example[:name]} and one resource sends that client authentication only" do
      http = token_http
      options = example[:options].call
      Keycardai::OAuth.refresh_authorization(zone.issuer, refresh_token: "rt1", resources: ["https://a.acme.test"],
                                                          http_client: http, **options)

      call = token_call(http)
      expect(call.params).to eq(example[:params])
      expect(call.headers).to eq(example[:headers])
      expect(options[:credential].calls).to eq(example[:calls]) if example.key?(:calls)
    end
  end

  it "16: refresh with a WebIdentity credential signs an assertion with aud = token_endpoint" do
    Dir.mktmpdir do |dir|
      http = token_http
      credential = Keycardai::OAuth::WebIdentity.new(client_id: "cid", key_id: "refresh-key", storage_dir: dir)
      Keycardai::OAuth.refresh_authorization(zone.issuer, refresh_token: "rt1", credential: credential,
                                                          http_client: http)

      params = token_call(http).params
      expect(params.map(&:first)).to eq(%w[grant_type refresh_token client_assertion client_assertion_type])
      expect(params.to_h["client_assertion_type"]).to eq(jwt_bearer)
      claims = decode_jwt_part(params.to_h.fetch("client_assertion").split(".")[1])
      expect(claims).to include("iss" => "cid", "sub" => "cid", "aud" => zone.token_url)
    end
  end

  [
    { name: "credential together with client_id",
      options: { credential: Keycardai::OAuth::ClientSecret.new("cid", "csecret"), client_id: "cid" },
      message: "pass a credential or client_id, not both" },
    { name: "credential together with client_secret",
      options: { credential: Keycardai::OAuth::ClientSecret.new("cid", "csecret"), client_secret: "csecret" },
      message: "pass a credential or client_secret, not both" },
    { name: "credential together with client_id and client_secret",
      options: { credential: Keycardai::OAuth::ClientSecret.new("cid", "csecret"), client_id: "cid",
                 client_secret: "csecret" },
      message: "pass a credential or client_id and client_secret, not both" },
    { name: "a credential without client authentication",
      options: { credential: Object.new },
      message: "Object does not provide client authentication" },
    { name: "a WorkloadIdentity credential without client_id",
      options: { credential: Keycardai::OAuth::WorkloadIdentity.new(source: -> { raise "source called" }) },
      message: "WorkloadIdentity: client_id is required for interactive grants " \
               "(the public ID of a v2 token credential)" },
    { name: "neither credential nor client_id",
      options: {},
      message: "pass a credential or a client_id" },
    { name: "an empty client_id",
      options: { client_id: "" },
      message: "pass a credential or a client_id" },
    { name: "a client_secret without a client_id",
      options: { client_secret: "csecret" },
      message: "pass a credential or a client_id" }
  ].each do |example|
    it "16: #{example[:name]} is a configuration error before any request" do
      http = token_http

      expect do
        Keycardai::OAuth.refresh_authorization(zone.issuer, refresh_token: "rt1", http_client: http,
                                                            **example[:options])
      end.to raise_error(Keycardai::OAuth::ConfigurationError, example[:message])
      expect(http.calls).to be_empty
    end
  end

  it "15: a 5xx with no OAuth body raises HTTPError" do
    http = token_http({}, status: 503)

    expect { refresh(http) }.to raise_error(Keycardai::OAuth::HTTPError) { |e| expect(e.status).to eq(503) }
  end
end
