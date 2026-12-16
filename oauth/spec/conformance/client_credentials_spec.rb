# frozen_string_literal: true

# Conformance suite for keycard-sdk-spec specs/oauth-client/client-credentials.md.
# Each example maps to a row of the spec's Unit Tests table.
RSpec.describe Keycardai::OAuth::ClientCredentialsClient do
  let(:zone) { ZoneFixture.new }
  let(:assertion_type) { "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
  let(:token_payload) do
    { "access_token" => "at_workload", "token_type" => "Bearer", "expires_in" => 600, "scope" => "read" }
  end

  def token_http(payload = token_payload, status: 200)
    FakeHTTPClient.new do |url, _params|
      url == zone.metadata_url ? json_response(zone.metadata) : json_response(payload, status: status)
    end
  end

  def client(http, **options)
    described_class.new(issuer: zone.issuer, http_client: http, **options)
  end

  def token_call(http)
    http.calls.find { |call| call.url == zone.token_url }
  end

  def request(subject)
    subject.request_token(scope: "read")
  end

  include_examples "token-endpoint discovery is not sticky", %w[7 8 9 10 11 12]
  include_examples "supplied token metadata", 13

  def expect_supplied_authentication(credential, issuer)
    expect(credential).to receive(:client_authentication).with(issuer: issuer, endpoint: supplied_endpoint)
                                                         .and_call_original
  end

  it "1: a request with a scope sets grant_type=client_credentials and scope in the body" do
    http = token_http
    client(http).request_token(scope: "read")

    expect(token_call(http).params).to include("grant_type" => "client_credentials", "scope" => "read")
  end

  it "2: a resource is form-encoded in the body" do
    http = token_http
    client(http).request_token(resource: "https://api.acme.test")

    expect(token_call(http).params).to include("resource" => "https://api.acme.test")
  end

  it "3: a shared-secret client sends an HTTP Basic Authorization header" do
    http = token_http
    client(http, client_id: "cid", client_secret: "csecret").request_token

    expect(token_call(http).headers["Authorization"]).to eq("Basic #{["cid:csecret"].pack("m0")}")
  end

  it "4: client_assertion and client_assertion_type are form-encoded in the body" do
    http = token_http
    client(http).request_token(
      client_assertion: "assertion-jwt",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    )

    expect(token_call(http).params).to include(
      "client_assertion" => "assertion-jwt",
      "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    )
  end

  it "4a: client_assertion, client_assertion_type, and client_id are form-encoded with no Basic header" do
    http = token_http
    client(http).request_token(
      client_assertion: "assertion-jwt",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_id: "app_123"
    )

    call = token_call(http)
    expect(call.params).to include(
      "client_assertion" => "assertion-jwt",
      "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      "client_id" => "app_123"
    )
    expect(call.headers).not_to have_key("Authorization")
  end

  ["app_123", nil].each do |id|
    it "4b: applies a configured workload assertion (client_id: #{id.inspect})" do
      http = token_http
      credential = Keycardai::OAuth::WorkloadIdentity.new(source: -> { "platform-token" }, client_id: id)
      allow(credential).to receive(:client_authentication).and_call_original

      client(http, credential: credential).request_token(scope: "read")

      expect(credential).to have_received(:client_authentication)
        .with(issuer: zone.issuer, endpoint: zone.token_url).once
      call = token_call(http)
      expect(call.params).to eq({
        "grant_type" => "client_credentials", "scope" => "read",
        "client_assertion" => "platform-token", "client_assertion_type" => assertion_type,
        "client_id" => id
      }.compact)
      expect(call.headers).not_to have_key("Authorization")
    end
  end

  it "4c: rejects a credential with separate Basic shorthand at construction" do
    http = token_http
    credential = Keycardai::OAuth::ClientSecret.new("configured", "secret")

    expect { client(http, credential: credential, client_id: "raw", client_secret: "secret") }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
    expect(http.calls).to be_empty
  end

  it "rejects a credential without client authentication at construction" do
    http = token_http
    credential = Object.new
    credential.define_singleton_method(:authorization_header) { |**| "Basic #{["cid:csecret"].pack("m0")}" }

    expect { client(http, credential: credential) }
      .to raise_error(Keycardai::OAuth::ConfigurationError, /does not provide client authentication/)
    expect(http.calls).to be_empty
  end

  [Keycardai::OAuth::ClientSecret, Keycardai::OAuth::WorkloadIdentity].product(["request-id", nil]).each do |type, id|
    it "4d: bypasses configured #{type.name.split("::").last} for an explicit assertion (client_id: #{id.inspect})" do
      http = token_http
      credential = instance_double(type)
      expect(credential).not_to receive(:client_authentication)

      client(http, credential: credential).request_token(
        client_assertion: "request-jwt", client_assertion_type: assertion_type, client_id: id
      )

      call = token_call(http)
      expect(call.params).to eq({
        "grant_type" => "client_credentials", "client_assertion" => "request-jwt",
        "client_assertion_type" => assertion_type, "client_id" => id
      }.compact)
      expect(call.headers).not_to have_key("Authorization")
    end
  end

  it "rejects a request client_id beside a configured assertion credential before any request" do
    http = token_http
    credential = Keycardai::OAuth::WorkloadIdentity.new(source: -> { "platform-token" }, client_id: "app_123")

    expect { client(http, credential: credential).request_token(client_id: "other") }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
    expect(http.calls).to be_empty
  end

  it "fails an unconfigured zone on a multi-zone ClientSecret before discovery" do
    http = token_http
    credential = Keycardai::OAuth::ClientSecret.new({ zone.issuer => %w[cid csecret] })

    expect { client(http, credential: credential).request_token(issuer: "https://unknown.example") }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
    expect(http.calls).to be_empty
  end

  it "rejects a body client_id on a Basic-authenticated client before any request" do
    http = token_http

    expect { client(http, client_id: "cid", client_secret: "csecret").request_token(client_id: "app_123") }
      .to raise_error(Keycardai::OAuth::ConfigurationError)
    expect(http.calls).to be_empty
  end

  it "accepts a body client_id on a client whose credential sends no Basic header" do
    http = token_http
    credential = Keycardai::OAuth::WorkloadIdentity.new(source: -> { "platform-token" })

    client(http, credential: credential).request_token(client_assertion: "platform-token", client_id: "app_123")

    call = token_call(http)
    expect(call.params).to include("client_id" => "app_123")
    expect(call.headers).not_to have_key("Authorization")
  end

  it "5: parses a 2xx token response" do
    response = client(token_http).request_token

    expect(response).to have_attributes(
      access_token: "at_workload", token_type: "Bearer", expires_in: 600, scope: %w[read]
    )
  end

  api_key_method = { "in" => "header", "name" => "X-API-Key" }
  password_method = { "username" => { "in" => "header", "name" => "X-User" },
                      "password" => { "in" => "header", "name" => "X-Secret" } }
  [
    ["5a: keeps a Keycard-API-Key response's method", { "token_type" => "Keycard-API-Key", "method" => api_key_method },
     { token_type: "Keycard-API-Key", method: api_key_method }],
    ["5b: keeps a Keycard-Password response's username and method",
     { "token_type" => "Keycard-Password", "username" => "svc-user", "method" => password_method },
     { token_type: "Keycard-Password", username: "svc-user", method: password_method }],
    ["5c: keeps a Basic response's user_id", { "token_type" => "Basic", "user_id" => "svc" },
     { token_type: "Basic", user_id: "svc" }]
  ].each do |name, members, expected|
    it name do
      response = client(token_http({ "access_token" => "at_workload" }.merge(members))).request_token

      expect(response).to have_attributes(expected)
    end
  end

  it "6: surfaces an OAuth error response as a typed error with its fields" do
    http = token_http({ "error" => "invalid_client", "error_description" => "bad secret" }, status: 401)

    expect { client(http).request_token }
      .to raise_error(Keycardai::OAuth::OAuthError) { |e|
        expect(e.error).to eq("invalid_client")
        expect(e.error_description).to eq("bad secret")
      }
  end

  it "6a: preserves the denial reason separately from the description" do
    http = token_http({ "error" => "access_denied", "error_description" => "Denied", "reason" => "custom_denial" },
                      status: 400)

    expect { client(http).request_token }
      .to raise_error(Keycardai::OAuth::OAuthError) { |e|
        expect(e.reason).to eq("custom_denial")
        expect(e.error_description).to eq("Denied")
        expect(e).not_to be_retryable
      }
  end

  it "6b: leaves an omitted reason nil without changing retryability" do
    http = token_http({ "error" => "access_denied", "error_description" => "Denied" }, status: 400)

    expect { client(http).request_token }
      .to raise_error(Keycardai::OAuth::OAuthError) { |e|
        expect(e.reason).to be_nil
        expect(e.error_description).to eq("Denied")
        expect(e).not_to be_retryable
      }
  end
end
