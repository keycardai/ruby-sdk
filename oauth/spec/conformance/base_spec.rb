# frozen_string_literal: true

RSpec.describe Keycardai::OAuth, "authorization-server URL policy" do
  let(:zone) { ZoneFixture.new(issuer: issuer) }
  let(:issuer) { "https://acme.test" }
  let(:credential) { described_class::ClientSecret.new("cid", "test-secret") }
  let(:browser) { ->(url) { throw :browser_opened, url } }
  let(:metadata) do
    zone.metadata(oidc: true, device: true).merge(
      "introspection_endpoint" => "#{issuer}/introspect", "revocation_endpoint" => "#{issuer}/revoke"
    )
  end
  let(:http) { FakeHTTPClient.new { |url| url == zone.metadata_url ? json_response(metadata) : endpoint_response } }

  def device_client
    described_class::DeviceAuthorizationClient.new(issuer: issuer, client_id: "cid", http_client: http)
  end

  shared_examples "authorization-server transport" do |field, operation|
    context "with a non-loopback HTTP issuer" do
      let(:issuer) { "http://acme.test" }

      it "12: rejects the issuer before any request or browser open" do
        expect { instance_exec(&operation) }.to raise_error(described_class::ConfigurationError, /issuer/)
        expect(http.requests).to be_empty
      end
    end

    if field
      context "with an insecure #{field}" do
        let(:metadata) { super().merge(field => "http://localhost.evil.test/endpoint") }

        it "12a: rejects the endpoint after discovery and before using it" do
          expect { instance_exec(&operation) }.to raise_error(described_class::ConfigurationError, /#{field}/)
          expect(http.requests).to eq([zone.metadata_url])
        end
      end
    end

    %w[http://localhost:8080 http://127.0.0.1 http://[::1]:3000 http://127.12.34.56].each do |loopback|
      context "with issuer #{loopback}" do
        let(:issuer) { loopback }

        it "12b: uses the loopback issuer and its advertised endpoint" do
          opened = catch(:browser_opened) { instance_exec(&operation) }
          requests = [zone.metadata_url]
          if field == "authorization_endpoint"
            expect(opened).to start_with("#{metadata.fetch(field)}?")
          elsif field
            requests << metadata.fetch(field)
          end
          expect(http.requests).to eq(requests)
        end
      end
    end

    unless field == "authorization_endpoint"
      context "when the authorization server redirects" do
        let(:issuer) { server.url("") }
        let(:http) { described_class::HTTP::NetHTTPClient.new }
        let(:target) { RawHTTPServer.new { :close } }
        let(:server) do
          redirect = RawHTTPServer.response(302, "x" * (described_class::MAX_RESPONSE_BODY_BYTES + 1),
                                            "Location" => target.url.sub("http:", "https:"))
          RawHTTPServer.new do |_method, path|
            if field && path == "/.well-known/oauth-authorization-server"
              RawHTTPServer.json(200, metadata)
            else
              redirect
            end
          end
        end

        after do
          http.close
          server.close
          target.close
        end

        it "12c: reports HTTP 302 without following a redirect with an oversized body" do
          expect { instance_exec(&operation) }
            .to raise_error(described_class::HTTPError) { |error| expect(error.status).to eq(302) }
          expect(target.connections).to eq(0)
        end
      end
    end
  end

  context "during discovery" do
    include_examples "authorization-server transport", nil, lambda {
      described_class.fetch_authorization_server_metadata(issuer, http_client: http)
    }
  end

  context "during JWKS lookup" do
    let(:endpoint_response) { json_response(zone.jwks) }

    include_examples "authorization-server transport", "jwks_uri", lambda {
      described_class::JWKSKeyring.new(http_client: http).key(issuer, "kid-1", "RS256")
    }
  end

  context "during token operations" do
    let(:endpoint_response) { json_response({ "access_token" => "at" }) }

    {
      "token exchange" => -> { exchange_client.exchange_token(subject_token: "subject") },
      "impersonation" => -> { exchange_client.impersonate(user_identifier: "user", resource: "https://api.acme.test") },
      "client credentials" => lambda {
        described_class::ClientCredentialsClient.new(issuer: issuer, http_client: http).request_token
      },
      "code exchange" => lambda {
        described_class.exchange_authorization_code(issuer, code: "code", code_verifier: "verifier",
                                                            redirect_uri: "http://localhost/cb", http_client: http)
      },
      "refresh" => lambda {
        described_class.refresh_authorization(issuer, refresh_token: "rt", client_id: "cid", http_client: http)
      },
      "device poll" => -> { device_client.poll_token(device_authorization) }
    }.each do |name, operation|
      context "during #{name}" do
        include_examples "authorization-server transport", "token_endpoint", operation
      end
    end

    def exchange_client
      described_class::TokenExchangeClient.new(issuer: issuer, credential: credential, http_client: http)
    end

    def device_authorization
      described_class::DeviceAuthorization.new(device_code: "device-code", user_code: "user-code",
                                               verification_uri: "#{issuer}/verify", expires_in: 60,
                                               expires_at: Time.now + 60)
    end
  end

  context "during device authorization" do
    let(:endpoint_response) do
      json_response({ "device_code" => "device-code", "user_code" => "user-code",
                      "verification_uri" => "#{issuer}/verify", "expires_in" => 60 })
    end

    include_examples "authorization-server transport", "device_authorization_endpoint", lambda {
      device_client.request_device_authorization
    }
  end

  context "during introspection" do
    let(:endpoint_response) { json_response({ "active" => false }) }

    include_examples "authorization-server transport", "introspection_endpoint", lambda {
      described_class.introspect_token(issuer, token: "at", credential: credential, http_client: http)
    }
  end

  context "during revocation" do
    let(:endpoint_response) { json_response({}) }

    include_examples "authorization-server transport", "revocation_endpoint", lambda {
      described_class.revoke_token(issuer, token: "rt", credential: credential, http_client: http)
    }
  end

  context "during client registration" do
    let(:endpoint_response) { json_response({ "client_id" => "cid" }, status: 201) }

    include_examples "authorization-server transport", "registration_endpoint", lambda {
      described_class.register_client(issuer, http_client: http)
    }
  end

  context "during userinfo fetch" do
    let(:endpoint_response) { json_response({ "sub" => "user" }) }

    include_examples "authorization-server transport", "userinfo_endpoint", lambda {
      described_class.fetch_userinfo(issuer, access_token: "at", http_client: http)
    }

    it "12: rejects an insecure issuer in caller-supplied metadata" do
      supplied = described_class::AuthorizationServerMetadata.new(issuer: "http://acme.test",
                                                                  userinfo_endpoint: zone.userinfo_url)

      expect { described_class.fetch_userinfo(nil, access_token: "at", metadata: supplied, http_client: http) }
        .to raise_error(described_class::ConfigurationError, /metadata issuer/)
      expect(http.requests).to be_empty
    end
  end

  context "before opening the authorization page" do
    include_examples "authorization-server transport", "authorization_endpoint", lambda {
      described_class.authenticate(issuer: issuer, client_id: "cid", http_client: http,
                                   port: 0, browser_opener: browser)
    }
  end
end

RSpec.describe "Base metadata caching" do
  let(:zone) { ZoneFixture.new }
  let(:clock) { FakeClock.new }

  def subject_with(*failures)
    http = FakeHTTPClient.new do |url|
      next json_response({ "access_token" => "at", "token_type" => "Bearer" }) if url == zone.token_url

      failure = failures.shift
      failure ? failure.call : json_response(zone.metadata)
    end
    client = Keycardai::OAuth::ClientCredentialsClient.new(
      issuer: zone.issuer, http_client: http, clock: clock, discovery_ttl: 60
    )
    [client, http]
  end

  def unavailable(status, header)
    -> { Keycardai::OAuth::HTTP::Response.new(status: status, headers: { "retry-after" => [header] }, body: "{}") }
  end

  def network_error
    -> { raise Keycardai::OAuth::NetworkError, "connection refused" }
  end

  [429, 503].product([5, 120], %i[seconds date]).each do |status, seconds, format|
    it "2: honors HTTP #{status} Retry-After of #{seconds} seconds as #{format}, capped at 60 seconds" do
      header = format == :date ? (clock.call + seconds).httpdate : seconds.to_s
      client, http = subject_with(unavailable(status, header))
      expect { client.request_token }.to raise_error(Keycardai::OAuth::HTTPError)
      clock.sleep([60, seconds].min - 0.5)
      expect { client.request_token }.to raise_error(Keycardai::OAuth::HTTPError)
      expect(http.request_count(zone.metadata_url)).to eq(1)
      clock.sleep(0.5)
      expect(client.request_token.access_token).to eq("at")
    end
  end

  it "1a: an oversized 429 without Retry-After starts no retry delay" do
    oversized = -> { raise Keycardai::OAuth::ResponseBodyTooLargeError.new(status: 429) }
    client, http = subject_with(oversized)
    expect { client.request_token }.to raise_error(Keycardai::OAuth::ResponseBodyTooLargeError) do |err|
      expect(err.status).to eq(429)
    end
    expect(client.request_token.access_token).to eq("at")
    expect(http.request_count(zone.metadata_url)).to eq(2)
  end

  it "3: exponentially backs off repeated failures, capping jittered delays at 30 seconds" do
    client, http = subject_with(*Array.new(7, network_error))
    [1, 2, 4, 8, 16, 32, 64].each_with_index do |step, i|
      expect { client.request_token }.to raise_error(Keycardai::OAuth::NetworkError)
      lower = [30, step * 0.8].min - 0.01
      clock.sleep(lower)
      expect { client.request_token }.to raise_error(Keycardai::OAuth::NetworkError)
      expect(http.request_count(zone.metadata_url)).to eq(i + 1)
      clock.sleep([30, step * 1.2].min - lower + 0.01)
    end
    expect(client.request_token.access_token).to eq("at")
  end

  it "3: backs off repeated oversized 5xx responses without Retry-After" do
    failures = [503, 502].map { |status| -> { raise Keycardai::OAuth::ResponseBodyTooLargeError.new(status: status) } }
    client, http = subject_with(*failures)
    [1, 2].each_with_index do |step, i|
      expect { client.request_token }.to raise_error(Keycardai::OAuth::ResponseBodyTooLargeError)
      clock.sleep((step * 0.8) - 0.01)
      expect { client.request_token }.to raise_error(Keycardai::OAuth::ResponseBodyTooLargeError)
      expect(http.request_count(zone.metadata_url)).to eq(i + 1)
      clock.sleep((step * 0.4) + 0.02)
    end
    expect(client.request_token.access_token).to eq("at")
  end

  it "2: rejects invalid Retry-After dates, including normalized calendar dates" do
    day = clock.call + 5
    [
      day.strftime("%a, %d %b %Y %H:%M GMT"),
      "#{day.httpdate} junk",
      day.strftime("%a, 32 %b %Y %T GMT")
    ].each do |header|
      client, http = subject_with(unavailable(429, header))
      expect { client.request_token }.to raise_error(Keycardai::OAuth::HTTPError)
      expect(client.request_token.access_token).to eq("at")
      expect(http.request_count(zone.metadata_url)).to eq(2)
    end
  end

  it "2: accepts space- and zero-padded asctime day numbers" do
    time = Time.utc(2024, 11, 6, 12)
    retry_state = Keycardai::OAuth.const_get(:MetadataRetry).new(-> { time })
    ["Wed Nov  6 12:00:05 2024", "Wed Nov 06 12:00:05 2024"].each_with_index do |header, issuer|
      error = Keycardai::OAuth::HTTPError.new("unavailable", status: 429, retry_after: header)
      expect { retry_state.fetch(issuer) { raise error } }.to raise_error(Keycardai::OAuth::HTTPError)
      expect { retry_state.fetch(issuer) { flunk("unexpected fetch") } }.to raise_error(Keycardai::OAuth::HTTPError)
    end
  end

  it "2: reads Retry-After defensively from unsupported or symbol-keyed headers" do
    response = Keycardai::OAuth::HTTP::Response
    expect(response.new(status: 429, headers: nil, body: "").retry_after).to be_nil
    expect(response.new(status: 429, headers: { "Retry-After": ["5"] }, body: "").retry_after).to eq("5")
  end

  it "3: uses monotonic deadlines, independent of later wall time changes" do
    ticks = 0
    retry_state = Keycardai::OAuth.const_get(:MetadataRetry).new(clock, monotonic_clock: -> { ticks })
    error = Keycardai::OAuth::HTTPError.new("unavailable", status: 503, retry_after: (clock.call + 5).httpdate)
    expect { retry_state.fetch(:issuer) { raise error } }.to raise_error(Keycardai::OAuth::HTTPError)
    clock.sleep(3600)
    expect { retry_state.fetch(:issuer) { flunk("unexpected fetch") } }.to raise_error(Keycardai::OAuth::HTTPError)
    ticks = 5
    expect(retry_state.fetch(:issuer) { ticks * 2 }).to eq(10)
  end

  it "3: the default client keeps its retry delay when wall time jumps" do
    wall = Time.utc(2025, 1, 1)
    allow(Time).to receive(:now) { wall }
    failure = unavailable(503, "60")
    http = FakeHTTPClient.new do |url|
      if url == zone.token_url
        json_response({ "access_token" => "at", "token_type" => "Bearer" })
      else
        response = failure
        failure = nil
        response ? response.call : json_response(zone.metadata)
      end
    end
    client = Keycardai::OAuth::ClientCredentialsClient.new(issuer: zone.issuer, http_client: http)
    expect { client.request_token }.to raise_error(Keycardai::OAuth::HTTPError)
    wall += 3600
    expect { client.request_token }.to raise_error(Keycardai::OAuth::HTTPError)
    expect(http.request_count(zone.metadata_url)).to eq(1)
  end

  it "3: bounds shared retry state and ignores a failure after concurrent invalidation" do
    retry_state = Keycardai::OAuth.const_get(:MetadataRetry).new(clock)
    error = Keycardai::OAuth::NetworkError.new("unavailable")
    129.times { |i| expect { retry_state.fetch(i) { raise error } }.to raise_error(Keycardai::OAuth::NetworkError) }
    expect { retry_state.fetch(128) { flunk("unexpected fetch") } }.to raise_error(Keycardai::OAuth::NetworkError)
    expect(retry_state.fetch(0) { clock.call }).to eq(clock.call)
    entered = Queue.new
    release = Queue.new
    worker = Thread.new do
      retry_state.fetch(:issuer) do
        entered << true
        release.pop
        raise error
      end
    rescue Keycardai::OAuth::NetworkError => e
      e
    end
    entered.pop
    retry_state.clear
    release << true
    expect(worker.value).to equal(error)
    expect(retry_state.fetch(:issuer) { clock.call }).to eq(clock.call)
  end

  it "4: a successful fetch resets the backoff for the next refresh" do
    client, = subject_with(network_error, network_error, nil, network_error)
    [1.2, 2.4].each do |delay|
      expect { client.request_token }.to raise_error(Keycardai::OAuth::NetworkError)
      clock.sleep(delay)
    end
    expect(client.request_token.access_token).to eq("at")
    clock.sleep(61)
    expect { client.request_token }.to raise_error(Keycardai::OAuth::NetworkError)
    clock.sleep(1.2)
    expect(client.request_token.access_token).to eq("at")
  end

  it "5: a deterministic failure does not start transient backoff" do
    client, = subject_with(-> { json_response(zone.metadata.except("token_endpoint")) })
    expect { client.request_token }.to raise_error(Keycardai::OAuth::ProtocolError)
    expect(client.request_token.access_token).to eq("at")
  end

  it "6: a caller's deadline does not start backoff" do
    client, = subject_with(-> { raise Timeout::Error, "caller deadline" })
    expect { client.request_token }.to raise_error(Timeout::Error, "caller deadline")
    expect(client.request_token.access_token).to eq("at")
  end
end

RSpec.describe "Base insufficient authorization" do
  let(:zone) { ZoneFixture.new }
  let(:resource) { "https://api.example.com" }

  %i[exchange_token impersonate].each do |operation|
    context "with #{operation}" do
      [
        ["8", 400, "insufficient_authorization",
         "User authorization is required for resource https://api.example.com", true, false],
        ["9", 400, "insufficient_authorization", "User consent is required.", true, false],
        ["10", 429, "insufficient_authorization", nil, false, true],
        ["10", 503, "insufficient_authorization", nil, false, true],
        ["11", 400, "access_denied", nil, false, false]
      ].each do |test_case|
        row, status, code, description, matches, retryable = test_case
        it "#{row}: classifies HTTP #{status} with #{code}" do
          uri = "https://auth.example.com/error"
          payload = { "error" => code, "error_description" => description, "error_uri" => uri, "reason" => "denied" }
          http = FakeHTTPClient.new do |url, _params|
            url == zone.metadata_url ? json_response(zone.metadata) : json_response(payload, status: status)
          end
          client = Keycardai::OAuth::TokenExchangeClient.new(issuer: zone.issuer, http_client: http)
          args = operation == :impersonate ? { user_identifier: "alice@example.com" } : { subject_token: "subject" }

          expect { client.public_send(operation, resource: resource, **args) }
            .to raise_error(Keycardai::OAuth::OAuthError) { |error|
              expect(error.class).to eq(Keycardai::OAuth::OAuthError)
              expect(error).to have_attributes(status: status, error: code, error_description: description,
                                               error_uri: uri, reason: "denied")
              expect(error.insufficient_authorization?).to eq(matches)
              expect(error.retryable?).to eq(retryable)
            }
          expect(http.calls.count { |call| call.url == zone.token_url }).to eq(1)
        end
      end
    end
  end
end
