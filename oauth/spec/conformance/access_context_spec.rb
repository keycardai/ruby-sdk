# frozen_string_literal: true

# Conformance suite for keycard-sdk-spec specs/delegated-access/access-context.md.
# Each example maps to a row of the spec's Unit Tests table.
RSpec.describe Keycardai::OAuth::AccessContext do
  let(:token) { Keycardai::OAuth::TokenResponse.from_wire({ "access_token" => "at_a" }) }
  let(:upstream_error) { Keycardai::OAuth::OAuthError.new("rejected", error: "invalid_grant", status: 400) }

  def context_with_token
    described_class.new("https://a.test" => token)
  end

  def context_with_error
    described_class.new.tap { |ctx| ctx.set_resource_error("https://a.test", upstream_error) }
  end

  it "1: access returns the token for a successful resource" do
    expect(context_with_token.access("https://a.test")).to eq(token)
  end

  it "2: access throws ResourceAccessError (resource_error) for a failed resource" do
    expect { context_with_error.access("https://a.test") }
      .to raise_error(Keycardai::OAuth::ResourceAccessError) { |e|
        expect(e.error_type).to eq("resource_error")
        expect(e.error_details).to eq(upstream_error)
      }
  end

  it "3: access throws ResourceAccessError (missing_token) for an ungranted resource" do
    expect { context_with_token.access("https://other.test") }
      .to raise_error(Keycardai::OAuth::ResourceAccessError) { |e|
        expect(e.error_type).to eq("missing_token")
        expect(e.available_resources).to eq(["https://a.test"])
      }
  end

  it "4: access throws ResourceAccessError (global_error) when a global error is set" do
    ctx = context_with_token
    ctx.set_error(upstream_error)

    expect { ctx.access("https://a.test") }
      .to raise_error(Keycardai::OAuth::ResourceAccessError) { |e| expect(e.error_type).to eq("global_error") }
  end

  it "5: resource_error returns the recorded error for a failed resource" do
    expect(context_with_error.resource_error("https://a.test")).to eq(upstream_error)
  end

  it "6: resource_error returns nil for a successful resource" do
    expect(context_with_token.resource_error("https://a.test")).to be_nil
  end

  it "7: errors? is false when all exchanges succeeded" do
    expect(context_with_token.errors?).to be(false)
  end

  it "8: errors? is true when a per-resource exchange failed" do
    expect(context_with_error.errors?).to be(true)
  end

  it "9: errors? is true when a global error is set" do
    ctx = described_class.new
    ctx.set_error(upstream_error)

    expect(ctx.errors?).to be(true)
  end

  it "10: error? is false when only per-resource errors exist" do
    expect(context_with_error.error?).to be(false)
  end

  it "11: status is success when all exchanges succeeded" do
    expect(context_with_token.status).to eq("success")
  end

  it "12: status is partial_error when a per-resource exchange failed" do
    expect(context_with_error.status).to eq("partial_error")
  end

  it "13: status is error when a global error is set" do
    ctx = context_with_error
    ctx.set_error(upstream_error)

    expect(ctx.status).to eq("error")
  end

  it "14: successful_resources lists only resources with tokens" do
    ctx = context_with_token
    ctx.set_resource_error("https://b.test", upstream_error)

    expect(ctx.successful_resources).to eq(["https://a.test"])
  end

  it "15: failed_resources lists only resources with recorded errors" do
    ctx = context_with_token
    ctx.set_resource_error("https://b.test", upstream_error)

    expect(ctx.failed_resources).to eq(["https://b.test"])
  end

  it "16: a later set_resource_error clears the token, and a later set_token clears the error" do
    ctx = context_with_token
    ctx.set_resource_error("https://a.test", upstream_error)
    expect(ctx.successful_resources).to be_empty
    expect(ctx.failed_resources).to eq(["https://a.test"])

    ctx.set_token("https://a.test", token)
    expect(ctx.successful_resources).to eq(["https://a.test"])
    expect(ctx.failed_resources).to be_empty
  end

  describe "exchange_tokens_for_resources" do
    let(:zone) { ZoneFixture.new }

    def client(http)
      Keycardai::OAuth::TokenExchangeClient.new(
        issuer: zone.issuer, client_id: "cid", client_secret: "csecret", http_client: http
      )
    end

    it "populates tokens for every successful exchange" do
      http = FakeHTTPClient.new do |url, params|
        next json_response(zone.metadata) if url == zone.metadata_url

        json_response({ "access_token" => "at_#{params["resource"][%r{https://(\w+)}, 1]}" })
      end

      ctx = Keycardai::OAuth.exchange_tokens_for_resources(
        client: client(http), resources: %w[https://a.test https://b.test], subject_token: "at_subject",
        request_scopes: { "https://a.test" => "read" }
      )

      expect(ctx.status).to eq("success")
      expect(ctx.access("https://a.test").access_token).to eq("at_a")
      expect(ctx.access("https://b.test").access_token).to eq("at_b")
      scoped = http.calls.find { |call| call.params&.fetch("resource", nil) == "https://a.test" }
      expect(scoped.params).to include("scope" => "read")
    end

    it "records a per-resource error without aborting the remaining exchanges" do
      http = FakeHTTPClient.new do |url, params|
        next json_response(zone.metadata) if url == zone.metadata_url

        if params["resource"] == "https://bad.test"
          json_response({ "error" => "invalid_target" }, status: 400)
        else
          json_response({ "access_token" => "at_good" })
        end
      end

      ctx = Keycardai::OAuth.exchange_tokens_for_resources(
        client: client(http), resources: %w[https://bad.test https://good.test], subject_token: "at_subject"
      )

      expect(ctx.status).to eq("partial_error")
      expect(ctx.access("https://good.test").access_token).to eq("at_good")
      expect(ctx.resource_error("https://bad.test")).to be_a(Keycardai::OAuth::OAuthError)
    end

    it "5a: preserves the authorization-server reason in the resource error" do
      http = FakeHTTPClient.new do |url, _params|
        next json_response(zone.metadata) if url == zone.metadata_url

        json_response({ "error" => "access_denied", "reason" => "policy_denied" }, status: 400)
      end

      ctx = Keycardai::OAuth.exchange_tokens_for_resources(
        client: client(http), resources: ["https://a.test"], subject_token: "at_subject"
      )

      expect(ctx.resource_error("https://a.test").reason).to eq("policy_denied")
    end

    it "impersonates instead of exchanging when user_identifier is given" do
      http = FakeHTTPClient.new do |url, _params|
        url == zone.metadata_url ? json_response(zone.metadata) : json_response({ "access_token" => "at_imp" })
      end

      ctx = Keycardai::OAuth.exchange_tokens_for_resources(
        client: client(http), resources: ["https://a.test"], user_identifier: "usr_123"
      )

      call = http.calls.find { |c| c.url == zone.token_url }
      expect(call.params["subject_token_type"]).to eq("urn:keycard:params:oauth:token-type:substitute-user")
      expect(ctx.access("https://a.test").access_token).to eq("at_imp")
    end
  end

  # Rows 17 to 52: AccessContext#http_client against a RecordingHTTPClient
  # base, with no network except row 37. Unless a row says otherwise, the
  # context has a token for https://api.example, and a path alone is on
  # that origin.
  describe "sending requests" do
    let(:api) { "https://api.example" }
    let(:base) { RecordingHTTPClient.new }
    let(:query_key) { { "in" => "query", "name" => "api_key" } }
    let(:header_key) { { "in" => "header", "name" => "X-API-Key" } }
    let(:allow_all) { ->(_from, _to) { true } }
    let(:refuse_all) { ->(_from, _to) { false } }

    def http(tokens, base: self.base, **options)
      described_class.new(tokens).http_client(http_client: base, **options)
    end

    # A base that answers each listed path with a 302 to the given
    # Location, and every other request with an empty 200.
    def redirecting(routes)
      RecordingHTTPClient.new do |sent|
        location = routes[sent.url]
        location ? RecordingHTTPClient.redirect(location) : RecordingHTTPClient.ok
      end
    end

    def refused(reason, message = nil)
      raise_error(Keycardai::OAuth::CredentialPlacementError) do |error|
        expect(error.reason).to eq(reason)
        expect(error.message).to eq(message) if message
      end
    end

    it "17: a scheme placement replaces the caller's Authorization" do
      token = api_key_token({ "in" => "scheme", "name" => "Sentry-Bearer" })
      http({ api => token }).get("#{api}/x", headers: { "Authorization" => "Bearer old" })

      expect(header_values(base.sent.first.headers, "Authorization")).to eq(["Sentry-Bearer k"])
    end

    it "18: a header placement removes the caller's Authorization" do
      http({ api => api_key_token(header_key) }).get("#{api}/x", headers: { "Authorization" => "Bearer old" })

      expect(base.sent.first.headers).to eq("X-API-Key" => "k")
    end

    it "19: a query placement removes the caller's Authorization" do
      http({ api => api_key_token(query_key) }).get("#{api}/x", headers: { "Authorization" => "Bearer old" })

      expect(base.sent.first.to_h.slice(:url, :headers)).to eq(url: "#{api}/x?api_key=k", headers: {})
    end

    it "20: a placed header replaces one of the same name in another case" do
      http({ api => api_key_token(header_key) }).get("#{api}/x", headers: { "x-api-key" => "old" })

      expect(header_values(base.sent.first.headers, "X-API-Key")).to eq(["k"])
    end

    [
      ["21: form-encodes the key at the end", "/mcp?x=1", "a b&c", "/mcp?x=1&api_key=a+b%26c"],
      ["22: removes every parameter of the name and keeps the others' bytes",
       "/mcp?api_key=old&x=1&api_key=old2&y=%2F", "k", "/mcp?x=1&y=%2F&api_key=k"],
      ["23: compares form-decoded names, with case", "/mcp?api%5Fkey=old&API_KEY=1", "k", "/mcp?API_KEY=1&api_key=k"]
    ].each do |name, path, key, expected|
      it name do
        http({ api => api_key_token(query_key, key: key) }).get("#{api}#{path}")

        expect(base.sent.first.url).to eq("#{api}#{expected}")
      end
    end

    [
      ["24: replaces the cookie of the name and keeps the others in order",
       { "Cookie" => "a=1; X-API-KEY=old; b=2" }, "a=1; b=2; X-API-KEY=k"],
      ["25: compares cookie names with case", { "Cookie" => "x-api-key=1" }, "x-api-key=1; X-API-KEY=k"],
      ["26: merges two Cookie header lines into one", { "Cookie" => ["X-API-KEY=a; b=2", "X-API-KEY=c"] },
       "b=2; X-API-KEY=k"],
      ["26: merges Cookie headers named in different case into one", { "Cookie" => "X-API-KEY=a; b=2",
                                                                       "cookie" => "X-API-KEY=c" },
       "b=2; X-API-KEY=k"]
    ].each do |name, headers, expected|
      it name do
        http({ api => api_key_token({ "in" => "cookie", "name" => "X-API-KEY" }) }).get("#{api}/x", headers: headers)

        expect(base.sent.first.headers).to eq("Cookie" => expected)
      end
    end

    it "27: a token that cannot be placed is refused and not sent" do
      expect { http({ api => api_key_token(nil) }).get("#{api}/x") }
        .to refused("invalid_method", "Keycard-API-Key: method is missing or is not an object")
      expect(base.sent).to be_empty
    end

    it "28: an http resource whose host is not loopback is refused and not sent" do
      expect { http({ "http://api.example" => placement_token }).get("http://api.example/x") }
        .to refused("invalid_origin")
      expect(base.sent).to be_empty
    end

    it "29: resources that are not http or https URLs match no request" do
      tokens = { "api.example" => placement_token, "urn:example:api" => placement_token }
      http(tokens).get("#{api}/x", headers: { "Accept" => "*/*" })

      expect(base.sent.first.to_h.slice(:url, :headers)).to eq(url: "#{api}/x", headers: { "Accept" => "*/*" })
    end

    %w[http://localhost:8080 http://127.0.0.1 http://[::1]:3000].each do |resource|
      it "30: an http loopback resource #{resource} gets the credential" do
        http({ resource => placement_token }).get("#{resource}/x")

        expect(base.sent.first.headers).to eq("Authorization" => "Bearer k")
      end
    end

    it "31: a resource with the default port matches a request without one" do
      http({ "https://api.example:443" => placement_token }).get("#{api}/mcp")

      expect(base.sent.first.headers).to eq("Authorization" => "Bearer k")
    end

    it "32: a request to another origin is sent unchanged" do
      http({ api => placement_token }).get("https://other.example/x", headers: { "Authorization" => "Bearer app" })

      expect(base.sent.first.headers).to eq("Authorization" => "Bearer app")
    end

    it "33: the resource with the longest matching path places its token" do
      client = http({ "#{api}/a" => placement_token(access_token: "ta"),
                      "#{api}/a/b" => placement_token(access_token: "tb") })
      %w[/a/b/c /a/x /ab].each { |path| client.get("#{api}#{path}") }

      expect(base.sent.map(&:headers)).to eq([{ "Authorization" => "Bearer tb" },
                                              { "Authorization" => "Bearer ta" }, {}])
    end

    it "33a: a resource path with a trailing / matches the path without it" do
      client = http({ "#{api}/mcp/" => placement_token })
      %w[/mcp /mcp/x /mcpx].each { |path| client.get("#{api}#{path}") }

      expect(base.sent.map(&:headers)).to eq([{ "Authorization" => "Bearer k" }, { "Authorization" => "Bearer k" }, {}])
    end

    [["https://api.example"], ["https://api.example/"]].each do |(resource)|
      it "33b: the resource #{resource} matches every path" do
        http({ resource => placement_token }).get("#{api}/x")

        expect(base.sent.first.headers).to eq("Authorization" => "Bearer k")
      end
    end

    it "33c: two resources with the same longest path are refused and not sent" do
      client = http({ "#{api}/mcp" => placement_token, "#{api}/mcp/" => placement_token })

      expect { client.get("#{api}/mcp/x") }.to refused("ambiguous_resource")
      expect(base.sent).to be_empty
    end

    it "34: a resource with a recorded error raises resource_error and is not sent" do
      context = described_class.new.tap { |ctx| ctx.set_resource_error(api, RuntimeError.new("denied")) }

      expect { context.http_client(http_client: base).get("#{api}/x") }
        .to raise_error(Keycardai::OAuth::ResourceAccessError) { |error| expect(error.error_type).to eq("resource_error") }
      expect(base.sent).to be_empty
    end

    it "34a: a recorded error for an http resource that is not loopback raises resource_error, not invalid_origin" do
      resource = "http://api.example"
      context = described_class.new.tap { |ctx| ctx.set_resource_error(resource, RuntimeError.new("denied")) }

      expect { context.http_client(http_client: base).get("#{resource}/x") }
        .to raise_error(Keycardai::OAuth::ResourceAccessError) { |error| expect(error.error_type).to eq("resource_error") }
      expect(base.sent).to be_empty
    end

    it "35: a global error is raised for every request, and nothing is sent" do
      context = described_class.new.tap { |ctx| ctx.set_error(RuntimeError.new("down")) }
      client = context.http_client(http_client: base)

      ["#{api}/x", "https://other.example/x", "#{api}/a/../b"].each do |url|
        expect { client.get(url) }
          .to raise_error(Keycardai::OAuth::ResourceAccessError) { |error| expect(error.error_type).to eq("global_error") }
      end
      expect(base.sent).to be_empty
    end

    it "36: the client uses a token set after it was created" do
      context = described_class.new(api => placement_token(access_token: "old"))
      client = context.http_client(http_client: base)
      context.set_token(api, placement_token(access_token: "new"))
      client.get("#{api}/x")

      expect(base.sent.first.headers).to eq("Authorization" => "Bearer new")
    end

    describe "37: a request that fails" do
      let(:key) { "key-s3cr3t" }

      def expect_clean(error)
        text = [error, *error.then { |e| [].tap { |causes| causes << (e = e.cause) while e.cause } }]
               .map(&:message).join("\n")
        expect(text).not_to include(key)
        expect(text).not_to include("api_key")
      end

      it "to connect, through NetHTTPClient, names neither the key nor the parameter" do
        port = TCPServer.open("127.0.0.1", 0).then { |server| server.addr[1].tap { server.close } }
        resource = "http://127.0.0.1:#{port}"
        client = described_class.new(resource => api_key_token(query_key, key: key)).http_client

        expect { client.get("#{resource}/mcp") }.to raise_error(Keycardai::OAuth::NetworkError) { |e| expect_clean(e) }
      end

      # A base error can hold the URL in its message, in a cause, or in an
      # attribute. Each becomes an error with no cause. A transport error
      # becomes a retryable NetworkError. Any other error becomes a
      # ConfigurationError that is not retryable.
      network = Keycardai::OAuth::NetworkError
      configuration = Keycardai::OAuth::ConfigurationError
      {
        "a transport error that quotes the URL in its message" =>
          [->(url) { raise IOError, "connection to #{url} reset" }, network, "IOError"],
        "a NetworkError that quotes the URL in a cause" => [lambda { |url|
          begin
            raise IOError, url
          rescue IOError
            raise Keycardai::OAuth::NetworkError, "wrapped"
          end
        }, network, "IOError"],
        "an error that holds the URL in an attribute" =>
          [->(url) { raise URLHoldingError, url }, configuration, "URLHoldingError"],
        "an ArgumentError that quotes the URL in its message" =>
          [->(url) { raise ArgumentError, "bad request to #{url}" }, configuration, "ArgumentError"]
      }.each do |name, (fail_with, error_class, root)|
        it "with #{name}, raises #{error_class.name.split("::").last} and names neither the key nor the parameter" do
          failing = RecordingHTTPClient.new { |sent| fail_with.call(sent.url) }

          expect { http({ api => api_key_token(query_key, key: key) }, base: failing).get("#{api}/mcp") }
            .to raise_error(error_class) { |error|
              expect_clean(error)
              expect(error.cause).to be_nil
              expect(error.message).to eq("request to api.example failed: #{root}")
              expect(error.retryable?).to be(error_class == network)
            }
          expect(failing.sent.map(&:url)).to eq(["#{api}/mcp?api_key=#{key}"])
        end
      end

      # The caller's own cancellation reaches the caller as the same object.
      # The async gem is not a dependency, so the spec stubs its class.
      {
        "Async::TimeoutError, which the async gem raises when with_timeout expires" =>
          -> { stub_const("Async::TimeoutError", Class.new(StandardError)) },
        "an Exception that is not a StandardError, such as Timeout::ExitException" =>
          -> { Class.new(Exception) } # rubocop:disable Lint/InheritException
      }.each do |name, error_class|
        it "raises #{name} from the base unchanged" do
          raised = instance_exec(&error_class).new("execution expired")
          failing = RecordingHTTPClient.new { raise raised }

          expect { http({ api => api_key_token(query_key, key: key) }, base: failing).get("#{api}/mcp") }
            .to(raise_error { |error| expect(error).to equal(raised) })
          expect(failing.sent.map(&:url)).to eq(["#{api}/mcp?api_key=#{key}"])
        end
      end
    end

    %w[https://other.example/mcp http://api.example/mcp https://api.example:8443/mcp].each do |hop|
      it "38: a redirect to #{hop} is refused before the hop, and the message names the host only" do
        routes = redirecting("#{api}/mcp" => hop)

        expect { http({ api => placement_token }, base: routes).get("#{api}/mcp") }
          .to raise_error(Keycardai::OAuth::CredentialPlacementError) { |error|
            expect(error.reason).to eq("redirect_refused")
            expect(error.message).to eq("#{URI(hop).host}: the redirect is refused")
          }
        expect(routes.sent.map(&:url)).to eq(["#{api}/mcp"])
      end
    end

    it "39: a refused redirect with the key in its Location leaves the key out of the message" do
      routes = redirecting("#{api}/mcp?api_key=key-s3cr3t" => "https://other.example/mcp?api_key=key-s3cr3t")
      client = http({ api => api_key_token(query_key, key: "key-s3cr3t") }, base: routes)

      expect { client.get("#{api}/mcp") }.to raise_error(Keycardai::OAuth::CredentialPlacementError) { |error|
        expect(error.reason).to eq("redirect_refused")
        expect(error.message).to eq("other.example: the redirect is refused")
      }
      expect(routes.sent.map(&:url)).to eq(["#{api}/mcp?api_key=key-s3cr3t"])
    end

    it "40: a hop to the same origin gets the placed header once" do
      routes = redirecting("#{api}/old" => "https://api.example:443/mcp")
      http({ api => api_key_token(header_key) }, base: routes).get("#{api}/old")

      expect(routes.sent.map { |sent| [sent.url, sent.headers] })
        .to eq([["#{api}/old", { "X-API-Key" => "k" }], ["#{api}/mcp", { "X-API-Key" => "k" }]])
    end

    it "41: a hop to the same origin gets the placed query parameter" do
      routes = redirecting("#{api}/old?api_key=k" => "/mcp")
      http({ api => api_key_token(query_key) }, base: routes).get("#{api}/old")

      expect(routes.sent.map(&:url)).to eq(["#{api}/old?api_key=k", "#{api}/mcp?api_key=k"])
    end

    it "42: allow_redirect sees each hop of a chain, from the URL that redirected" do
      calls = []
      spy = lambda do |from, to|
        calls << [from, to]
        Keycardai::OAuth.default_allow_redirect(from, to)
      end
      routes = redirecting("#{api}/a" => "/b", "#{api}/b" => "https://other.example/c")

      expect { http({ api => placement_token }, base: routes, allow_redirect: spy).get("#{api}/a") }
        .to refused("redirect_refused")
      expect(calls).to eq([["#{api}/a", "#{api}/b"], ["#{api}/b", "https://other.example/c"]])
      expect(routes.sent.map(&:url)).to eq(["#{api}/a", "#{api}/b"])
    end

    it "43: an allow_redirect that refuses every hop refuses a same-origin redirect" do
      routes = redirecting("#{api}/x" => "/other")

      expect { http({ api => placement_token }, base: routes, allow_redirect: refuse_all).get("#{api}/x") }
        .to refused("redirect_refused")
      expect(routes.sent.map(&:url)).to eq(["#{api}/x"])
    end

    it "44: an allowed hop to another origin has every placed name removed" do
      method = { "username" => { "in" => "header", "name" => "X-User" },
                 "password" => { "in" => "query", "name" => "pw" } }
      routes = redirecting("#{api}/mcp?pw=p" => "https://other.example/mcp?pw=x")
      http({ api => password_token(method) }, base: routes, allow_redirect: allow_all)
        .get("#{api}/mcp", headers: { "Accept" => "*/*" })

      expect(routes.sent.map { |sent| [sent.url, sent.headers] })
        .to eq([["#{api}/mcp?pw=p", { "Accept" => "*/*", "X-User" => "u" }],
                ["https://other.example/mcp", { "Accept" => "*/*" }]])
    end

    it "45: a hop under another resource of the same origin does not get either credential" do
      tokens = { "#{api}/a" => api_key_token(header_key, key: "ka"),
                 "#{api}/b" => api_key_token(header_key, key: "kb") }
      routes = redirecting("#{api}/a/1" => "/b/2")
      http(tokens, base: routes).get("#{api}/a/1")

      expect(routes.sent.map { |sent| [sent.url, sent.headers] })
        .to eq([["#{api}/a/1", { "X-API-Key" => "ka" }], ["#{api}/b/2", {}]])
    end

    it "46: a request sent without the credential does not gain it on a redirect" do
      routes = redirecting("https://other.example/x" => "#{api}/x")
      http({ api => placement_token }, base: routes).get("https://other.example/x")

      expect(routes.sent.map(&:headers)).to eq([{}, {}])
    end

    it "46a: once a hop goes out without the credential, no later hop gets it" do
      routes = redirecting("#{api}/a/1" => "/public", "#{api}/public" => "/a/admin")
      http({ "#{api}/a" => api_key_token(header_key) }, base: routes).get("#{api}/a/1")

      expect(routes.sent.map { |sent| [sent.url, sent.headers] })
        .to eq([["#{api}/a/1", { "X-API-Key" => "k" }], ["#{api}/public", {}], ["#{api}/a/admin", {}]])
    end

    it "46b: a chain that leaves the origin and comes back does not get the credential back" do
      routes = redirecting("#{api}/a/1" => "https://other.example/x", "https://other.example/x" => "#{api}/a/2")
      http({ "#{api}/a" => api_key_token(header_key) }, base: routes, allow_redirect: allow_all)
        .get("#{api}/a/1")

      expect(routes.sent.map(&:headers)).to eq([{ "X-API-Key" => "k" }, {}, {}])
    end

    it "46c: a hop without the credential does not get the caller's Authorization" do
      routes = redirecting("#{api}/a/1" => "/public")
      http({ "#{api}/a" => api_key_token(header_key) }, base: routes)
        .get("#{api}/a/1", headers: { "Authorization" => "Bearer app", "Accept" => "*/*" })

      expect(routes.sent.map { |sent| [sent.url, sent.headers] })
        .to eq([["#{api}/a/1", { "Accept" => "*/*", "X-API-Key" => "k" }], ["#{api}/public", { "Accept" => "*/*" }]])
    end

    it "46d: a chain starting under no resource drops Authorization on every redirect hop" do
      other = "https://other.example"
      routes = redirecting("#{other}/x" => "/y", "#{other}/y" => "/z")
      headers = { "Authorization" => ["Bearer app", "Bearer another"], "aUtHoRiZaTiOn" => "Bearer mixed",
                  "Accept" => "*/*", "Cookie" => "theme=dark" }
      http({ api => placement_token }, base: routes).get("#{other}/x", headers: headers)

      redirect_headers = { "Accept" => "*/*", "Cookie" => "theme=dark" }
      expect(routes.sent.map { |sent| [sent.url, sent.headers] })
        .to eq([["#{other}/x", headers], ["#{other}/y", redirect_headers], ["#{other}/z", redirect_headers]])
    end

    it "47: a placed query parameter is removed from Location before allow_redirect and the hop" do
      calls = []
      spy = lambda do |from, to|
        calls << [from, to]
        true
      end
      routes = redirecting("#{api}/mcp?api_key=key-s3cr3t" => "https://other.example/mcp?api_key=key-s3cr3t&x=1")
      http({ api => api_key_token(query_key, key: "key-s3cr3t") }, base: routes, allow_redirect: spy)
        .get("#{api}/mcp")

      expect(calls).to eq([["#{api}/mcp", "https://other.example/mcp?x=1"]])
      expect(routes.sent.last.url).to eq("https://other.example/mcp?x=1")
    end

    it "47: the same Location with the default allow_redirect is refused without the key" do
      routes = redirecting("#{api}/mcp?api_key=key-s3cr3t" => "https://other.example/mcp?api_key=key-s3cr3t&x=1")
      client = http({ api => api_key_token(query_key, key: "key-s3cr3t") }, base: routes)

      expect { client.get("#{api}/mcp") }.to raise_error(Keycardai::OAuth::CredentialPlacementError) { |error|
        expect(error.reason).to eq("redirect_refused")
        expect(error.message).to eq("other.example: the redirect is refused")
      }
      expect(routes.sent.map(&:url)).to eq(["#{api}/mcp?api_key=key-s3cr3t"])
    end

    {
      "48" => %w[/a/%2e%2e/b/x /a/../b/x /a/%2E/x /a/./x],
      "48a" => %w[/a/%2e%2e%2fb/x /a/%2E%2E%2Fb/x]
    }.each do |row, paths|
      paths.each do |path|
        it "#{row}: a path with a dot segment, #{path}, is refused and not sent" do
          client = http({ "#{api}/a" => placement_token, "#{api}/b" => placement_token })

          expect { client.get("#{api}#{path}") }.to refused("invalid_path")
          expect(base.sent).to be_empty
        end
      end
    end

    [
      ["49: ..b is not a dot segment", "/a", "/a/..b/x", true],
      ["49a: an encoded / in the request stays encoded", "/api/v4", "/api/v4/projects/group%2Fproject", true],
      ["49b: escapes compare with hex digits uppercased", "/api/v4/projects/team%2Fapp",
       "/api/v4/projects/team%2fapp/issues", true],
      ["49b: %2F is not a segment boundary", "/api/v4/projects/team%2Fapp",
       "/api/v4/projects/team%2Fapp%2Fsub/issues", false],
      ["49c: %2F after the resource path is not a segment boundary", "/api/v4/groups/team",
       "/api/v4/groups/team%2Fsub/projects", false],
      ["49d: an escaped unreserved character matches its decoded form", "/%7Euser", "/~user/x", true]
    ].each do |name, resource_path, path, credential|
      it name do
        http({ "#{api}#{resource_path}" => placement_token }).get("#{api}#{path}")

        expect(base.sent.first.to_h.slice(:url, :headers))
          .to eq(url: "#{api}#{path}", headers: credential ? { "Authorization" => "Bearer k" } : {})
      end
    end

    it "50: a hop with a dot segment is refused before it is sent" do
      routes = redirecting("#{api}/a" => "/a/%2e%2e/b")

      expect { http({ api => placement_token }, base: routes).get("#{api}/a") }.to refused("invalid_path")
      expect(routes.sent.map(&:url)).to eq(["#{api}/a"])
    end

    it "51: the client sends the request and 10 hops, then raises too_many_redirects" do
      routes = redirecting("#{api}/a" => "/a")

      expect { http({ api => placement_token }, base: routes).get("#{api}/a") }.to refused("too_many_redirects")
      expect(routes.sent.size).to eq(11)
    end

    it "52: the client works when other code calls it without the AccessContext" do
      caller_code = ->(client) { client.get("#{api}/x") }
      caller_code.call(http({ api => placement_token }))

      expect(base.sent.first.headers).to eq("Authorization" => "Bearer k")
    end

    describe "beyond the spec rows" do
      it "turns a POST into a GET without a body on a 303" do
        routes = RecordingHTTPClient.new do |sent|
          sent.verb == "POST" ? RecordingHTTPClient.redirect("/done", status: 303) : RecordingHTTPClient.ok
        end
        http({ api => placement_token }, base: routes).post_json("#{api}/x", { "a" => 1 })

        expect(routes.sent.map { |sent| [sent.verb, sent.body, sent.headers] })
          .to eq([["POST", '{"a":1}', { "Content-Type" => "application/json", "Authorization" => "Bearer k" }],
                  ["GET", nil, { "Authorization" => "Bearer k" }]])
      end

      it "keeps the method and body on a 307" do
        routes = RecordingHTTPClient.new do |sent|
          sent.url.end_with?("/x") ? RecordingHTTPClient.redirect("/y", status: 307) : RecordingHTTPClient.ok
        end
        http({ api => placement_token }, base: routes).request("PUT", "#{api}/x", body: "data")

        expect(routes.sent.map { |sent| [sent.verb, sent.url, sent.body] })
          .to eq([["PUT", "#{api}/x", "data"], ["PUT", "#{api}/y", "data"]])
      end

      it "drops the caller's Authorization and Cookie on a hop to another origin, and on every later hop" do
        routes = redirecting("https://one.example/x" => "https://two.example/x",
                             "https://two.example/x" => "https://one.example/y")
        http({}, base: routes).get("https://one.example/x", headers: { "Authorization" => "Bearer app",
                                                                       "Cookie" => "s=1", "Accept" => "*/*" })

        expect(routes.sent.map(&:headers))
          .to eq([{ "Authorization" => "Bearer app", "Cookie" => "s=1", "Accept" => "*/*" },
                  { "Accept" => "*/*" }, { "Accept" => "*/*" }])
      end

      it "removes placed query parameters from the Location of a redirect it returns" do
        routes = RecordingHTTPClient.new do |_sent|
          Keycardai::OAuth::HTTP::Response.new(status: 300, headers: { "Location" => "/b?api_key=k&x=1" }, body: "")
        end
        response = http({ api => api_key_token(query_key) }, base: routes).get("#{api}/a")

        expect(response.headers).to eq("Location" => ["/b?x=1"])
      end

      # An empty query piece keeps its place and its bytes.
      it "keeps empty query pieces in the request URL" do
        http({ api => api_key_token(query_key) }).get("#{api}/x?a=1&&b=2&")

        expect(base.sent.first.url).to eq("#{api}/x?a=1&&b=2&&api_key=k")
      end

      it "keeps empty query pieces in a Location it follows" do
        routes = redirecting("#{api}/a?api_key=k" => "/b?api_key=k&&x=1&")
        http({ api => api_key_token(query_key) }, base: routes).get("#{api}/a")

        expect(routes.sent.map(&:url)).to eq(["#{api}/a?api_key=k", "#{api}/b?&x=1&&api_key=k"])
      end

      it "keeps empty query pieces in a Location it returns" do
        routes = RecordingHTTPClient.new do |_sent|
          Keycardai::OAuth::HTTP::Response.new(status: 300, headers: { "Location" => "/b?api_key=k&&x=1&" }, body: "")
        end
        response = http({ api => api_key_token(query_key) }, base: routes).get("#{api}/a")

        expect(response.headers).to eq("Location" => ["/b?&x=1&"])
      end

      {
        "ftp://files.example/x" => "api.example redirected to a URL that is not http or https",
        "http://[bad" => "api.example redirected to a Location that is not a URL"
      }.each do |location, message|
        it "raises ProtocolError for a redirect to #{location} and does not follow it" do
          routes = redirecting("#{api}/a" => location)

          expect { http({ api => placement_token }, base: routes).get("#{api}/a") }
            .to raise_error(Keycardai::OAuth::ProtocolError) { |error|
              expect(error.code).to eq("invalid_response")
              expect(error.message).to eq(message)
            }
          expect(routes.sent.map(&:url)).to eq(["#{api}/a"])
        end
      end

      it "raises the base's ResponseBodyTooLargeError unchanged on a request with the credential" do
        too_large = Keycardai::OAuth::ResponseBodyTooLargeError.new(status: 200)
        failing = RecordingHTTPClient.new { |_sent| raise too_large }

        expect { http({ api => placement_token }, base: failing).get("#{api}/a") }
          .to(raise_error { |error| expect(error).to be(too_large) })
      end

      # Each row is a URL as the caller gives it, and what the base is sent.
      # The client checks the path of the URI it hands to the base, so the
      # URL checked for a dot segment is the URL sent. URI.parse refuses a
      # backslash, a tab, CR or LF, a space or control character, and a
      # malformed percent-escape, and the request does not start.
      url_cases = {
        "/a\\..\\b/x" => :not_a_url,
        "/a/.\t./b/x" => :not_a_url,
        "/a/.\n./b/x" => :not_a_url,
        "/a/.\r./b/x" => :not_a_url,
        " https://api.example/a/x" => :not_a_url,
        "\x01https://api.example/a/x" => :not_a_url,
        "https:\\\\api.example\\a\\..\\b" => :not_a_url,
        "/a/%zz/x" => :not_a_url,
        "https:api.example/a/../b" => "https:api.example/a/../b",
        "https:/api.example/a/../b" => :invalid_path,
        "https:///api.example/a/../b" => :invalid_path,
        "https://u:p@api.example/a/../b" => :invalid_path,
        "https://u:p@api.example/a/x" => "https://u:p@api.example/a/x?api_key=k",
        "HTTPS://api.example/a/x" => "https://api.example/a/x?api_key=k",
        "/a/.%2e/b" => :invalid_path,
        "/a/%2E./b" => :invalid_path,
        "/a/%2e%2F../b" => :invalid_path,
        "/a/x?q=/../" => "https://api.example/a/x?q=/../&api_key=k",
        "/a/..x" => "https://api.example/a/..x?api_key=k",
        "/a/%252e%252e/b" => "https://api.example/a/%252e%252e/b?api_key=k",
        "/a/%ff/x" => "https://api.example/a/%ff/x?api_key=k"
      }

      url_cases.each do |raw, expected|
        it "sends the request URL #{raw.inspect} as #{expected.inspect}" do
          client = http({ "#{api}/a" => api_key_token(query_key), "#{api}/b" => api_key_token(query_key) })
          request = -> { client.get(raw.start_with?("/") ? "#{api}#{raw}" : raw) }

          case expected
          when :not_a_url then expect(&request).to raise_error(URI::InvalidURIError)
          when :invalid_path then expect(&request).to refused("invalid_path")
          else request.call
          end
          expect(base.sent.map(&:url)).to eq(expected.is_a?(String) ? [expected] : [])
        end
      end

      # The same URLs as the Location of a 302 from /a/x/1. A Location that
      # URI cannot parse, or that has no host, is a ProtocolError.
      url_cases.merge(
        "https:api.example/a/../b" => :not_a_url, "https:/api.example/a/../b" => :not_a_url,
        "https:///api.example/a/../b" => :not_a_url, "2" => "https://api.example/a/x/2?api_key=k",
        "../b/2" => "https://api.example/a/b/2?api_key=k"
      ).each do |raw, expected|
        it "follows the Location #{raw.inspect} to #{expected.inspect}" do
          routes = RecordingHTTPClient.new do |sent|
            sent.url.start_with?("#{api}/a/x/1") ? RecordingHTTPClient.redirect(raw) : RecordingHTTPClient.ok
          end
          follow = -> { http({ "#{api}/a" => api_key_token(query_key) }, base: routes).get("#{api}/a/x/1") }

          case expected
          when :not_a_url then expect(&follow).to raise_error(Keycardai::OAuth::ProtocolError)
          when :invalid_path then expect(&follow).to refused("invalid_path")
          else follow.call
          end
          expect(routes.sent.map(&:url).drop(1)).to eq(expected.is_a?(String) ? [expected] : [])
        end
      end

      {
        "removes the placed cookie and keeps the others" => ["s=1; X-API-KEY=old", { "Cookie" => "s=1" }],
        "removes the Cookie header when the placed cookie is the only one" => ["X-API-KEY=old", {}],
        "keeps a Cookie header without the placed name" => ["s=1", { "Cookie" => "s=1" }]
      }.each do |name, (cookie, hop_headers)|
        it "on a hop without the credential, #{name}" do
          routes = redirecting("#{api}/a/1" => "/public")
          http({ "#{api}/a" => api_key_token({ "in" => "cookie", "name" => "X-API-KEY" }) }, base: routes)
            .get("#{api}/a/1", headers: { "Cookie" => cookie })

          expect(routes.sent.map(&:headers).last).to eq(hop_headers)
        end
      end

      it "keeps a query piece whose name is not valid percent-encoding" do
        http({ api => api_key_token(query_key) }).get("#{api}/x?a%=1&api_key=old")

        expect(base.sent.first.url).to eq("#{api}/x?a%=1&api_key=k")
      end

      it "refuses a token_type that is not a string and does not send the request" do
        expect { http({ api => placement_token(7) }).get("#{api}/x") }
          .to refused("unsupported_token_type", '"7": token_type is not supported')
        expect(base.sent).to be_empty
      end

      it "matches no request to a resource that is not a URL" do
        http({ "https://api example" => placement_token }).get("#{api}/x")

        expect(base.sent.first.headers).to eq({})
      end

      it "sends a form with the credential" do
        http({ api => placement_token }).post_form("#{api}/x", { "a" => "1 2" })

        expect(base.sent.first.to_h.slice(:verb, :body, :headers))
          .to eq(verb: "POST", body: "a=1+2",
                 headers: { "Content-Type" => "application/x-www-form-urlencoded", "Authorization" => "Bearer k" })
      end

      it "raises the base's error unchanged on a request without the credential" do
        reset = IOError.new("reset")
        failing = RecordingHTTPClient.new { |_sent| raise reset }

        expect { http({ api => placement_token }, base: failing).get("https://other.example/x") }
          .to(raise_error { |error| expect(error).to be(reset) })
      end

      it "returns a redirect without a Location" do
        routes = RecordingHTTPClient.new do |_sent|
          Keycardai::OAuth::HTTP::Response.new(status: 302, headers: {}, body: "")
        end
        response = http({ api => api_key_token(query_key) }, base: routes).get("#{api}/a")

        expect([response.status, routes.sent.size]).to eq([302, 1])
      end

      it "removes a Location that is not a URL from a redirect it returns, and keeps the other headers" do
        routes = RecordingHTTPClient.new do |_sent|
          Keycardai::OAuth::HTTP::Response.new(status: 300, headers: { "Location" => "http://[bad", "X-Id" => "1" },
                                               body: "")
        end
        response = http({ api => api_key_token(query_key) }, base: routes).get("#{api}/a")

        expect(response.headers).to eq("X-Id" => "1")
      end

      it "returns the Location of a redirect unchanged when nothing is placed in the query" do
        routes = RecordingHTTPClient.new do |_sent|
          Keycardai::OAuth::HTTP::Response.new(status: 300, headers: { "Location" => "/b?api_key=k" }, body: "")
        end
        response = http({ api => api_key_token(header_key) }, base: routes).get("#{api}/a")

        expect(response.headers).to eq("Location" => "/b?api_key=k")
      end

      # A loopback server answers /plain with 200, /old with a 302 to /new,
      # and /keep with a 300 whose Location has the key. Every value the
      # returned response holds is searched for the key.
      describe "through NetHTTPClient against a loopback server" do
        let(:key) { "key-s3cr3t" }
        let(:server) { TCPServer.new("127.0.0.1", 0) }
        let(:origin) { "http://127.0.0.1:#{server.addr[1]}" }
        let(:received) { Queue.new }

        def answer(path)
          case path.split("?").first
          when "/old" then "302 Found\r\nLocation: /new"
          when "/keep" then "300 Multiple Choices\r\nLocation: /b?api_key=#{key}&x=1"
          else "200 OK"
          end
        end

        def serve
          Thread.new do
            loop do
              socket = server.accept
              path = socket.gets.split[1]
              received << path
              nil until socket.gets == "\r\n"
              socket.write("HTTP/1.1 #{answer(path)}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
              socket.close
            end
          end
        end

        # Every String reachable from the value: Data members, instance
        # variables, Hash keys and values, Array items, and an exception's
        # message and cause.
        def strings_in(value, seen = {}.compare_by_identity)
          return [] if value.nil? || seen.key?(value)

          seen[value] = true
          return [value] if value.is_a?(String)

          parts_of(value).flat_map { |part| strings_in(part, seen) }
        end

        def parts_of(value)
          parts = value.instance_variables.map { |name| value.instance_variable_get(name) }
          case value
          when Data then parts + value.to_h.to_a.flatten
          when Hash, Array then parts + value.to_a.flatten
          when Exception then parts + [value.message, value.cause]
          else parts
          end
        end

        {
          "a 200" => ["/plain", ["/plain?api_key=key-s3cr3t"], 200],
          "a followed redirect" => ["/old", ["/old?api_key=key-s3cr3t", "/new?api_key=key-s3cr3t"], 200],
          "a redirect it returns" => ["/keep", ["/keep?api_key=key-s3cr3t"], 300]
        }.each do |name, (path, paths, status)|
          it "returns a response to #{name} that does not hold the key" do
            thread = serve
            client = described_class.new(origin => api_key_token(query_key, key: key)).http_client
            response = client.get("#{origin}#{path}")
            sent = Array.new(paths.size) { received.pop }
            thread.kill
            server.close

            expect([sent, response.status]).to eq([paths, status])
            expect(strings_in(response)).to include("ok")
            expect(strings_in(response).grep(/s3cr3t|api_key/)).to eq([])
            expect(response.inspect).not_to include(key)
          end
        end
      end

      # A keep-alive loopback server counts the connections it accepts and
      # the requests it answers.
      it "shares one connection across contexts that use the default base" do
        server = TCPServer.new("127.0.0.1", 0)
        counts = { connections: 0, requests: 0 }
        thread = Thread.new do
          loop do
            socket = server.accept
            counts[:connections] += 1
            Thread.new(socket) do |conn|
              while conn.gets
                nil until conn.gets == "\r\n"
                counts[:requests] += 1
                conn.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
              end
            rescue IOError, SystemCallError
              nil
            end
          end
        end
        origin = "http://127.0.0.1:#{server.addr[1]}"
        3.times { described_class.new(origin => placement_token).http_client.get("#{origin}/x") }
        thread.kill
        server.close

        expect(counts).to eq(connections: 1, requests: 3)
      end

      it "builds a new default base in a forked child, and keeps the parent's" do
        skip "fork is not available" unless Process.respond_to?(:fork)

        parent = described_class.default_http_client
        reader, writer = IO.pipe
        child = fork do
          reader.close
          writer.write(described_class.default_http_client.equal?(parent) ? "shared" : "new")
          writer.close
          exit!(0)
        end
        writer.close
        Process.wait(child)

        expect([reader.read, described_class.default_http_client.equal?(parent)]).to eq(["new", true])
      end

      it "refuses an allow_header or allow_redirect that does not respond to call" do
        [{ allow_header: "X-API-Key" }, { allow_redirect: true }].each do |options|
          expect { described_class.new.http_client(http_client: base, **options) }
            .to raise_error(Keycardai::OAuth::ConfigurationError)
        end
      end

      it "refuses a base that follows redirects, or does not say" do
        follows = Class.new(RecordingHTTPClient) { def follows_redirects? = true }.new
        silent = Object.new.tap { |client| def client.request(*) = nil }

        [follows, silent].each do |client|
          expect { described_class.new.http_client(http_client: client) }
            .to raise_error(Keycardai::OAuth::ConfigurationError)
        end
      end

      it "says it follows redirects, so ResourceTransport refuses it as a base" do
        expect(described_class.new.http_client(http_client: base).follows_redirects?).to be(true)
      end
    end
  end
end
