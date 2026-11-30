# frozen_string_literal: true

require "pp"

RSpec.describe Keycardai::OAuth do
  let(:origin) { "https://api.example" }

  def method_for(location, name)
    { "in" => location, "name" => name }
  end

  def token(type = nil, value = "k", **fields)
    Keycardai::OAuth::TokenResponse.from_wire({ "token_type" => type,
                                                "access_token" => value }.merge(fields.transform_keys(&:to_s)))
  end

  def key(location = "header", name = "X-API-Key", value = "k", **extra)
    token("Keycard-API-Key", value, method: method_for(location, name).merge(extra.transform_keys(&:to_s)))
  end

  def password(user = method_for("header", "X-User"), secret = method_for("query", "pw"), username: "svc")
    token("Keycard-Password", "pw-value", username: username, method: { "username" => user, "password" => secret })
  end

  def refuse(reason)
    raise_error(Keycardai::OAuth::CredentialPlacementError) do |error|
      expect(error.reason).to eq(reason)
      expect(error).not_to be_retryable
    end
  end

  shared_examples "placement fields" do |row, kind, wire_method, expected|
    it "#{row}: returns the prescribed fields" do
      value = row == 11 ? "u+abc123" : "k"
      response = token(kind, value, method: wire_method)
      expect(described_class.place_credential(response).map do |field|
        [field.in, field.name, field.value]
      end).to eq(expected)
    end
  end

  [
    [1, "Bearer", nil], [2, nil, nil], [3, "", nil],
    [4, "bearer", { "in" => "header", "name" => "X-API-Key" }]
  ].each do |row, kind, wire_method|
    include_examples "placement fields", row, kind, wire_method, [["header", "Authorization", "Bearer k"]]
  end

  it "5: places standard padded Base64 of the UTF-8 Basic credentials" do
    basic = described_class.place_credential(token("Basic", "pw", user_id: "svc")).first
    utf8 = described_class.place_credential(token("Basic", "p", user_id: "é")).first
    expect([basic.in, basic.name, basic.value]).to eq(["header", "Authorization", "Basic c3ZjOnB3"])
    expect(utf8.value).to eq("Basic w6k6cA==")
  end

  [
    [6, "header", "X-API-Key", %w[header X-API-Key k]],
    [7, "header", "authorization", %w[header authorization k]],
    [8, "query", "api_key", %w[query api_key k]],
    [9, "cookie", "X-API-KEY", %w[cookie X-API-KEY k]],
    [10, "scheme", "Sentry-Bearer", ["header", "Authorization", "Sentry-Bearer k"]],
    [11, "scheme", "Token", ["header", "Authorization", "Token token=u+abc123"]],
    [12, "header", "X-API-Key", %w[header X-API-Key k]],
    [15, "header", "Mcp-Session-Id", %w[header Mcp-Session-Id k]]
  ].each do |row, location, name, expected|
    method = { "in" => location, "name" => name }
    method["scheme_parameter"] = "token" if row == 11
    include_examples "placement fields", row, row == 12 ? "keycard-api-key" : "Keycard-API-Key", method,
                     [expected]
  end

  it "13: places both password headers" do
    response = password(method_for("header", "PLAID-CLIENT-ID"), method_for("header", "PLAID-SECRET"))
    expect(described_class.place_credential(response).map(&:to_h)).to eq(
      [{ in: "header", name: "PLAID-CLIENT-ID", value: "svc" },
       { in: "header", name: "PLAID-SECRET", value: "pw-value" }]
    )
  end

  it "14: places password fields in a query and Authorization" do
    response = password(method_for("query", "client_id"), method_for("header", "Authorization"))
    expect(described_class.place_credential(response).map(&:to_h)).to eq(
      [{ in: "query", name: "client_id", value: "svc" }, { in: "header", name: "Authorization", value: "pw-value" }]
    )
  end

  it "16: accepts a valid name allowed by a custom policy" do
    fields = described_class.place_credential(key("header", "Host"), allow_header: ->(_) { true })
    expect(fields.first.name).to eq("Host")
  end

  it "17: accepts every cookie-octet" do
    value = "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"
    expect(described_class.place_credential(key("cookie", "k", value)).first.value).to eq(value)
  end

  {
    18 => ["MAC", " Bearer "], 19 => ["N_A"]
  }.each do |row, types|
    it "#{row}: refuses an unsupported type" do
      types.each { |type| expect { described_class.place_credential(token(type)) }.to refuse("unsupported_token_type") }
    end
  end

  {
    20 => [nil], 21 => ["header"],
    22 => [{ in: "body", name: "x" }], 23 => [{ in: "Header", name: "x" }],
    24 => [{ in: "header", name: "x", location: "header" }],
    25 => [{ name: "x" }], 26 => [{ in: "header" }],
    27 => [{ in: "header", name: "x", scheme_parameter: "token" }],
    28 => [{ in: "header", name: "" }, { in: "header", name: "X API" }],
    33 => [{ in: "query", name: "" }], 34 => [{ in: "cookie", name: "a=b" }],
    35 => [{ in: "scheme", name: "Token token" }, { in: "scheme", name: "Token", scheme_parameter: "a b" }]
  }.each do |row, methods|
    it "#{row}: refuses an invalid or forbidden API key method" do
      methods.each do |method|
        expect do
          described_class.place_credential(token("Keycard-API-Key", method: method))
        end.to refuse("invalid_method")
      end
    end
  end

  it "29: refuses request-control and hop-by-hop headers by default" do
    names = %w[Host transfer-encoding X-Forwarded-For Sec-Fetch-Mode cookie Content-Type content-encoding Expect]
    names.each do |name|
      expect { described_class.place_credential(key("header", name)) }.to refuse("invalid_method")
    end
  end

  it "30: accepts a stricter header policy" do
    policy = ->(name) { !name.start_with?("X-Internal-") }
    expect do
      described_class.place_credential(key("header", "X-Internal-User"), allow_header: policy)
    end.to refuse("invalid_method")
  end

  it "31: checks header syntax even when the policy allows every header" do
    policy = ->(_) { true }
    response = key("header", "X API")
    expect { described_class.place_credential(response, allow_header: policy) }.to refuse("invalid_method")
  end

  {
    32 => [{ username: { in: "header", name: "Host" }, password: { in: "query", name: "p" } }],
    36 => [{ username: { in: "header", name: "x" } }],
    37 => [{ username: { in: "header", name: "x" }, password: { in: "query", name: "p" }, realm: "r" }],
    38 => [{ in: "header", name: "X-Secret" }],
    39 => %w[cookie scheme].map do |location|
      { username: { in: "header", name: "x" }, password: { in: location, name: "p" } }
    end,
    40 => [{ username: { in: "header", name: "x" }, password: { in: "query", name: "p", scheme_parameter: "a" } }],
    41 => [{ username: { in: "header", name: "X-Key" }, password: { in: "header", name: "x-key" } }]
  }.each do |row, methods|
    it "#{row}: refuses an invalid password method" do
      methods.each do |method|
        response = token("Keycard-Password", username: "svc", method: method)
        expect { described_class.place_credential(response) }.to refuse("invalid_method")
      end
    end
  end

  it "42: requires a nonempty username" do
    [nil, ""].each do |username|
      expect { described_class.place_credential(password(username: username)) }.to refuse("invalid_credential")
    end
  end

  it "43: requires a Basic user ID without a colon" do
    [nil, "a:b"].each do |user_id|
      expect { described_class.place_credential(token("Basic", user_id: user_id)) }.to refuse("invalid_credential")
    end
  end

  it "44: refuses an empty access token" do
    response = token("Keycard-API-Key", method: method_for("header", "X-Key")).with(access_token: "")
    expect { described_class.place_credential(response) }.to refuse("invalid_credential")
  end

  it "45: refuses controls in a credential header" do
    [key("header", "X-Key", "a\r\nb"), password(username: "a\0b")].each do |response|
      expect { described_class.place_credential(response) }.to refuse("invalid_credential")
    end
  end

  it "46: refuses values with non-cookie-octets" do
    ["a;b", "a b", "a,b", 'a"b', "a\\b", "a\tb", "aéb"].each do |value|
      expect { described_class.place_credential(key("cookie", "key", value)) }.to refuse("invalid_credential")
    end
  end

  it "47: refuses header and scheme credentials with surrounding whitespace" do
    responses = [" k", "k ", "k\t"].map { |value| key("header", "x", value) }
    responses.push(key("scheme", "Token", " k"), password(username: "id "))
    responses.each do |response|
      expect { described_class.place_credential(response) }.to refuse("invalid_credential")
    end
  end

  def resource_client(*redirects)
    FakeHTTPClient.new do
      location = redirects.shift
      if location
        Keycardai::OAuth::HTTP::Response.new(status: 302, headers: { "Location" => [location] }, body: "")
      else
        json_response({})
      end
    end
  end

  def send_token(response, url: "#{origin}/mcp", binding: origin, headers: {}, client: resource_client, **options)
    described_class.apply_credential(response, client, binding, **options).get(url, headers: headers)
    client.calls
  end

  [
    [48, "scheme", "Token", { "Authorization" => "Bearer old" }, { "Authorization" => "Token k" }],
    [49, "header", "X-API-Key", { "Authorization" => "Bearer old" }, { "X-API-Key" => "k" }],
    [50, "query", "api_key", { "Authorization" => "Bearer old" }, {}],
    [51, "header", "X-API-Key", { "x-api-key" => "old" }, { "X-API-Key" => "k" }]
  ].each do |row, location, name, before, after|
    it "#{row}: removes Authorization and replaces targeted headers" do
      sent = send_token(key(location, name), headers: before).first
      expect(sent.headers).to eq(after)
      expect(URI(sent.url).query).to eq(row == 50 ? "api_key=k" : nil)
    end
  end

  [
    [52, "x=1", "a b&c", "x=1&api_key=a+b%26c"],
    [53, "api_key=old&x=1&api_key=old2&y=%2F", "k", "x=1&y=%2F&api_key=k"],
    [54, "api%5Fkey=old&API_KEY=1", "k", "API_KEY=1&api_key=k"]
  ].each do |row, query, value, expected|
    it "#{row}: replaces matching query names and preserves other bytes" do
      sent = send_token(key("query", "api_key", value), url: "#{origin}/mcp?#{query}").first
      expect(sent.url).to eq("#{origin}/mcp?#{expected}")
    end
  end

  [
    [55, { "Cookie" => "a=1; X-API-KEY=old; b=2" }, "a=1; b=2; X-API-KEY=k"],
    [56, { "Cookie" => "x-api-key=1" }, "x-api-key=1; X-API-KEY=k"],
    [57, { "Cookie" => ["X-API-KEY=a; b=2", "X-API-KEY=c"] }, "b=2; X-API-KEY=k"]
  ].each do |row, before, expected|
    it "#{row}: replaces named cookies across all Cookie headers" do
      expect(send_token(key("cookie", "X-API-KEY"), headers: before).first.headers).to eq("Cookie" => expected)
    end
  end

  it "58: refuses invalid tokens before hooking a client" do
    client = resource_client
    expect { described_class.apply_credential(token("MAC"), client, origin) }.to refuse("unsupported_token_type")
    expect(client.calls).to be_empty
  end

  it "59: refuses invalid resource origins" do
    client = resource_client
    ["http://api.example", "ftp://api.example", "api.example", "https://"].each do |binding|
      expect { described_class.apply_credential(key, client, binding) }.to refuse("invalid_origin")
    end
    expect(client.calls).to be_empty
  end

  it "60: allows loopback HTTP" do
    ["http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000"].each do |binding|
      expect(send_token(key, binding: binding, url: "#{binding}/mcp").first.headers).to eq("X-API-Key" => "k")
    end
  end

  it "61: compares effective HTTPS ports" do
    expect(send_token(key, binding: "#{origin}:443").first.headers).to eq("X-API-Key" => "k")
  end

  it "62: leaves off-origin requests unchanged" do
    headers = { "Authorization" => "Bearer app" }
    expect(send_token(key, url: "https://other.example/x", headers: headers).first.headers).to eq(headers)
  end

  it "63: strips secrets from the transport error and cause" do
    client = FakeHTTPClient.new { |url| raise "could not connect to #{url}" }
    expect { send_token(key("query", "api_key", "long-secret"), client: client) }
      .to raise_error(Keycardai::OAuth::NetworkError) do |error|
        expect(error.message).to eq("credential placement: HTTP request failed")
        expect(error.cause).to be_nil
      end
  end

  it "64: refuses other origins and names the redirect host only" do
    ["https://other.example/mcp", "http://api.example/mcp", "https://api.example:8443/mcp"].each do |location|
      client = resource_client(location)
      expect { send_token(key, client: client) }.to raise_error(Keycardai::OAuth::CredentialPlacementError) do |error|
        expect(error.reason).to eq("redirect_refused")
        expect(error.message).to include(URI(location).host)
        expect(error.message).not_to include(location)
      end
      expect(client.calls.size).to eq(1)
    end
  end

  it "65: omits the redirect query from the error" do
    client = resource_client("https://other.example/mcp?api_key=long-secret")
    expect { send_token(key("query", "api_key", "long-secret"), client: client) }
      .to raise_error(Keycardai::OAuth::CredentialPlacementError) do |error|
        expect(error.reason).to eq("redirect_refused")
        expect(error.message).not_to include("long-secret", "api_key")
      end
  end

  it "66: reapplies the header once on a same-origin redirect" do
    sent = send_token(key, client: resource_client("#{origin}:443/mcp"))
    expect(sent.size).to eq(2)
    expect(sent.last.headers).to eq("X-API-Key" => "k")
  end

  it "67: reapplies the query credential on a same-origin redirect" do
    sent = send_token(key("query", "api_key"), client: resource_client("#{origin}/new"))
    expect(sent.last.url).to eq("#{origin}/new?api_key=k")
  end

  it "68: checks each redirect hop before sending" do
    seen = []
    check = lambda do |from, to|
      seen << [from, to]
      described_class.default_allow_redirect(from, to)
    end
    client = resource_client("#{origin}/b", "https://other.example/c")
    expect { send_token(key, url: "#{origin}/a", client: client, allow_redirect: check) }.to refuse("redirect_refused")
    expect(client.calls.size).to eq(2)
    expect(seen).to eq([["#{origin}/a", "#{origin}/b"], ["#{origin}/b", "https://other.example/c"]])
  end

  it "69: permits a stricter redirect policy" do
    client = resource_client("#{origin}/new")
    expect { send_token(key, client: client, allow_redirect: ->(*) { false }) }.to refuse("redirect_refused")
    expect(client.calls.size).to eq(1)
  end

  it "70: strips placed fields before a permitted cross-origin redirect" do
    client = resource_client("https://other.example/mcp?pw=x")
    sent = send_token(password, client: client, headers: { "X-User" => "old" }, allow_redirect: ->(*) { true })
    expect(sent.first.headers).to eq("X-User" => "svc")
    expect(sent.last.headers).to be_empty
    expect(sent.last.url).to eq("https://other.example/mcp")
  end

  it "71: tests the scheme, host and effective port" do
    cases = [
      ["https://a.example/x", "https://a.example:443/y", true],
      ["http://a.example/x", "http://a.example:80/y", true],
      ["https://a.example/x", "http://a.example/x", false],
      ["https://a.example/x", "https://b.example/x", false],
      ["https://a.example/x", "https://a.example:8443/x", false]
    ]
    cases.each { |from, to, allowed| expect(described_class.default_allow_redirect(from, to)).to eq(allowed) }
  end

  it "72: printed forms omit all secret values but show each field's in and name" do
    response = password(username: "opaque-user")
    placement = described_class.place_credential(response)
    %i[inspect to_s pretty_inspect].each do |display|
      expect(response.public_send(display)).not_to include("opaque-user", "pw-value")
      expect(placement.public_send(display)).not_to include("opaque-user", "pw-value")
      expect(placement.public_send(display)).to include('in="header"', 'name="X-User"', 'in="query"', 'name="pw"')
    end
  end

  describe "hermetic integration" do
    let(:zone) { ZoneFixture.new }

    def exchange(wire)
      http = FakeHTTPClient.new do |url, params|
        next json_response(zone.metadata) if url == zone.metadata_url

        expect(params["resource"]).to eq("#{origin}/mcp")
        json_response({ "access_token" => "opaque-secret" }.merge(wire))
      end
      Keycardai::OAuth::TokenExchangeClient.new(issuer: zone.issuer, http_client: http)
                                           .exchange_token(subject_token: "subject", resource: "#{origin}/mcp")
    end

    def echo(response)
      client = Class.new do
        def get(url, headers:, timeout:)
          json_response({ "query" => URI(url).query, "headers" => headers })
        end
      end.new
      hooked = described_class.apply_credential(response, client, origin)
      JSON.parse(hooked.get("#{origin}/mcp").body)
    end

    it "1: exchanges for an API key and sends it to the echo transport" do
      response = exchange("token_type" => "Keycard-API-Key", "method" => method_for("header", "X-Key"))
      expect(response.token_type).to eq("Keycard-API-Key")
      expect(echo(response)).to eq("query" => nil, "headers" => { "X-Key" => "opaque-secret" })
    end

    it "2: exchanges for a password and sends both values to the echo transport" do
      response = exchange("token_type" => "Keycard-Password", "username" => "svc", "method" => password.method)
      expect(response.token_type).to eq("Keycard-Password")
      expect(echo(response)).to eq("query" => "pw=opaque-secret", "headers" => { "X-User" => "svc" })
    end

    it "3: exchanges without a method and sends Bearer or Basic authorization" do
      bearer = exchange("token_type" => "Bearer")
      basic = exchange("token_type" => "Basic", "user_id" => "s")
      expect(echo(bearer)).to eq("query" => nil, "headers" => { "Authorization" => "Bearer opaque-secret" })
      expect(echo(basic)).to eq("query" => nil, "headers" => { "Authorization" => "Basic czpvcGFxdWUtc2VjcmV0" })
    end
  end
end
