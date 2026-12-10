# frozen_string_literal: true

require "pp"

# Conformance suite for keycard-sdk-spec specs/oauth-client/credential-placement.md.
# Each example maps to a row of the spec's Unit Tests table. In refused
# tokens every secret (access_token, user_id, username) holds "s3cr3t", and
# each refusal checks that its message does not include it and names the
# token type.
RSpec.describe "Credential Placement" do
  def present(token, **options)
    Keycardai::OAuth.token_presentation(token, **options)
  end

  # Names compare exactly, so two header names that differ only in case
  # both show.
  def expect_presented(token, headers: {}, query: {}, cookies: {}, **options)
    presentation = present(token, **options)
    expect(presentation.headers.to_h).to eq(headers)
    expect(presentation.query).to eq(query)
    expect(presentation.cookies).to eq(cookies)
  end

  def expect_refused(token, reason, **options)
    expect { present(token, **options) }.to raise_error(Keycardai::OAuth::CredentialPlacementError) { |error|
      expect(error.reason).to eq(reason)
      expect(error.retryable?).to be(false)
      expect(error.message).not_to include("s3cr3t")
      expect(error.message).to include(type_named(token))
    }
  end

  # A Keycard-Password token whose username and password hold the secret.
  def secret_password_token(method, username: "user-s3cr3t", password: "pass-s3cr3t")
    password_token(method, username: username, password: password)
  end

  # The token type a refusal message names.
  def type_named(token)
    return "token" if token.nil?

    token.token_type.to_s.empty? ? "Bearer" : token.token_type.to_s
  end

  let(:allow_all) { ->(_name) { true } }
  let(:password_headers) do
    { "username" => { "in" => "header", "name" => "PLAID-CLIENT-ID" },
      "password" => { "in" => "header", "name" => "PLAID-SECRET" } }
  end

  [
    ["1: Bearer is sent as Authorization: Bearer", "Bearer"],
    ["2: no token_type means Bearer", nil],
    ["3: an empty token_type means Bearer", ""]
  ].each do |name, type|
    it name do
      expect_presented(placement_token(type, access_token: "t"), headers: { "Authorization" => "Bearer t" })
    end
  end

  it "4: bearer ignores method" do
    token = placement_token("bearer", access_token: "t", method: { "in" => "header", "name" => "X-API-Key" })
    expect_presented(token, headers: { "Authorization" => "Bearer t" })
  end

  it "5: Basic is base64 of user_id:access_token" do
    token = placement_token("Basic", access_token: "pw", user_id: "svc")
    expect_presented(token, headers: { "Authorization" => basic_auth("svc", "pw") })
  end

  [
    ["6: header", { "in" => "header", "name" => "X-API-Key" }, "k", { headers: { "X-API-Key" => "k" } }],
    ["7: header Authorization", { "in" => "header", "name" => "authorization" }, "k",
     { headers: { "authorization" => "k" } }],
    ["8: query", { "in" => "query", "name" => "api_key" }, "k", { query: { "api_key" => "k" } }],
    ["9: cookie", { "in" => "cookie", "name" => "X-API-KEY" }, "k", { cookies: { "X-API-KEY" => "k" } }],
    ["10: scheme", { "in" => "scheme", "name" => "Sentry-Bearer" }, "k",
     { headers: { "Authorization" => "Sentry-Bearer k" } }],
    ["11: scheme with scheme_parameter, the key unquoted",
     { "in" => "scheme", "name" => "Token", "scheme_parameter" => "token" }, "u+abc123",
     { headers: { "Authorization" => "Token token=u+abc123" } }]
  ].each do |name, method, key, expected|
    it "#{name}: Keycard-API-Key places the key where method says" do
      expect_presented(api_key_token(method, key: key), **expected)
    end
  end

  it "12: keycard-api-key matches the type without regard to case" do
    token = placement_token("keycard-api-key", method: { "in" => "header", "name" => "X-API-Key" })
    expect_presented(token, headers: { "X-API-Key" => "k" })
  end

  it "13: Keycard-Password places the username and the password in headers" do
    token = password_token(password_headers, username: "plaid-client-id", password: "plaid-secret")
    expect_presented(token, headers: { "PLAID-CLIENT-ID" => "plaid-client-id", "PLAID-SECRET" => "plaid-secret" })
  end

  it "14: Keycard-Password places a query username and an Authorization password" do
    method = { "username" => { "in" => "query", "name" => "client_id" },
               "password" => { "in" => "header", "name" => "Authorization" } }
    expect_presented(password_token(method), query: { "client_id" => "u" }, headers: { "Authorization" => "p" })
  end

  it "14a: Keycard-Password places both in the query" do
    method = { "username" => { "in" => "query", "name" => "client_id" },
               "password" => { "in" => "query", "name" => "secret" } }
    expect_presented(password_token(method), query: { "client_id" => "u", "secret" => "p" })
  end

  it "15: the default allow_header allows Mcp-Session-Id" do
    expect_presented(api_key_token({ "in" => "header", "name" => "Mcp-Session-Id" }),
                     headers: { "Mcp-Session-Id" => "k" })
  end

  it "16: an allow_header that allows every name lifts the default refusals" do
    expect_presented(api_key_token({ "in" => "header", "name" => "Host" }), headers: { "Host" => "k" },
                                                                            allow_header: allow_all)
  end

  it "17: a cookie value may hold every cookie-octet" do
    key = "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"
    expect_presented(api_key_token({ "in" => "cookie", "name" => "k" }, key: key), cookies: { "k" => key })
  end

  header_api_key = ->(name) { { "in" => "header", "name" => name } }
  password_with = lambda do |username: { "in" => "header", "name" => "X-User" },
                             password: { "in" => "header", "name" => "X-Secret" }|
    { "username" => username, "password" => password }
  end

  # Each case builds a token from the PlacementTokens helpers. An entry with
  # options passes them to token_presentation.
  {
    "18: an unknown type, and a type with spaces" => [
      ["unsupported_token_type", -> { placement_token("MAC", access_token: "s3cr3t") }],
      ["unsupported_token_type", -> { placement_token(" Bearer ", access_token: "s3cr3t") }]
    ],
    "19: N_A" => [["unsupported_token_type", -> { placement_token("N_A", access_token: "s3cr3t") }]],
    "20: Keycard-API-Key without method" => [["invalid_method", -> { api_key_token(nil, key: "s3cr3t") }]],
    "21: method that is not an object" => [["invalid_method", -> { api_key_token("header", key: "s3cr3t") }]],
    "22: in body" => [["invalid_method", -> { api_key_token({ "in" => "body", "name" => "k" }, key: "s3cr3t") }]],
    "23: in Header, which differs in case" => [
      ["invalid_method", -> { api_key_token({ "in" => "Header", "name" => "X-API-Key" }, key: "s3cr3t") }]
    ],
    "24: an extra member" => [
      ["invalid_method",
       -> { api_key_token(header_api_key.call("X-API-Key").merge("location" => "x"), key: "s3cr3t") }]
    ],
    "25: no in" => [["invalid_method", -> { api_key_token({ "name" => "X-API-Key" }, key: "s3cr3t") }]],
    "26: no name" => [["invalid_method", -> { api_key_token({ "in" => "header" }, key: "s3cr3t") }]],
    "27: scheme_parameter with in header" => [
      ["invalid_method",
       -> { api_key_token(header_api_key.call("X-API-Key").merge("scheme_parameter" => "token"), key: "s3cr3t") }]
    ],
    "28: a header name that is empty or not a token" => [
      ["invalid_method", -> { api_key_token(header_api_key.call(""), key: "s3cr3t") }],
      ["invalid_method", -> { api_key_token(header_api_key.call("X API"), key: "s3cr3t") }]
    ],
    "29: header names the default allow_header refuses" =>
      %w[Host transfer-encoding X-Forwarded-For Sec-Fetch-Mode cookie Content-Type content-encoding Expect]
      .map { |name| ["invalid_method", -> { api_key_token(header_api_key.call(name), key: "s3cr3t") }] },
    "30: a header a stricter allow_header refuses" => [
      ["invalid_method", -> { api_key_token(header_api_key.call("X-Internal-User"), key: "s3cr3t") },
       { allow_header: lambda { |name|
         Keycardai::OAuth.default_allow_header(name) && !name.start_with?("X-Internal-")
       } }]
    ],
    "31: a header name that is not a token, with an allow_header that allows every name" => [
      ["invalid_method", -> { api_key_token(header_api_key.call("X API"), key: "s3cr3t") },
       { allow_header: ->(_name) { true } }]
    ],
    "32: a Keycard-Password username header the default allow_header refuses" => [
      ["invalid_method", lambda {
        secret_password_token(password_with.call(username: header_api_key.call("Host")))
      }]
    ],
    "33: an empty query name" => [
      ["invalid_method", -> { api_key_token({ "in" => "query", "name" => "" }, key: "s3cr3t") }]
    ],
    "34: a cookie name that is not a token" => [
      ["invalid_method", -> { api_key_token({ "in" => "cookie", "name" => "a=b" }, key: "s3cr3t") }]
    ],
    "35: a scheme name or scheme_parameter that is not a token" => [
      ["invalid_method", -> { api_key_token({ "in" => "scheme", "name" => "Token token" }, key: "s3cr3t") }],
      ["invalid_method", lambda {
        api_key_token({ "in" => "scheme", "name" => "Token", "scheme_parameter" => "a b" }, key: "s3cr3t")
      }]
    ],
    "36: Keycard-Password without password" => [
      ["invalid_method", -> { secret_password_token(password_with.call.except("password")) }]
    ],
    "37: Keycard-Password with a third member" => [
      ["invalid_method", lambda {
        secret_password_token(password_with.call.merge("realm" => header_api_key.call("X-Realm")))
      }]
    ],
    "38: Keycard-Password in the Keycard-API-Key shape" => [
      ["invalid_method", -> { secret_password_token(header_api_key.call("X-Secret")) }]
    ],
    "39: a Keycard-Password entry in cookie or scheme" => %w[cookie scheme].map do |place|
      ["invalid_method", lambda {
        secret_password_token(password_with.call(password: { "in" => place, "name" => "X-Secret" }))
      }]
    end,
    "40: a Keycard-Password entry with scheme_parameter" => [
      ["invalid_method", lambda {
        entry = header_api_key.call("X-Secret").merge("scheme_parameter" => "token")
        secret_password_token(password_with.call(password: entry))
      }]
    ],
    "41: Keycard-Password entries with the same in and name, ignoring case" => [
      ["invalid_method", lambda {
        secret_password_token(password_with.call(username: header_api_key.call("X-Key"),
                                                 password: header_api_key.call("x-key")))
      }]
    ],
    "42: Keycard-Password without a username, and with an empty one" => [nil, ""].map do |username|
      ["invalid_credential", -> { secret_password_token(password_with.call, username: username) }]
    end,
    "43: Basic without user_id, and with a colon in user_id" => [nil, "user-s3cr3t:x"].map do |user_id|
      ["invalid_credential", -> { placement_token("Basic", access_token: "s3cr3t", user_id: user_id) }]
    end,
    "44: an empty key" => [["invalid_credential", -> { api_key_token(header_api_key.call("X-API-Key"), key: "") }]],
    "45: a CR LF in a header key, and a NUL in a header username" => [
      ["invalid_credential", -> { api_key_token(header_api_key.call("X-API-Key"), key: "s3cr3t\r\nX: y") }],
      ["invalid_credential", -> { secret_password_token(password_with.call, username: "s3cr3t\0") }]
    ],
    "46: cookie keys with characters that are not cookie-octets" =>
      ["a;b", "a b", "a,b", "a\"b", "a\\b", "a\tb", "aéb"].map do |bad|
        ["invalid_credential", -> { api_key_token({ "in" => "cookie", "name" => "k" }, key: "s3cr3t#{bad}") }]
      end,
    "47: header and scheme values with a space or tab at either end" => [
      *[" s3cr3t", "s3cr3t ", "s3cr3t\t"].map do |key|
        ["invalid_credential", -> { api_key_token(header_api_key.call("X-API-Key"), key: key) }]
      end,
      ["invalid_credential", -> { api_key_token({ "in" => "scheme", "name" => "Token" }, key: " s3cr3t") }],
      ["invalid_credential", -> { secret_password_token(password_with.call, username: "s3cr3t ") }]
    ]
  }.each do |name, cases|
    it "#{name} are refused" do
      cases.each do |reason, build, options|
        expect_refused(instance_exec(&build), reason, **(options || {}))
      end
    end
  end

  it "48: default_allow_redirect allows only the same scheme, host and port" do
    pairs = [
      ["https://a.example/x", "https://a.example:443/y", true],
      ["http://a.example/x", "http://a.example:80/y", true],
      ["https://a.example/x", "http://a.example/x", false],
      ["https://a.example/x", "https://b.example/x", false],
      ["https://a.example/x", "https://a.example:8443/x", false]
    ]
    pairs.each do |from, to, allowed|
      expect(Keycardai::OAuth.default_allow_redirect(from, to)).to be(allowed), "#{from} -> #{to}"
    end
  end

  it "49: printed forms of a Keycard-Password response and its presentation show names only" do
    method = { "username" => { "in" => "header", "name" => "X-User" },
               "password" => { "in" => "query", "name" => "pw" } }
    token = password_token(method, username: "user-s3cr3t", password: "pass-s3cr3t")
    presentation = present(token)

    [token, presentation].each do |value|
      [value.inspect, value.to_s, value.pretty_inspect].each do |text|
        expect(text).not_to include("s3cr3t")
      end
    end
    expect(presentation.inspect).to eq(
      '#<data Keycardai::OAuth::TokenPresentation headers=["X-User"], query=["pw"], cookies=[]>'
    )
  end

  describe "beyond the spec rows" do
    it "accepts a method with symbol keys" do
      expect_presented(api_key_token({ in: "header", name: "X-API-Key" }), headers: { "X-API-Key" => "k" })
    end

    it "refuses a method that names a member as a string and as a symbol" do
      expect_refused(api_key_token({ "in" => "header", in: "query", "name" => "X-API-Key" }, key: "s3cr3t"),
                     "invalid_method")
    end

    it "refuses a missing token response" do
      expect_refused(nil, "invalid_credential")
    end

    it "finds a header with a name in any case, and keeps the case it was placed with" do
      headers = present(api_key_token({ "in" => "header", "name" => "X-API-Key" })).headers

      expect(headers).to be_a(Keycardai::OAuth::HeaderMap)
      expect(headers.keys).to eq(["X-API-Key"])
      expect(%w[x-api-key X-API-KEY X-API-Key].map { |name| headers[name] }).to eq(%w[k k k])
      expect([headers.key?("x-api-key"), headers.include?("X-Api-Key"), headers.member?("X-API-KEY")])
        .to eq([true, true, true])
      expect(headers.fetch("x-api-key")).to eq("k")
      expect(headers.values_at("x-api-key", "missing")).to eq(["k", nil])
      expect(headers.fetch_values("x-api-key")).to eq(["k"])
      expect(headers.assoc("x-api-key")).to eq(%w[X-API-Key k])
      expect([headers["X-API-Keys"], headers[:"X-API-Key"]]).to eq([nil, nil])
      expect { headers.fetch("missing") }.to raise_error(KeyError)
    end

    # RFC 7617 §2.1 sends the user-id and password as UTF-8. Basic refuses
    # a value that is not valid UTF-8, whatever encoding the String has,
    # and converts a value in another encoding to UTF-8.
    {
      "a UTF-8 user_id with an invalid byte" => ["s3cr3t\xFF".dup.force_encoding("UTF-8"), "pass-s3cr3t"],
      "a UTF-8 access_token with an invalid byte" => ["user-s3cr3t", "s3cr3t\xFF".dup.force_encoding("UTF-8")],
      "a binary user_id with a byte above 0x7F" => ["s3cr3t\xE9".b, "pass-s3cr3t"]
    }.each do |name, (user_id, access_token)|
      it "refuses Basic with #{name}" do
        expect_refused(placement_token("Basic", access_token: access_token, user_id: user_id), "invalid_credential")
      end
    end

    {
      "a UTF-8 user_id" => "josé",
      "an ISO-8859-1 user_id" => "jos\xE9".dup.force_encoding("ISO-8859-1")
    }.each do |name, user_id|
      it "sends Basic with #{name} as UTF-8 octets" do
        token = placement_token("Basic", access_token: "pw", user_id: user_id)

        scheme, encoded = present(token).headers["Authorization"].split(" ", 2)

        expect(scheme).to eq("Basic")
        expect(encoded.unpack1("m0")).to eq("jos\xC3\xA9:pw".b)
      end
    end

    password_query = { "username" => { "in" => "query", "name" => "client_id" },
                       "password" => { "in" => "query", "name" => "" } }
    {
      "a Bearer access_token that is not a string" =>
        [-> { placement_token("Bearer", access_token: 7) }, "invalid_credential"],
      "a Keycard-API-Key access_token that is not a string" =>
        [-> { api_key_token({ "in" => "query", "name" => "api_key" }, key: 7) }, "invalid_credential"],
      "a Basic user_id that is not a string" =>
        [-> { placement_token("Basic", access_token: "pass-s3cr3t", user_id: 7) }, "invalid_credential"],
      "a Keycard-Password username that is not a string" =>
        [-> { password_token(password_headers, username: 7, password: "pass-s3cr3t") }, "invalid_credential"],
      "a token_type that is not a string" =>
        [-> { placement_token(7, access_token: "s3cr3t") }, "unsupported_token_type"],
      "an empty Keycard-Password query name" =>
        [-> { password_token(password_query, username: "user-s3cr3t", password: "pass-s3cr3t") }, "invalid_method"],
      "a method key that is not a string or a symbol" =>
        [-> { api_key_token({ 1 => "x", "in" => "header", "name" => "X-API-Key" }, key: "s3cr3t") },
         "invalid_method"],
      "a bad method and an empty key, by the method first" => [-> { api_key_token(nil, key: "") }, "invalid_method"]
    }.each do |name, (build, reason)|
      it "refuses #{name} with #{reason}" do
        expect_refused(instance_exec(&build), reason)
      end
    end

    it "sends Basic with an empty user_id" do
      expect_presented(placement_token("Basic", access_token: "pw", user_id: ""),
                       headers: { "Authorization" => basic_auth("", "pw") })
    end

    it "freezes each map" do
      presentation = present(placement_token("Bearer"))
      expect([presentation.headers, presentation.query, presentation.cookies]).to all(be_frozen)
    end

    it "refuses every name in REFUSED_HEADERS and every X-Forwarded- and Sec- name, by ASCII case" do
      names = Keycardai::OAuth::REFUSED_HEADERS.map(&:upcase) + %w[x-forwarded-host SEC-CH-UA]
      expect(names.map { |name| Keycardai::OAuth.default_allow_header(name) }).to all(be(false))
      expect(%w[Authorization X-API-Key].map { |name| Keycardai::OAuth.default_allow_header(name) }).to all(be(true))
    end
  end
end
