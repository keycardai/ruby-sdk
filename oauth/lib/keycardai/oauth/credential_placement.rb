# frozen_string_literal: true

module Keycardai
  # Credential placement: OAuth.token_presentation and its default policies.
  module OAuth
    # A frozen Hash of header name to value. Lookups compare names by ASCII
    # case: +headers["x-api-key"]+ finds +X-API-Key+. Each name keeps the
    # case it was placed with.
    class HeaderMap < Hash
      def [](name) = super(stored_name(name))
      def fetch(name, ...) = super(stored_name(name), ...)
      def key?(name) = super(stored_name(name))
      def assoc(name) = super(stored_name(name))
      def values_at(*names) = super(*names.map { |name| stored_name(name) })
      def fetch_values(*names, &) = super(*names.map { |name| stored_name(name) }, &)
      alias has_key? key?
      alias include? key?
      alias member? key?

      private

      def stored_name(name)
        return name unless name.is_a?(String)

        folded = name.downcase(:ascii)
        keys.find { |key| key.is_a?(String) && key.downcase(:ascii) == folded } || name
      end
    end

    # The headers, query parameters and cookies that send a credential to a
    # protected resource, from OAuth.token_presentation. Each map is frozen
    # and may be empty, and a name appears at most once in a map. +headers+
    # is a HeaderMap, whose lookups ignore ASCII case. Query parameter and
    # cookie names keep the case the token response gave and compare with
    # case.
    #
    # Every value is a secret. #inspect, #to_s and pp show the names only.
    TokenPresentation = Data.define(:headers, :query, :cookies) do
      include PrintedForm

      # @return [String]
      def inspect
        "#<data #{self.class} headers=#{headers.keys.inspect}, query=#{query.keys.inspect}, " \
          "cookies=#{cookies.keys.inspect}>"
      end
    end

    # Header names default_allow_header refuses, in lower case.
    REFUSED_HEADERS = %w[
      connection proxy-connection keep-alive te trailer transfer-encoding upgrade proxy-authenticate
      proxy-authorization content-length content-type content-encoding expect host forwarded cookie
    ].freeze

    # Place a token response's credential: the fields to send for its
    # +token_type+, and where each one goes. This does not make a request.
    # Send the fields through AccessContext#http_client, which checks the
    # origin and every redirect. To send them another way, check each
    # redirect hop with default_allow_redirect or a stricter function, and
    # do not send the credential to a hop that fails.
    #
    # @param token [TokenResponse]
    # @param allow_header [#call] called with each header name a +method+
    #   puts a value in, after the name passes the RFC 9110 token check; a
    #   false result refuses the token
    # @return [TokenPresentation]
    # @raise [CredentialPlacementError] unsupported_token_type,
    #   invalid_method or invalid_credential
    def self.token_presentation(token, allow_header: method(:default_allow_header))
      CredentialPlacement.present(token, allow_header)
    end

    # The default +allow_header+. Refuses the hop-by-hop, framing and
    # routing headers in REFUSED_HEADERS, and every name that starts with
    # X-Forwarded- or Sec-, compared by ASCII case. Allows every other name,
    # Authorization included. Call it from a stricter function to keep these
    # refusals.
    #
    # @param name [String]
    # @return [Boolean]
    def self.default_allow_header(name)
      folded = name.to_s.downcase(:ascii)
      !REFUSED_HEADERS.include?(folded) && !folded.start_with?("x-forwarded-", "sec-")
    end

    # The default +allow_redirect+. Allows a redirect only when both URLs
    # have the same scheme, host and port. A default port matches an absent
    # one.
    #
    # @param from_url [String, URI::Generic] the URL that answered with the redirect
    # @param to_url [String, URI::Generic] the hop
    # @return [Boolean]
    def self.default_allow_redirect(from_url, to_url)
      origin = Origin.of(from_url)
      !origin.nil? && origin == Origin.of(to_url)
    end

    # Checks the +method+ object of a Keycard token response. Every failure
    # is invalid_method. Not public API.
    module PlacementMethod
      # An RFC 9110 §5.6.2 token.
      TOKEN = /\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/n

      API_KEY = { members: %w[in name scheme_parameter], in: %w[header query cookie scheme] }.freeze
      PASSWORD_ENTRY = { members: %w[in name], in: %w[header query] }.freeze

      module_function

      # The Keycard-API-Key method.
      #
      # @return [Hash{String => String}]
      def api_key(raw, allow_header)
        type = "Keycard-API-Key"
        entry = entry(raw, API_KEY, type, allow_header)
        refuse(type, "scheme_parameter is set and in is not scheme") if entry.key?("scheme_parameter") &&
                                                                        entry["in"] != "scheme"
        entry
      end

      # The Keycard-Password method's username and password entries.
      #
      # @return [Array(Hash, Hash)]
      def password(raw, allow_header)
        type = "Keycard-Password"
        method = members(raw, type)
        refuse(type, "method must have exactly username and password") unless method.keys.sort == %w[password username]
        user, password = method.values_at("username", "password").map do |value|
          entry(value, PASSWORD_ENTRY, type, allow_header)
        end
        if user["in"] == password["in"] && user["name"].downcase(:ascii) == password["name"].downcase(:ascii)
          refuse(type, "username and password have the same in and name")
        end
        [user, password]
      end

      # A method object with string keys. A key given both as a string and
      # as a symbol counts as two members of the same name.
      def members(raw, type)
        refuse(type, "method is missing or is not an object") unless raw.is_a?(Hash)
        unless raw.keys.all? { |key| key.is_a?(String) || key.is_a?(Symbol) }
          refuse(type, "method has a key that is not a string")
        end
        hash = raw.transform_keys(&:to_s)
        refuse(type, "method names a member twice") unless hash.size == raw.size
        hash
      end

      def entry(raw, shape, type, allow_header)
        entry = members(raw, type)
        unknown = entry.keys - shape[:members]
        refuse(type, "method has an unknown member #{unknown.first.inspect}") if unknown.any?
        refuse(type, "method lacks in or name") unless entry.key?("in") && entry.key?("name")
        refuse(type, "method in is not one of #{shape[:in].join(", ")}") unless shape[:in].include?(entry["in"])
        check_names(entry, type)
        check_header_allowed(entry, type, allow_header)
        entry
      end

      def check_header_allowed(entry, type, allow_header)
        return if entry["in"] != "header" || allow_header.call(entry["name"])

        refuse(type, "header #{entry["name"]} is not allowed")
      end

      # A query parameter name is not empty. Every other name, and a
      # scheme_parameter, is an RFC 9110 token.
      def check_names(entry, type)
        name = entry["name"]
        valid = name.is_a?(String) && (entry["in"] == "query" ? !name.empty? : token?(name))
        refuse(type, "method name is not valid for in #{entry["in"]}") unless valid
        return if !entry.key?("scheme_parameter") || token?(entry["scheme_parameter"])

        refuse(type, "scheme_parameter is not an RFC 9110 token")
      end

      def token?(value)
        value.is_a?(String) && value.b.match?(TOKEN)
      end

      def refuse(type, rule)
        raise CredentialPlacementError.new("#{type}: #{rule}", reason: "invalid_method"), cause: nil
      end
    end
    private_constant :PlacementMethod

    # Validates a token response and builds its TokenPresentation, by the
    # rules of keycard-sdk-spec oauth-client/credential-placement.md. Not
    # public API.
    module CredentialPlacement
      TYPES = {
        "bearer" => "Bearer", "basic" => "Basic",
        "keycard-api-key" => "Keycard-API-Key", "keycard-password" => "Keycard-Password"
      }.freeze

      # An RFC 9110 §5.5 field value: visible ASCII, space and tab, with no
      # space or tab at either end.
      FIELD_VALUE = /\A[\x21-\x7E](?:[\x20-\x7E\t]*[\x21-\x7E])?\z/n
      # RFC 6265 §4.1.1 cookie-octets.
      COOKIE_VALUE = /\A[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+\z/n

      Field = Struct.new(:in, :name, :value)

      module_function

      def present(token, allow_header)
        fail_with("invalid_credential", "token", "token response is missing") unless token.is_a?(TokenResponse)
        presentation(fields(token_type(token), token, allow_header))
      end

      # @return [String] the canonical spelling of the token's type
      def token_type(token)
        raw = token.token_type
        return "Bearer" if raw.nil? || raw == ""

        TYPES.fetch(raw.to_s.downcase(:ascii)) do
          fail_with("unsupported_token_type", raw.to_s.inspect, "token_type is not supported")
        end
      end

      def fields(type, token, allow_header)
        case type
        when "Bearer" then [scheme_field(type, "Bearer", secret(token, :access_token, type))]
        when "Basic" then [basic_field(token)]
        when "Keycard-API-Key"
          [place(PlacementMethod.api_key(token.method, allow_header), secret(token, :access_token, type), type)]
        else password_fields(token, allow_header)
        end
      end

      def basic_field(token)
        user_id = token.user_id
        unless user_id.is_a?(String) && !user_id.include?(":")
          fail_with("invalid_credential", "Basic", "user_id is missing, is not a string, or has a colon")
        end
        pair = basic_pair(user_id, secret(token, :access_token, "Basic"))
        Field.new("header", "Authorization", "Basic #{[pair].pack("m0")}")
      end

      # RFC 7617 §2.1: the user-id and password as UTF-8 octets.
      def basic_pair(user_id, password)
        pair = "#{user_id}:#{password}".encode("UTF-8")
        return pair if pair.valid_encoding?

        fail_with("invalid_credential", "Basic", "user_id or access_token is not UTF-8")
      rescue EncodingError
        fail_with("invalid_credential", "Basic", "user_id or access_token is not UTF-8")
      end

      def password_fields(token, allow_header)
        type = "Keycard-Password"
        user, password = PlacementMethod.password(token.method, allow_header)
        [place(user, secret(token, :username, type), type), place(password, secret(token, :access_token, type), type)]
      end

      # A secret member of the token response: +access_token+, or the
      # +username+ of Keycard-Password. Refuses one that is absent, empty or
      # not a String. A Basic +user_id+ may be empty.
      def secret(token, member, type)
        value = token.public_send(member)
        return value if value.is_a?(String) && !value.empty?

        fail_with("invalid_credential", type, "#{member} is missing, empty or not a string")
      end

      def place(entry, value, type)
        case entry["in"]
        when "header" then Field.new("header", entry["name"], header_value(value, type))
        when "query" then Field.new("query", entry["name"], value)
        when "cookie" then Field.new("cookie", entry["name"], cookie_value(value, type))
        else scheme_field(type, entry["name"], value, entry["scheme_parameter"])
        end
      end

      # Authorization: <scheme> <value>, or <scheme> <parameter>=<value>.
      def scheme_field(type, scheme, value, parameter = nil)
        value = header_value(value, type)
        Field.new("header", "Authorization", parameter ? "#{scheme} #{parameter}=#{value}" : "#{scheme} #{value}")
      end

      def header_value(value, type)
        return value if value.is_a?(String) && value.b.match?(FIELD_VALUE)

        fail_with("invalid_credential", type, "a header value has a character a header cannot hold, " \
                                              "or a space or tab at either end")
      end

      def cookie_value(value, type)
        return value if value.is_a?(String) && value.b.match?(COOKIE_VALUE)

        fail_with("invalid_credential", type, "a cookie value has a character that is not a cookie-octet")
      end

      def presentation(fields)
        maps = { "header" => {}, "query" => {}, "cookie" => {} }
        fields.each { |field| maps[field.in][field.name] = field.value }
        TokenPresentation.new(headers: HeaderMap[maps["header"]].freeze, query: maps["query"].freeze,
                              cookies: maps["cookie"].freeze)
      end

      def fail_with(reason, type, rule)
        raise CredentialPlacementError.new("#{type}: #{rule}", reason: reason), cause: nil
      end
    end
    private_constant :CredentialPlacement
  end
end
