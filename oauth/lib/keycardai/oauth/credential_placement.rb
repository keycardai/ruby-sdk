# frozen_string_literal: true

require "uri"

module Keycardai
  # OAuth credential placement for protected resources.
  module OAuth
    # One field of a placed credential. Readers and serialization retain the value.
    CredentialField = Data.define(:in, :name, :value) do
      include PrintedForm::Serializable

      def inspect
        "#<data #{self.class} in=#{self.in.inspect}, name=#{name.inspect}>"
      end
    end

    # Validation shared by the two placement operations.
    module CredentialPlacement
      HTTP_TOKEN = /\A[!#$%&'*+.^_\x60|~A-Za-z0-9-]+\z/
      COOKIE_OCTETS = /\A[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+\z/
      HEADER_VALUE = /\A[\x21-\x7E](?:[\x20-\x7E\t]*[\x21-\x7E])?\z/

      module_function

      def fail_with(reason, type, rule)
        raise CredentialPlacementError.new("#{type}: #{rule}", reason: reason), cause: nil
      end

      def place(token, allow_header)
        kind = CredentialPolicy.token_type(token)
        value = token.access_token
        fail_with("invalid_credential", kind, "access token is missing or empty") unless present_string?(value)
        case kind
        when "Bearer"
          [field("header", "Authorization", "Bearer #{header_value(value, kind)}")]
        when "Basic"
          [basic(token.user_id, value)]
        when "Keycard-API-Key"
          [method_field(token.method, value, kind, allow_header)]
        else
          password_fields(token, allow_header)
        end.freeze
      end

      def basic(user_id, value)
        unless user_id.is_a?(String) && !user_id.include?(":")
          fail_with("invalid_credential", "Basic", "user ID is missing or contains a colon")
        end

        field("header", "Authorization", "Basic #{["#{user_id}:#{value}".encode("UTF-8")].pack("m0")}")
      rescue EncodingError
        fail_with("invalid_credential", "Basic", "credential is not valid UTF-8")
      end

      def password_fields(token, allow_header)
        kind = "Keycard-Password"
        method = normalize(token.method, %w[username password], kind)
        fail_with("invalid_credential", kind, "username is missing or empty") unless present_string?(token.username)
        user = method_field(method["username"], token.username, kind, allow_header)
        password = method_field(method["password"], token.access_token, kind, allow_header)
        if user.in == password.in && user.name.casecmp?(password.name)
          fail_with("invalid_method", kind, "method entries target the same field")
        end
        [user, password]
      end

      def method_field(input, value, kind, allow_header)
        key = kind == "Keycard-API-Key"
        method = normalize(input, %w[in name], kind, optional: key ? %w[scheme_parameter] : [])
        location, name = method.values_at("in", "name")
        check_location(location, name, method, kind, key)
        case location
        when "header" then header_field(name, value, kind, allow_header)
        when "query" then field(location, name, value)
        when "cookie" then cookie_field(name, value, kind)
        when "scheme" then scheme_field(name, value, method, kind)
        end
      end

      def normalize(input, required, kind, optional: [])
        fail_with("invalid_method", kind, "method must be an object") unless input.is_a?(Hash)
        method = input.transform_keys(&:to_s)
        unless method.size == input.size && CredentialPolicy.valid_members?(method.keys, required, optional)
          fail_with("invalid_method", kind, "method has missing or unexpected members")
        end
        method
      end

      def check_location(location, name, method, kind, key)
        locations = key ? %w[header query cookie scheme] : %w[header query]
        fail_with("invalid_method", kind, "method location is not supported") unless locations.include?(location)
        if method.key?("scheme_parameter") && location != "scheme"
          fail_with("invalid_method", kind, "scheme_parameter requires a scheme")
        end
        return if valid_name?(location, name)

        fail_with("invalid_method", kind, "method name is empty or invalid")
      end

      def valid_name?(location, name)
        present_string?(name) && (location == "query" || name.match?(HTTP_TOKEN))
      end

      def header_field(name, value, kind, allow_header)
        fail_with("invalid_method", kind, "header is not allowed") unless allow_header.call(name)
        field("header", name, header_value(value, kind))
      end

      def cookie_field(name, value, kind)
        fail_with("invalid_credential", kind, "invalid cookie value") unless value.match?(COOKIE_OCTETS)
        field("cookie", name, value)
      end

      def scheme_field(name, value, method, kind)
        parameter = method["scheme_parameter"]
        if method.key?("scheme_parameter") && !(parameter.is_a?(String) && parameter.match?(HTTP_TOKEN))
          fail_with("invalid_method", kind, "scheme_parameter is not an HTTP token")
        end
        field("header", "Authorization", "#{name} #{parameter && "#{parameter}="}#{header_value(value, kind)}")
      end

      def header_value(value, kind)
        return value if value.ascii_only? && value.match?(HEADER_VALUE)

        fail_with("invalid_credential", kind, "invalid header value")
      end

      def present_string?(value)
        value.is_a?(String) && !value.empty? && value.valid_encoding?
      end

      def field(location, name, value)
        CredentialField.new(in: location, name: name.dup.freeze, value: value.dup.freeze)
      end
    end
    private_constant :CredentialPlacement

    # Scheme, host, and port comparison and default policies for placement.
    module CredentialPolicy
      TYPES = %w[Bearer Basic Keycard-API-Key Keycard-Password].to_h { |name| [name.downcase, name] }.freeze
      DENIED_HEADERS = %w[
        connection proxy-connection keep-alive te trailer transfer-encoding upgrade proxy-authenticate
        proxy-authorization content-length content-type content-encoding expect host forwarded cookie
      ].freeze

      module_function

      def valid_members?(members, required, optional)
        (required - members).empty? && (members - required - optional).empty?
      end

      def token_type(token)
        wire_type = token.token_type
        return "Bearer" if wire_type.nil? || wire_type == ""

        TYPES[wire_type.to_s.downcase] || unsupported_type(token)
      end

      def unsupported_type(token)
        wire = token.token_type.to_s
        secrets = [token.access_token, token.user_id, token.username].grep(String).reject(&:empty?)
        label = wire.inspect if wire.length <= 80 && secrets.none? { |secret| wire.include?(secret) }
        CredentialPlacement.fail_with("unsupported_token_type", label || "Token", "unsupported token type")
      end

      def origin(value)
        uri = URI(value)
        [uri.scheme.downcase, uri.host.downcase, uri.port] if uri.is_a?(URI::HTTP) && !uri.host.to_s.empty?
      rescue URI::Error, ArgumentError, TypeError
        nil
      end

      def valid_origin?(parts)
        return false unless parts

        scheme, host, = parts
        scheme == "https" || host == "localhost" || host == "[::1]" ||
          host.match?(/\A127(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\z/)
      end
    end
    private_constant :CredentialPolicy

    # Whether a header is eligible for credential placement under the default policy.
    # rubocop:disable Naming/PredicateMethod
    def self.default_allow_header(name)
      name = name.downcase
      !CredentialPolicy::DENIED_HEADERS.include?(name) && !name.start_with?("x-forwarded-", "sec-")
    end

    # Whether the source and destination have the same scheme, host, and port.
    def self.default_allow_redirect(from_url, to_url)
      source = CredentialPolicy.origin(from_url)
      !source.nil? && source == CredentialPolicy.origin(to_url)
    end
    # rubocop:enable Naming/PredicateMethod

    # Validate a token and return the credential fields without making a request.
    def self.place_credential(token_response, allow_header: method(:default_allow_header))
      CredentialPlacement.place(token_response, allow_header)
    end

    # Return an origin-bound wrapper for an SDK HTTP client that does not follow redirects itself.
    def self.apply_credential(token_response, client, origin, allow_header: method(:default_allow_header),
                              allow_redirect: method(:default_allow_redirect))
      placement = place_credential(token_response, allow_header: allow_header)
      kind = CredentialPolicy.token_type(token_response)
      parts = CredentialPolicy.origin(origin)
      unless CredentialPolicy.valid_origin?(parts)
        CredentialPlacement.fail_with("invalid_origin", kind, "origin must be HTTPS or loopback HTTP")
      end
      CredentialHTTPClient.new(client, parts, kind, placement, allow_redirect)
    end
  end
end
