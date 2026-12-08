# frozen_string_literal: true

module Keycardai
  module OAuth
    # RFC 8693 token-type URIs, plus the Keycard substitute-user extension.
    module TokenType
      ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
      REFRESH_TOKEN = "urn:ietf:params:oauth:token-type:refresh_token"
      ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
      JWT = "urn:ietf:params:oauth:token-type:jwt"
      SUBSTITUTE_USER = "urn:keycard:params:oauth:token-type:substitute-user"
    end

    # OAuth 2.0 grant-type identifiers the SDK speaks.
    module GrantType
      CLIENT_CREDENTIALS = "client_credentials"
      AUTHORIZATION_CODE = "authorization_code"
      REFRESH_TOKEN = "refresh_token"
      TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
      DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
    end

    # A token issued by the authorization server, the shared response shape of
    # token exchange, client credentials, and the authorization-code exchange.
    # +scope+ is parsed from the space-separated wire value into an array;
    # +token_type+ defaults to "Bearer" when the server omits it. The complete
    # response body is preserved in +raw+.
    #
    # +user_id+, +username+ and +method+ are kept as received and are not
    # checked here. OAuth.token_presentation reads them: +user_id+ for
    # Basic, +username+ for Keycard-Password, and +method+ for the Keycard
    # types.
    #
    # The member has the token response's name, +method+. It hides
    # Kernel#method on a TokenResponse.
    # rubocop:disable Lint/DataDefineOverride
    TokenResponse = Data.define(
      :access_token, :token_type, :expires_in, :scope, :issued_token_type, :refresh_token, :id_token, :raw,
      :user_id, :username, :method
    ) do
      # rubocop:enable Lint/DataDefineOverride
      include PrintedForm::Serializable

      def initialize(user_id: nil, username: nil, method: nil, **)
        super
      end

      # Shows every member except the access, refresh, and ID tokens, the
      # user ID and the username, and only the field names of +raw+. #to_h
      # and +raw+ include them.
      #
      # @return [String]
      def inspect
        shown = to_h.except(:access_token, :refresh_token, :id_token, :raw, :user_id, :username)
                    .map { |name, value| "#{name}=#{value.inspect}" }
        "#<data #{self.class} #{shown.join(", ")}, raw=#{raw.to_h.keys.inspect}>"
      end

      # @param payload [Hash] the parsed token-endpoint response body
      # @return [TokenResponse]
      # @raise [ProtocolError] invalid_response when the response has no
      #   access token, or a token_type or scope that is not a string. A
      #   null token_type is absent.
      def self.from_wire(payload)
        validate(payload)
        new(
          access_token: payload["access_token"],
          token_type: payload["token_type"] || "Bearer",
          expires_in: payload["expires_in"],
          scope: payload["scope"]&.split,
          issued_token_type: payload["issued_token_type"],
          refresh_token: payload["refresh_token"],
          id_token: payload["id_token"],
          raw: payload,
          user_id: payload["user_id"],
          username: payload["username"],
          method: payload["method"]
        )
      end

      def self.validate(payload)
        access_token = payload["access_token"]
        unless access_token.is_a?(String) && !access_token.empty?
          raise ProtocolError.new("token response has no access_token", code: "invalid_response")
        end

        %w[token_type scope].each do |member|
          next if payload[member].nil? || payload[member].is_a?(String)

          raise ProtocolError.new("token response #{member} is not a string", code: "invalid_response")
        end
      end
      private_class_method :validate
    end
  end
end
