# frozen_string_literal: true

require "json"

module Keycardai
  module OAuth
    # Shared internals for clients that POST to the token endpoint: lazy
    # endpoint discovery with caching, shared-secret (HTTP Basic) client
    # authentication, and RFC 6749 §5.2 error parsing. Not public API.
    module TokenRequests
      include PrintedForm

      # Default lifetime of a discovered token endpoint, in seconds; the same
      # knob and default as the JWKS keyring's jwks_uri cache.
      DEFAULT_DISCOVERY_TTL = 3600

      # Parse a token-endpoint response: a TokenResponse on 2xx, a raised
      # typed error otherwise.
      #
      # @param response [HTTP::Response]
      # @return [TokenResponse]
      def self.parse_response(response)
        raise error_for(response) unless response.success?
        if response.body_error
          raise ProtocolError.new("token response body does not decompress: #{response.body_error.class}",
                                  code: "invalid_response"), cause: response.body_error
        end

        document = begin
          JSON.parse(response.body)
        rescue JSON::ParserError
          raise ProtocolError.new("token response is not valid JSON", code: "invalid_response")
        end
        unless document.is_a?(Hash)
          raise ProtocolError.new("token response is not a JSON object",
                                  code: "invalid_response")
        end

        TokenResponse.from_wire(document)
      end

      def self.post(client, endpoint, params, headers:, timeout:)
        response = HTTP.authorization_server_request(client, :post_form, endpoint, params,
                                                     headers: headers, timeout: timeout)
        parse_response(response)
      end

      # RFC 6749 §5.2: an error response has error, error_description, and
      # error_uri. Anything else non-2xx is a plain HTTP error, including a
      # response whose body does not decompress.
      #
      # @param response [HTTP::Response]
      # @param endpoint_name [String] names the endpoint in the message
      # @return [OAuthError, HTTPError]
      def self.error_for(response, endpoint_name: "token endpoint")
        payload = begin
          JSON.parse(response.body) unless (300...400).cover?(response.status)
        rescue JSON::ParserError
          nil
        end
        unless payload.is_a?(Hash) && payload["error"].is_a?(String)
          return HTTPError.new("#{endpoint_name} returned HTTP #{response.status}",
                               status: response.status, body: response.body)
        end

        OAuthError.new("#{endpoint_name} returned #{payload["error"]}",
                       error: payload["error"], error_description: payload["error_description"],
                       error_uri: payload["error_uri"], reason: payload["reason"],
                       status: response.status, body: response.body)
      end

      # Shows the issuer and the credential's class. A credential defined
      # outside the SDK may print its own secrets.
      #
      # @return [String]
      def inspect
        "#<#{self.class} issuer=#{@issuer.inspect}, credential=#{PrintedForm.type_of(@credential)}>"
      end

      private

      def initialize_token_client(issuer:, metadata:, credential:, client_id:, client_secret:, http_client:, timeout:,
                                  discovery_ttl: DEFAULT_DISCOVERY_TTL, clock: MetadataRetry::WALL_CLOCK)
        validate_client_auth(credential, client_id, client_secret)

        @issuer = issuer || metadata&.issuer
        @supplied_token_endpoint = SuppliedTokenMetadata.endpoint(@issuer, metadata) if metadata
        @credential = credential || (client_id ? ClientSecret.new(client_id, client_secret) : nil)
        @http_client = http_client
        @timeout = timeout
        @discovery_ttl = discovery_ttl
        @clock = clock
        @token_endpoints = {}
        @token_endpoint_retry = MetadataRetry.new(@clock)
        @token_endpoint_mutex = Mutex.new
      end

      def token_issuer(issuer)
        return issuer || @issuer unless @supplied_token_endpoint

        issuer ? SuppliedTokenMetadata.matching_issuer(@issuer, issuer) : @issuer
      end

      def validate_client_auth(credential, client_id, client_secret)
        if credential && (client_id || client_secret)
          raise ConfigurationError, "provide a credential or a client_id/client_secret pair, not both"
        end
        return unless (client_id.nil? || client_secret.nil?) && client_id != client_secret

        raise ConfigurationError, "client_id and client_secret must be provided together"
      end

      # Discover a zone's token endpoint and cache it for discovery_ttl, keyed
      # by issuer so multi-zone clients never reuse another zone's endpoint.
      # Transient failures pace subsequent fetches. The mutex serializes
      # cold-cache callers.
      def token_endpoint(issuer = @issuer)
        return @supplied_token_endpoint if @supplied_token_endpoint

        @token_endpoint_mutex.synchronize do
          fresh_token_endpoint(issuer) || @token_endpoint_retry.fetch(issuer) { discover_token_endpoint(issuer) }
        end
      end

      def fresh_token_endpoint(issuer)
        entry = @token_endpoints[issuer]
        return nil unless entry

        entry[:endpoint] if @clock.call - entry[:fetched_at] <= @discovery_ttl
      end

      def discover_token_endpoint(issuer)
        metadata = OAuth.fetch_authorization_server_metadata(issuer, http_client: @http_client, timeout: @timeout)
        endpoint = metadata.token_endpoint ||
                   raise(ProtocolError.new("metadata for #{issuer} has no token_endpoint", code: "invalid_metadata"))
        Origin.authorization_server_uri(endpoint, "token_endpoint")
        @token_endpoints[issuer] = { endpoint: endpoint, fetched_at: @clock.call }
        endpoint
      end

      def post_token_request(params, issuer: @issuer, authorization: @credential&.authorization_header(issuer: issuer))
        headers = { "Accept" => "application/json" }
        headers["Authorization"] = authorization if authorization
        post_token_form(token_endpoint(issuer), params, headers)
      end

      def post_token_form(endpoint, params, headers)
        TokenRequests.post(@http_client, endpoint, params.compact, headers: headers, timeout: @timeout)
      end
    end

    # Validates a supplied token endpoint and its issuer binding.
    module SuppliedTokenMetadata
      def self.endpoint(issuer, metadata)
        Origin.authorization_server_uri(issuer, "issuer")
        matching_issuer(issuer, metadata.issuer)
        endpoint = metadata.token_endpoint
        Origin.authorization_server_uri(endpoint, "token_endpoint")
        endpoint
      end

      def self.matching_issuer(issuer, candidate)
        return issuer if candidate.is_a?(String) && candidate.chomp("/") == issuer.chomp("/")

        raise ConfigurationError, "issuer does not match the metadata issuer"
      end
    end
    private_constant :SuppliedTokenMetadata
  end
end
