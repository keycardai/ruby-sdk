# frozen_string_literal: true

require "uri"

module Keycardai
  # Authorization-code grant building blocks (RFC 6749 §4.1 + RFC 7636): the
  # authorize-URL builder and the back-channel code exchange.
  module OAuth
    # Build the authorization request URL.
    #
    # @param authorization_endpoint [String] from discovery
    # @param client_id [String]
    # @param redirect_uri [String]
    # @param code_challenge [String] the PKCE challenge
    # @param code_challenge_method [String] the method the challenge was derived with
    # @param scope [String, nil] space-separated scopes
    # @param state [String, nil] CSRF state value
    # @param resources [Array<String>] RFC 8707 resource indicators; each distinct value
    #   becomes its own resource parameter, and the authorization server binds
    #   them into the authorization code at authorize time
    # @return [String] the authorize URL
    def self.build_authorize_url(authorization_endpoint, client_id:, redirect_uri:, code_challenge:,
                                 code_challenge_method: "S256", scope: nil, state: nil, resources: [])
      params = {
        "response_type" => "code",
        "client_id" => client_id,
        "redirect_uri" => redirect_uri,
        "code_challenge" => code_challenge,
        "code_challenge_method" => code_challenge_method,
        "scope" => scope,
        "state" => state
      }.compact

      uri = Origin.authorization_server_uri(authorization_endpoint, "authorization_endpoint")
      sdk_params = params.to_a + Array(resources).uniq.map { |resource| ["resource", resource] }
      uri.query = merge_authorize_query(uri.query, sdk_params)
      uri.to_s
    end

    def self.merge_authorize_query(query, sdk_params)
      sdk_keys = sdk_params.map(&:first)
      inherited = URI.decode_www_form(query.to_s).reject { |pair| sdk_keys.include?(pair.first) }
      URI.encode_www_form(inherited + sdk_params)
    end
    private_class_method :merge_authorize_query

    # Exchange an authorization code for a token (RFC 6749 §4.1.3). A public
    # client sends its client_id in the body. A confidential client
    # authenticates with HTTP Basic and omits client_id from the body. A
    # client with a credential adds the headers and form fields of the
    # credential's client_authentication. The code is bound to the authorize
    # URL's client_id, so a credential must authenticate as that client; the
    # zone rejects a mismatch with invalid_grant.
    #
    # @param issuer [String] the zone's issuer URL; supplies the token endpoint
    # @param code [String] the authorization code from the redirect
    # @param code_verifier [String] the PKCE verifier matching the challenge
    # @param redirect_uri [String] must match the authorization request
    # @param client_id [String, nil] public-client identifier
    # @param client_secret [String, nil] confidential-client secret; requires client_id
    # @param credential [#client_authentication, nil] authenticates the
    #   exchange in place of client_id and client_secret
    # @param http_client [#get, #post_form] pluggable transport
    # @param timeout [Numeric, nil]
    # @return [TokenResponse]
    # @raise [ConfigurationError] before any request: client_secret without
    #   client_id, credential set together with client_id or client_secret, a
    #   credential without client_authentication, or a WorkloadIdentity
    #   without client_id
    # @raise [OAuthError] an RFC 6749 §5.2 error response (invalid_grant, ...)
    # @raise [HTTPError, ProtocolError, NetworkError]
    def self.exchange_authorization_code(issuer, code:, code_verifier:, redirect_uri:, client_id: nil,
                                         client_secret: nil, credential: nil,
                                         http_client: HTTP::NetHTTPClient.new, timeout: nil)
      raise ConfigurationError, "client_secret requires client_id" if client_secret && client_id.nil?

      ClientAuth.validate(credential: credential, client_id: client_id, client_secret: client_secret) if credential
      metadata = fetch_authorization_server_metadata(issuer, http_client: http_client, timeout: timeout)
      endpoint = metadata.token_endpoint ||
                 raise(ProtocolError.new("metadata for #{issuer} has no token_endpoint", code: "invalid_metadata"))
      Origin.authorization_server_uri(endpoint, "token_endpoint")

      params = [["grant_type", GrantType::AUTHORIZATION_CODE], ["code", code], ["code_verifier", code_verifier],
                ["redirect_uri", redirect_uri]]
      headers = { "Accept" => "application/json" }
      # With neither a client_id nor a credential, the exchange carries no client authentication.
      if credential || client_id
        params, headers = ClientAuth.apply(params, headers, issuer: issuer, endpoint: endpoint, credential: credential,
                                                            client_id: client_id, client_secret: client_secret)
      end

      # No key repeats in a code exchange, so the pairs become a hash.
      TokenRequests.parse_response(http_client.post_form(endpoint, params.to_h, headers: headers, timeout: timeout))
    end

    # Redeem a refresh token for a new access token (RFC 6749 §6). Client
    # authentication follows the grant that issued the refresh token. A
    # public client sends client_id in the body. A confidential client
    # authenticates with HTTP Basic and omits client_id from the body. A
    # client with a credential adds the headers and form fields of the
    # credential's client_authentication. The gem does not keep state: when the
    # response has a refresh_token the server rotated it, and the caller
    # stores it in place of the old one.
    #
    # @param issuer [String] the zone's issuer URL; supplies the token endpoint
    # @param refresh_token [String] the refresh token from an earlier token response
    # @param client_id [String, nil] the client the grant was issued to;
    #   required unless credential is set
    # @param client_secret [String, nil] confidential-client secret
    # @param credential [#client_authentication, nil] authenticates the
    #   refresh in place of client_id and client_secret
    # @param resources [Array<String>] RFC 8707 resource indicators, one resource
    #   parameter per entry
    # @param scopes [Array<String>] scopes to request, space-joined into scope
    # @param http_client [#get, #post_form] pluggable transport
    # @param timeout [Numeric, nil]
    # @return [TokenResponse]
    # @raise [ConfigurationError] before any request: credential set together
    #   with client_id or client_secret, a credential without
    #   client_authentication, a WorkloadIdentity without client_id, or
    #   neither credential nor client_id
    # @raise [OAuthError] an RFC 6749 §5.2 error response; error == "invalid_grant"
    #   means the refresh token is expired, revoked, or unknown and the user must
    #   authorize again
    # @raise [HTTPError] a non-2xx response with no OAuth error body (5xx, 429)
    # @raise [NetworkError, ProtocolError]
    def self.refresh_authorization(issuer, refresh_token:, client_id: nil, client_secret: nil, credential: nil,
                                   resources: [], scopes: [], http_client: HTTP::NetHTTPClient.new, timeout: nil)
      ClientAuth.validate(credential: credential, client_id: client_id, client_secret: client_secret)
      metadata = fetch_authorization_server_metadata(issuer, http_client: http_client, timeout: timeout)
      endpoint = metadata.token_endpoint ||
                 raise(ProtocolError.new("metadata for #{issuer} has no token_endpoint", code: "invalid_metadata"))
      Origin.authorization_server_uri(endpoint, "token_endpoint")

      params = [["grant_type", GrantType::REFRESH_TOKEN], ["refresh_token", refresh_token]]
      params << ["scope", Array(scopes).join(" ")] unless Array(scopes).empty?
      params.concat(Array(resources).map { |resource| ["resource", resource] })
      params, headers = ClientAuth.apply(params, { "Accept" => "application/json" },
                                         issuer: issuer, endpoint: endpoint, credential: credential,
                                         client_id: client_id, client_secret: client_secret)

      TokenRequests.parse_response(http_client.post_form(endpoint, params, headers: headers, timeout: timeout))
    end
  end
end
