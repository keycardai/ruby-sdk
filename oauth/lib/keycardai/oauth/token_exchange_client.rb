# frozen_string_literal: true

module Keycardai
  module OAuth
    # RFC 8693 token exchange: swap a subject token for a fresh token scoped
    # to a downstream resource, the core delegation primitive. Also exposes
    # the impersonation convenience, a substitute-user exchange where the
    # authorization server derives the acting party from client
    # authentication.
    #
    # The token endpoint is discovered from the issuer on first use and
    # cached for discovery_ttl; a failed discovery is not cached. Requests do
    # not retry transparently.
    class TokenExchangeClient
      include TokenRequests

      # @param issuer [String] the zone's issuer URL
      # @param credential [Object, nil] an application credential (ClientSecret,
      #   WebIdentity, WorkloadIdentity); exclusive with client_id/client_secret
      # @param client_id [String, nil] shared-secret client id (HTTP Basic)
      # @param client_secret [String, nil] shared-secret client secret;
      #   provide both or neither
      # @param actor [#identity_token, #call, nil] supplies the acting
      #   workload's identity token, sent as actor_token with type JWT on
      #   every exchange unless the request sets its own; never sent on
      #   impersonate
      # @param http_client [#get, #post_form] pluggable transport
      # @param timeout [Numeric, nil] request timeout in seconds
      # @param discovery_ttl [Numeric] token-endpoint cache lifetime in seconds
      # @param clock [#call] returns the current Time; override in tests
      # @raise [ConfigurationError] when only one of client_id/client_secret is
      #   given, a credential is combined with a raw pair, or actor responds
      #   to neither identity_token nor call
      # @param metadata [AuthorizationServerMetadata, nil] caller-refreshed metadata that bypasses discovery
      def initialize(issuer: nil, metadata: nil, credential: nil, client_id: nil, client_secret: nil, actor: nil,
                     http_client: HTTP::NetHTTPClient.new, timeout: nil,
                     discovery_ttl: TokenRequests::DEFAULT_DISCOVERY_TTL, clock: MetadataRetry::WALL_CLOCK)
        initialize_token_client(issuer: issuer, metadata: metadata, credential: credential, client_id: client_id,
                                client_secret: client_secret, http_client: http_client, timeout: timeout,
                                discovery_ttl: discovery_ttl, clock: clock)
        @actor = actor ? WorkloadIdentity.normalize_source(actor) : nil
      end

      # Exchange a subject token (RFC 8693).
      #
      # @param subject_token [String] the token being exchanged
      # @param subject_token_type [String] type of the subject token
      # @param resource [String, nil] RFC 8707 target resource
      # @param audience [String, nil] target audience (alternative to resource)
      # @param scope [String, nil] space-separated scopes for the issued token
      # @param requested_token_type [String, nil]
      # @param actor_token [String, nil] the acting party's token, for explicit
      #   delegation; overrides the client's actor source when set and requires
      #   actor_token_type
      # @param actor_token_type [String, nil]
      # @param client_assertion [String, nil] client-authentication assertion,
      #   form-encoded in the body; requires client_assertion_type
      # @param client_assertion_type [String, nil]
      # @param client_id [String, nil] the application credential the
      #   assertion authenticates as, form-encoded beside client_assertion.
      #   When the credential prepares the assertion, its ID replaces this
      #   value, or the field is omitted if the credential supplies no ID.
      # @param issuer [String, nil] per-call zone selection: resolves the zone's
      #   token endpoint and, for a multi-zone credential, that zone's client
      #   authentication. Defaults to the client's issuer.
      # @return [TokenResponse]
      # @raise [ConfigurationError] when the request sets client_id with HTTP Basic
      # @raise [WorkloadIdentityConfigurationError, WorkloadIdentityRuntimeError]
      #   when the configured actor source fails
      # @raise [OAuthError] an RFC 6749 §5.2 error response (invalid_grant,
      #   invalid_target, invalid_scope, unauthorized_client, ...)
      # @raise [HTTPError, ProtocolError, NetworkError]
      def exchange_token(subject_token:, subject_token_type: nil, resource: nil,
                         audience: nil, scope: nil, requested_token_type: nil, actor_token: nil,
                         actor_token_type: nil, client_assertion: nil, client_assertion_type: nil,
                         client_id: nil, issuer: nil)
        raise ArgumentError, "actor_token_type is required when actor_token is set" if actor_token && !actor_token_type

        validate_client_assertion(client_assertion, client_assertion_type)

        overrides = {
          "subject_token_type" => subject_token_type,
          "resource" => resource,
          "audience" => audience,
          "scope" => scope,
          "requested_token_type" => requested_token_type,
          "actor_token" => actor_token,
          "actor_token_type" => actor_token_type,
          "client_assertion" => client_assertion,
          "client_assertion_type" => client_assertion_type,
          "client_id" => client_id
        }.compact
        post_exchange(subject_token, overrides, token_issuer(issuer))
      end

      # Impersonate a named user: a substitute-user token exchange for
      # privileged operations performed on the user's behalf. No actor token
      # is sent even when an actor source is configured; the authorization
      # server derives the acting party from client authentication and records
      # it in the issued token's act chain.
      #
      # @param user_identifier [String] the target user (becomes sub)
      # @param resource [String] target resource for the issued token
      # @param scope [String, nil] space-separated scopes
      # @param issuer [String, nil] per-call zone selection
      # @return [TokenResponse]
      # @raise [OAuthError] invalid_grant (unknown user), unauthorized_client
      #   (impersonation not permitted), and all token-exchange errors
      def impersonate(user_identifier:, resource:, scope: nil, issuer: nil)
        raise ArgumentError, "resource must be a non-empty string" if resource.nil? || resource.empty?

        overrides = {
          "subject_token_type" => TokenType::SUBSTITUTE_USER,
          "resource" => resource,
          "scope" => scope
        }.compact
        post_exchange(OAuth.build_substitute_user_token(user_identifier), overrides, token_issuer(issuer),
                      include_actor: false)
      end

      private

      def validate_client_assertion(assertion, type)
        raise ArgumentError, "client_assertion_type is required when client_assertion is set" if assertion && !type
      end

      # An explicit client_assertion authenticates the client on its own, so
      # the credential adds no Basic header and prepares no assertion.
      def post_exchange(subject_token, overrides, issuer, include_actor: true)
        Origin.authorization_server_uri(issuer, "issuer")
        params = { "grant_type" => GrantType::TOKEN_EXCHANGE, "subject_token" => subject_token,
                   "subject_token_type" => TokenType::ACCESS_TOKEN }.merge(overrides)
        if overrides["client_assertion"]
          params = with_actor(params) if include_actor
          return post_token_request(params, issuer: issuer, authorization: nil)
        end

        authorization = @credential&.authorization_header(issuer: issuer)
        reject_client_id_with_basic(overrides, authorization)
        params = with_actor(params) if include_actor
        params = with_assertion(params, issuer) if @credential && !authorization
        post_token_request(params, issuer: issuer, authorization: authorization)
      end

      # A request client_id never travels beside HTTP Basic: fail before any
      # HTTP request, including discovery, and before calling the actor source.
      def reject_client_id_with_basic(overrides, authorization)
        return unless overrides.key?("client_id") && authorization&.match?(/\ABasic\s/i)

        raise ConfigurationError, "token exchange client_id cannot be sent with HTTP Basic"
      end

      def with_actor(params)
        return params if !@actor || params.key?("actor_token")

        params.merge("actor_token" => WorkloadIdentity.fetch_token(@actor), "actor_token_type" => TokenType::JWT)
      end

      def with_assertion(params, issuer)
        prepared = @credential.prepare_token_exchange_request(
          subject_token: params.fetch("subject_token"), resource: params["resource"],
          token_endpoint: token_endpoint(issuer), issuer: issuer
        )
        params.merge(prepared.slice("client_assertion", "client_assertion_type"), "client_id" => prepared["client_id"])
      end
    end
  end
end
