# frozen_string_literal: true

module Keycardai
  # Root of the Keycard error taxonomy. Every error raised by any Keycard gem
  # is a subclass, so `rescue Keycardai::Error` catches the whole family.
  class Error < StandardError; end

  module OAuth
    # Invalid configuration detected at construction time: missing credential,
    # empty issuer list, an algorithm the verifier does not implement.
    class ConfigurationError < Keycardai::Error
      def retryable?
        false
      end
    end

    # The environment does not describe a single usable application credential.
    class CredentialDiscoveryError < ConfigurationError
      # @return [Symbol] absent, ambiguous, incomplete, unknown_type, or not_satisfiable
      attr_reader :reason
      # @return [Array<String>] canonical credential types the environment configures
      attr_reader :resolvable

      def initialize(message, reason:, resolvable:)
        super(message)
        @reason = reason
        @resolvable = resolvable.dup.freeze
      end
    end

    # A transport-level failure (DNS, TLS, timeout) wrapping the underlying
    # exception as +cause+.
    class NetworkError < Keycardai::Error
      def retryable?
        true
      end
    end

    # A non-2xx HTTP response. Has the status code and response body.
    class HTTPError < Keycardai::Error
      # @return [Integer]
      attr_reader :status
      # @return [String]
      attr_reader :body
      attr_reader :retry_after

      def initialize(message, status:, body: "", retry_after: nil)
        super(message)
        @status = status
        @body = body
        @retry_after = retry_after
      end

      # @return [Boolean] whether repeating the request unchanged could succeed
      def retryable?
        status == 429 || (500..599).cover?(status)
      end
    end

    # An OAuth error response from the authorization server (RFC 6749 §5.2).
    # Has the wire error code plus the optional description, URI, and reason.
    class OAuthError < HTTPError
      PERMANENT_ERROR_CODES = %w[access_denied expired_token insufficient_authorization invalid_client].freeze

      # @return [String] the OAuth error code (e.g. invalid_grant)
      attr_reader :error
      # @return [String, nil]
      attr_reader :error_description
      # @return [String, nil]
      attr_reader :error_uri
      # @return [String, nil]
      attr_reader :reason

      def initialize(message, error:, status:, body: "", error_description: nil, error_uri: nil, reason: nil)
        super(message, status: status, body: body)
        @error = error
        @error_description = error_description
        @error_uri = error_uri
        @reason = reason
      end

      # @return [Boolean] whether repeating the request unchanged could succeed
      def retryable?
        super || !PERMANENT_ERROR_CODES.include?(error)
      end

      # @return [Boolean] whether the server denied authorization without a transient status
      def insufficient_authorization?
        error == "insufficient_authorization" && status != 429 && !(500..599).cover?(status)
      end
    end

    # DeviceAuthorizationClient#wait_for_token stopped because a poll failed
    # with a network error, a 5xx, or a 429. The original failure is +cause+:
    # the NetworkError, the HTTPError, or the OAuthError when a 5xx or 429
    # has an OAuth error body. Treat that OAuthError as temporary, whatever
    # its code.
    #
    # +interval+ is the wait, in seconds, the loop would have used before its
    # next poll, including every slow_down increase. After a network error it
    # is doubled (RFC 8628 §3.5). To resume, call wait_for_token again with
    # the same DeviceAuthorization and interval: error.interval, before its
    # expires_at.
    class DevicePollError < Keycardai::Error
      # @return [Integer] seconds
      attr_reader :interval

      def initialize(message, interval:)
        super(message)
        @interval = interval
      end
    end

    # The caller cancelled DeviceAuthorizationClient#wait_for_token, or its
    # deadline passed. The loop does not call the credential or send a
    # request after this.
    class CancelledError < Keycardai::Error; end

    # Maximum decoded byte length read from any authorization-server HTTP
    # response (1 MiB).
    MAX_RESPONSE_BODY_BYTES = 1_048_576

    # The server's response violates the protocol contract: metadata with a
    # mismatched or missing issuer, a token response with no access token.
    # The +code+ discriminates the case (issuer_mismatch, invalid_metadata,
    # invalid_response).
    class ProtocolError < Keycardai::Error
      # @return [String]
      attr_reader :code
      # @return [Integer, nil]
      attr_reader :status

      def initialize(message, code:, status: nil)
        super(message)
        @code = code
        @status = status
      end

      # @return [Boolean] whether the failure is transient based on HTTP status
      def retryable?
        return false unless status

        (200..299).cover?(status) || status == 429 || status >= 500
      end
    end

    # Raised when a decoded authorization-server HTTP response body exceeds
    # MAX_RESPONSE_BODY_BYTES while streaming.
    class ResponseBodyTooLargeError < ProtocolError
      # @return [Integer]
      attr_reader :limit
      # @return [String, nil]
      attr_reader :retry_after

      def initialize(status:, limit: MAX_RESPONSE_BODY_BYTES, retry_after: nil)
        @limit = limit
        @retry_after = retry_after
        super("response body exceeded the #{limit}-byte decoded size limit (HTTP #{status})",
              code: "invalid_response", status: status)
      end
    end

    # A bearer token failed verification: malformed, disallowed algorithm,
    # untrusted issuer, missing required claim, expired, audience mismatch,
    # missing kid, or bad signature. One category for every rejection, so
    # callers handle all verification failures the same way.
    class InvalidTokenError < Keycardai::Error; end

    # Base class for JWKS key-resolution failures.
    class JWKSError < Keycardai::Error; end

    # Authorization server discovery failed or its metadata has no
    # +jwks_uri+.
    class JWKSDiscoveryError < JWKSError; end

    # The discovered +jwks_uri+ does not share the issuer's origin. Rejected
    # before any key fetch.
    class JWKSUriValidationError < JWKSError; end

    # The JWKS endpoint returned a non-2xx response or could not be reached.
    class JWKSFetchError < JWKSError; end

    # The token's +kid+ is not present in the issuer's fetched JWKS.
    class JWKSKeyNotFoundError < JWKSError; end

    # The user did not complete the browser redirect within the loopback
    # flow's callback timeout.
    class InteractionTimeoutError < Keycardai::Error; end

    # Raised by AccessContext#access when a token cannot be handed out. The
    # error_type identifies the condition: global_error (a context-wide error
    # is set), resource_error (the named resource's exchange failed), or
    # missing_token (the resource was never granted). For missing_token,
    # available_resources lists what was granted.
    class ResourceAccessError < Keycardai::Error
      # @return [String, nil] nil for a global_error that
      #   AccessContextHTTPClient raises before it finds a resource
      attr_reader :resource
      # @return [String] global_error | resource_error | missing_token
      attr_reader :error_type
      # @return [Array<String>]
      attr_reader :available_resources
      # @return [Object, nil] the recorded upstream error, when one exists
      attr_reader :error_details

      def initialize(message, resource:, error_type:, available_resources: [], error_details: nil)
        super(message)
        @resource = resource
        @error_type = error_type
        @available_resources = available_resources
        @error_details = error_details
      end
    end

    # Raised when OAuth.token_presentation cannot place a credential, or
    # the AccessContext client refuses to send one. +reason+ is one of
    # unsupported_token_type, invalid_method, invalid_credential,
    # invalid_origin, invalid_path, ambiguous_resource, too_many_redirects
    # or redirect_refused. The message names the token type or host and the
    # rule that failed. It does not include a secret.
    class CredentialPlacementError < Keycardai::Error
      # @return [String]
      attr_reader :reason

      def initialize(message, reason:)
        super(message)
        @reason = reason
      end

      # The same call fails the same way until the zone's configuration, the
      # origin or the redirect changes.
      #
      # @return [false]
      def retryable?
        false
      end
    end

    # Connect error codes the local Keycard agent refuses an IssueToken request
    # with, in the snake_case spelling Connect puts on the wire. The
    # predicates in agent_token_source.rb match the first six;
    # +INVALID_ARGUMENT+, +INTERNAL+ and +UNKNOWN+ have no predicate.
    module AgentCode
      PERMISSION_DENIED = "permission_denied"
      RESOURCE_EXHAUSTED = "resource_exhausted"
      FAILED_PRECONDITION = "failed_precondition"
      UNAUTHENTICATED = "unauthenticated"
      NOT_FOUND = "not_found"
      UNAVAILABLE = "unavailable"
      INVALID_ARGUMENT = "invalid_argument"
      # The agent failed: no token from the authorization server, an audit
      # log it could not open, or a fault of its own.
      INTERNAL = "internal"
      # An error the agent did not classify.
      UNKNOWN = "unknown"
    end

    # The local Keycard agent refused to issue a token. +message+ is the
    # agent's own explanation, which names the remedy where there is one;
    # +code+ is the Connect error code (see AgentCode).
    class AgentError < Keycardai::Error
      RETRYABLE_CODES = [AgentCode::RESOURCE_EXHAUSTED, AgentCode::UNAVAILABLE].freeze

      # @return [String]
      attr_reader :code

      def initialize(message, code:)
        super(message)
        @code = code
      end

      # @return [Boolean] true for resource_exhausted and unavailable only
      def retryable?
        RETRYABLE_CODES.include?(code)
      end

      # The first AgentError in +error+'s +cause+ chain, so an error the caller
      # wrapped still matches.
      #
      # @param error [Exception, nil]
      # @return [AgentError, nil]
      def self.find(error)
        error = error.cause until error.nil? || error.is_a?(AgentError)
        error
      end
    end

    # A 200 response from the local Keycard agent that cannot be used: not a
    # JSON object, no usable token, or an unparseable expiry. Distinct from
    # AgentError, which is the agent refusing. The message never includes the
    # token.
    class AgentResponseError < Keycardai::Error
      # @return [Boolean] always false
      def retryable?
        false
      end
    end

    # A workload-identity source is misconfigured at construction: missing
    # token file, no discovery env var set, missing required audience.
    # +source+ names the source: file, gcp-metadata, fly, or custom.
    class WorkloadIdentityConfigurationError < ConfigurationError
      # @return [String]
      attr_reader :source

      def initialize(message, source:)
        super(message)
        @source = source
      end

      # @return [Boolean] configuration errors are not retryable
      def retryable?
        false
      end
    end

    # A workload-identity source failed at request time: file unreadable or
    # empty, endpoint unreachable, non-200 response, empty token. +source+
    # names the source, and +cause+ is the underlying error.
    class WorkloadIdentityRuntimeError < Keycardai::Error
      # @return [String]
      attr_reader :source

      def initialize(message, source:, retryable: false)
        super(message)
        @source = source
        @retryable = retryable
      end

      # @return [Boolean] whether repeating the fetch unchanged could succeed
      def retryable?
        @retryable
      end
    end
  end
end
