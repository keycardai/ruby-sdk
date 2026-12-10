# frozen_string_literal: true

require "base64"
require "json"

module Keycardai
  module MCP
    # Composes the verification policies of stacked bearer gates.
    module BearerAuthReuse
      private

      # The gate reuses upstream auth only for a compatible binding and when
      # introspection does not need the issuer verified by this gate.
      def reuse_upstream_auth?(upstream)
        !@introspection && (@resource_binding.nil? || (upstream && @resource_binding.compatible_with?(upstream)))
      end

      def reuse_or_verify(env, auth, binding, zone_id)
        selected_zone = @resource_binding&.per_zone? ? @zone_resolver.call(env) : zone_id
        return enforce_scopes(env, auth, binding, zone_id) if selected_zone == zone_id && allowed_algorithm?(auth)
        return reverify_bearer(env, binding, selected_zone) if safe_to_reverify?(binding, selected_zone)

        RackSupport.challenge_response(env, status: 401, error: "invalid_token", binding: binding, zone_id: zone_id)
      end

      def safe_to_reverify?(binding, zone_id)
        return !binding&.per_zone? unless zone_id
        return false if binding&.per_zone? && !binding.zone_identifiers.key?(zone_id)

        @verifier.respond_to?(:verify_token_for_zone)
      end

      def reverify_bearer(env, binding, zone_id)
        env[ENV_ZONE_ID] = zone_id if zone_id
        authenticate_request(env, binding, zone_id)
      end

      def effective_algorithms
        return @algorithms if @algorithms
        return Array(@verifier.algorithms) if @verifier.respond_to?(:algorithms)
        return [] if @verifier.respond_to?(:verify_token_for_zone)

        Keycardai::OAuth::JWTAlgorithms::DEFAULT
      end

      def allowed_algorithm?(auth)
        return false unless auth.respond_to?(:token) && auth.token.is_a?(String)

        header = JSON.parse(Base64.urlsafe_decode64(auth.token.split(".", 2).first.to_s))
        header.is_a?(Hash) && effective_algorithms.include?(header["alg"])
      rescue ArgumentError, JSON::ParserError
        false
      end
    end
    private_constant :BearerAuthReuse
  end
end
