# frozen_string_literal: true

require "base64"
require "json"

module Keycardai
  module MCP
    # Composes the verification policies of stacked bearer gates.
    module BearerAuthReuse
      VERIFIED_AUTH = "keycardai.mcp.verified_auth"
      private_constant :VERIFIED_AUTH

      private

      def remember_verified_auth(env, auth)
        env[ENV_AUTH_INFO] = auth
        env[VERIFIED_AUTH] = [auth, @verifier]
      end

      # The gate reuses upstream auth only for a compatible binding and when
      # introspection does not need the issuer verified by this gate.
      def reuse_upstream_auth?(upstream)
        !@introspection && (@resource_binding.nil? || (upstream && @resource_binding.compatible_with?(upstream)))
      end

      def reuse_or_verify(env, auth, binding, zone_id)
        if same_verifier?(env, auth) || (@algorithms && allowed_algorithm?(auth))
          return enforce_scopes(env, auth, binding, zone_id)
        end

        return reverify_upstream(env, binding, zone_id) unless @algorithms

        reject_upstream(env, binding, zone_id)
      end

      def reverify_upstream(env, binding, zone_id)
        return call_per_zone(env, binding) if @resource_binding&.per_zone?
        return authenticate_request(env, binding, zone_id) if !zone_id || @verifier.respond_to?(:verify_token_for_zone)

        reject_upstream(env, binding, zone_id)
      end

      def reject_upstream(env, binding, zone_id)
        RackSupport.challenge_response(env, status: 401, error: "invalid_token", binding: binding, zone_id: zone_id)
      end

      def same_verifier?(env, auth)
        verified_auth, verifier = env[VERIFIED_AUTH]
        verified_auth.equal?(auth) && verifier.equal?(@verifier)
      end

      def allowed_algorithm?(auth)
        return false unless auth.respond_to?(:token) && auth.token.is_a?(String)

        header = JSON.parse(Base64.urlsafe_decode64(auth.token.split(".", 2).first.to_s))
        header.is_a?(Hash) && @algorithms.include?(header["alg"])
      rescue ArgumentError, JSON::ParserError
        false
      end
    end
    private_constant :BearerAuthReuse
  end
end
