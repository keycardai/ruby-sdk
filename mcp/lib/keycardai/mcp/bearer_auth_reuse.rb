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
        return call_per_zone(env, binding) if @resource_binding&.per_zone?

        if same_verifier?(env, auth) || (@algorithms && allowed_algorithm?(auth))
          return enforce_scopes(env, auth, binding, zone_id)
        end

        authenticate_request(env, binding, zone_id)
      end

      def same_verifier?(env, auth)
        verified_auth, verifier = env[VERIFIED_AUTH]
        verified_auth.equal?(auth) && verifier.equal?(@verifier)
      end

      def configure_zone_verification(base_issuer)
        per_zone = @resource_binding&.per_zone?
        validate_zone_resolver! if per_zone
        return if @verifier.respond_to?(:verify_token_for_zone)

        @zone_base_issuer = base_issuer.dup.freeze if base_issuer
        @resource_binding.zone_issuers(@zone_base_issuer) if per_zone
      end

      def verify_for_zone(token, zone_id, env)
        return [@verifier.verify_token_for_zone(token, zone_id), nil] if @verifier.respond_to?(:verify_token_for_zone)

        expected_issuer = expected_zone_issuer(zone_id, env)
        token_info = @verifier.verify_token(token)
        if expected_issuer && token_info.respond_to?(:issuer) && token_info.issuer == expected_issuer
          return [token_info, nil]
        end

        [nil, "token issuer does not match the selected zone"]
      end

      def expected_zone_issuer(zone_id, env)
        return Keycardai::OAuth::ResourceBinding.derive_zone_issuer(@zone_base_issuer, zone_id) if @zone_base_issuer
        return if @resource_binding&.per_zone? || env[ENV_ZONE_ID] != zone_id

        auth = env[ENV_AUTH_INFO]
        auth.issuer if auth.respond_to?(:issuer)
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
