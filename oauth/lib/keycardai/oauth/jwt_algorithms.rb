# frozen_string_literal: true

require "base64"
require "jwt"
require "openssl"

module Keycardai
  module OAuth
    # @api private
    module JWTAlgorithms
      DEFAULT = ["RS256"].freeze
      ML_DSA = {
        "ML-DSA-44" => ["2.16.840.1.101.3.4.3.17", 1312, 2420].freeze,
        "ML-DSA-65" => ["2.16.840.1.101.3.4.3.18", 1952, 3309].freeze,
        "ML-DSA-87" => ["2.16.840.1.101.3.4.3.19", 2592, 4627].freeze
      }.freeze

      module_function

      def validate(algorithms)
        unimplemented = Array(algorithms) - SUPPORTED
        raise ConfigurationError, "unimplemented algorithms: #{unimplemented.join(", ")}" unless unimplemented.empty?

        Array(algorithms).map { |algorithm| algorithm.dup.freeze }.freeze
      end

      def import_akp(jwk)
        algorithm = jwk["alg"]
        return unless jwk["kty"] == "AKP" && !jwk.key?("priv") && ML_DSA.key?(algorithm)

        pub = jwk["pub"]
        return unless pub.is_a?(String) && /\A[A-Za-z0-9_-]+\z/.match?(pub)

        bytes = Base64.urlsafe_decode64(pub)
        oid, size, = ML_DSA.fetch(algorithm)
        read_ml_dsa(oid, bytes) if bytes.bytesize == size
      end

      def import_jwk(jwk, alg)
        return unless jwk.fetch("use", "sig") == "sig" && jwk.fetch("alg", alg) == alg

        key = case alg
              when "RS256" then import_rsa(jwk)
              when "ES256" then import_ec(jwk)
              else import_akp(jwk)
              end
        key if key_matches?(key, alg)
      rescue JWT::DecodeError, OpenSSL::OpenSSLError, ArgumentError
        nil
      end

      def import_rsa(jwk)
        return unless jwk["kty"] == "RSA"
        return unless jwk.values_at("n", "e").all? { |value| decode_jwk_parameter(value) }

        JWT::JWK.import(jwk.slice("kty", "n", "e").transform_keys(&:to_sym)).verify_key
      end

      def import_ec(jwk)
        return unless jwk["kty"] == "EC" && jwk["crv"] == "P-256"
        return unless jwk.values_at("x", "y").all? { |value| decode_jwk_parameter(value)&.bytesize == 32 }

        JWT::JWK.import(jwk.slice("kty", "crv", "x", "y").transform_keys(&:to_sym)).verify_key.tap(&:check_key)
      end

      def decode_jwk_parameter(value)
        Base64.urlsafe_decode64(value) if value.is_a?(String) && /\A[A-Za-z0-9_-]+={0,2}\z/.match?(value)
      end

      def key_matches?(key, algorithm)
        case algorithm
        when "RS256" then key.is_a?(OpenSSL::PKey::RSA) && key.oid == "rsaEncryption"
        when "ES256" then key.is_a?(OpenSSL::PKey::EC) && key.group.curve_name == "prime256v1"
        else
          ML_DSA.key?(algorithm) && key.is_a?(OpenSSL::PKey::PKey) && public_key_oid(key) == ML_DSA[algorithm].first
        end
      end

      def public_key_oid(key)
        OpenSSL::ASN1.decode(key.public_to_der).value.first.value.first.oid
      end

      def verify(key, algorithm, signature, input)
        case algorithm
        when "RS256" then key.verify("SHA256", signature, input)
        when "ES256" then signature.bytesize == 64 && key.verify("SHA256", ecdsa_der(signature), input)
        else
          key.verify(nil, signature, input)
        end
      end

      def ecdsa_der(signature)
        values = signature.unpack("a32a32").map { |bytes| OpenSSL::ASN1::Integer(OpenSSL::BN.new(bytes, 2)) }
        OpenSSL::ASN1::Sequence(values).to_der
      end

      def read_ml_dsa(oid, bytes)
        algorithm_identifier = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(oid)])
        subject_public_key_info = OpenSSL::ASN1::Sequence([algorithm_identifier, OpenSSL::ASN1::BitString(bytes)])
        OpenSSL::PKey.read(subject_public_key_info.to_der)
      end

      def ml_dsa_available?(algorithm)
        oid, public_size, signature_size = ML_DSA.fetch(algorithm)
        key = read_ml_dsa(oid, "\0" * public_size)
        key_matches?(key, algorithm) && key.verify(nil, "\0" * signature_size, "") == false
      rescue OpenSSL::OpenSSLError
        false
      end

      SUPPORTED = (%w[RS256 ES256] + ML_DSA.keys.select { |alg| ml_dsa_available?(alg) }).freeze
    end
  end
end
