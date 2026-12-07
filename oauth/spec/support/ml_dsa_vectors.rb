# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

# Public fixtures from keycard-sdk-spec specs/jwt-jwks/vectors/ml-dsa.json.
module MLDSAVectors
  DATA = JSON.parse(File.read(File.join(__dir__, "ml_dsa_vectors.json")))

  def ml_dsa_jwk(alg)
    DATA.fetch(alg).fetch("jwk")
  end

  def ml_dsa_token(alg)
    vector = DATA.fetch(alg)
    header = vector.fetch("rfc_jws").split(".").first
    payload = Base64.urlsafe_encode64(JSON.generate(DATA.fetch("claims")), padding: false)
    [header, payload, vector.fetch("access_token_signature")].join(".")
  end

  def ml_dsa_now
    Time.at(DATA.fetch("clock"))
  end

  def public_key_oid_name(key)
    OpenSSL::ASN1.decode(key.public_to_der).value.first.value.first.sn
  end

  def ml_dsa_supported?(alg)
    key = OpenSSL::PKey.generate_key(alg)
    key.verify(nil, key.sign(nil, "test"), "test")
  rescue OpenSSL::OpenSSLError
    false
  end

  def require_ml_dsa(*algorithms)
    unsupported = algorithms.reject { |alg| ml_dsa_supported?(alg) }
    skip "OpenSSL does not support #{unsupported.join(", ")}" unless unsupported.empty?
  end
end
