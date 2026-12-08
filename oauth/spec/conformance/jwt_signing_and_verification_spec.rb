# frozen_string_literal: true

# Conformance suite for keycard-sdk-spec specs/jwt-jwks/jwt-signing-and-verification.md.
# Each example maps to a row of the spec's Unit Tests table.
RSpec.describe "JWT signing and verification" do
  include MLDSAVectors

  let(:zone) { ZoneFixture.new }

  # A keyring double serving the zone's public keys and recording lookups, so
  # "no key lookup occurs" assertions are direct.
  let(:keyring) do
    lookups = []
    zone_ref = zone
    Class.new do
      define_method(:initialize) { @lookups = lookups }
      attr_reader :lookups

      define_method(:key) do |issuer, kid, alg|
        @lookups << [issuer, kid, alg]
        raise Keycardai::OAuth::JWKSKeyNotFoundError, "unknown kid" unless kid == "kid-1"

        zone_ref.private_key.public_key
      end
    end.new
  end

  def verifier(**options)
    defaults = { issuers: zone.issuer, keyring: keyring }
    Keycardai::OAuth::JWTVerifier.new(**defaults, **options)
  end

  def signer(**options)
    defaults = { key: zone.private_key, kid: "kid-1" }
    Keycardai::OAuth::JWTSigner.new(**defaults, **options)
  end

  def forge_token(header, claims, signature: "sig")
    encode = ->(part) { [JSON.dump(part)].pack("m0").tr("+/", "-_").delete("=") }
    "#{encode.call(header)}.#{encode.call(claims)}.#{[signature].pack("m0").tr("+/", "-_").delete("=")}"
  end

  describe Keycardai::OAuth::JWTSigner do
    it "1: fills iss from the signer's issuer when claims omit it, with kid and RS256 in the header" do
      token = signer(issuer: zone.issuer).sign({ "sub" => "usr_123" })
      header, claims = token.split(".").first(2).map { |part| decode_jwt_part(part) }

      expect(claims["iss"]).to eq(zone.issuer)
      expect(header).to include("alg" => "RS256", "kid" => "kid-1")
    end

    it "2: preserves an iss already present in the claims" do
      token = signer(issuer: zone.issuer).sign({ "iss" => "https://other.test" })
      claims = decode_jwt_part(token.split(".")[1])

      expect(claims["iss"]).to eq("https://other.test")
    end

    it "3: a signed token round-trips through a verifier trusting the issuer" do
      claims = {
        "iss" => zone.issuer, "sub" => "usr_123", "aud" => "https://api.acme.test",
        "exp" => Time.now.to_i + 300, "iat" => Time.now.to_i, "client_id" => "client_abc"
      }
      token = signer.sign(claims)

      expect(verifier.verify(token)).to include(claims)
    end
  end

  describe Keycardai::OAuth::JWTVerifier do
    it "4: returns the claims for a valid token from a trusted issuer with a resolvable kid" do
      expect(verifier.verify(zone.token)).to include("iss" => zone.issuer, "client_id" => "client_abc")
    end

    it "5: rejects alg none before any key lookup" do
      token = forge_token({ "alg" => "none", "kid" => "kid-1" }, { "iss" => zone.issuer })

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError)
      expect(keyring.lookups).to be_empty
    end

    it "6: rejects an alg outside the allowlist" do
      token = forge_token({ "alg" => "HS256", "kid" => "kid-1" }, { "iss" => zone.issuer })

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError)
    end

    it "7: rejects an untrusted iss with no key lookup and no network I/O" do
      intruder = ZoneFixture.new(issuer: "https://intruder.test")

      expect { verifier.verify(intruder.token) }.to raise_error(Keycardai::OAuth::InvalidTokenError)
      expect(keyring.lookups).to be_empty
    end

    it "8: rejects a token with no exp claim" do
      claims = decode_jwt_part(zone.token.split(".")[1]).tap { |c| c.delete("exp") }
      token = forge_token({ "alg" => "RS256", "kid" => "kid-1" }, claims)

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError, /exp/)
    end

    it "9: rejects a token expired beyond clock_skew" do
      token = zone.token({ "exp" => Time.now.to_i - 120 })

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError, /expired/)
    end

    it "10: rejects a token whose nbf is in the future beyond clock_skew" do
      token = zone.token({ "nbf" => Time.now.to_i + 120 })

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError, /not yet valid/)
    end

    it "11: with audiences configured, rejects a token missing aud" do
      token = zone.token.then do |signed|
        claims = decode_jwt_part(signed.split(".")[1]).tap { |c| c.delete("aud") }
        forge_token({ "alg" => "RS256", "kid" => "kid-1" }, claims)
      end

      expect { verifier(audiences: "https://api.acme.test").verify(token) }
        .to raise_error(Keycardai::OAuth::InvalidTokenError)
    end

    it "12: with audiences configured, rejects an aud with no intersection" do
      token = zone.token({ "aud" => "https://other-api.test" })

      expect { verifier(audiences: "https://api.acme.test").verify(token) }
        .to raise_error(Keycardai::OAuth::InvalidTokenError, /audience/)
    end

    it "13: rejects a token whose header has no kid" do
      claims = decode_jwt_part(zone.token.split(".")[1])
      token = forge_token({ "alg" => "RS256" }, claims)

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError, /kid/)
    end

    it "14: rejects a tampered signature" do
      parts = zone.token.split(".")
      parts[2] = parts[2].reverse
      tampered = parts.join(".")

      expect { verifier.verify(tampered) }.to raise_error(Keycardai::OAuth::InvalidTokenError, /signature/)
    end

    it "15: accepts a token whose exp is just past now but within clock_skew" do
      token = zone.token({ "exp" => Time.now.to_i - 10 })

      expect(verifier(clock_skew: 60).verify(token)).to include("client_id" => "client_abc")
    end

    it "rejects ES256 and ML-DSA tokens before lookup when using SUPPORTED_ALGORITHMS as the allowlist" do
      claims = MLDSAVectors::DATA.fetch("claims")
      ec = OpenSSL::PKey::EC.generate("prime256v1")
      es256_token = JWT.encode(claims, ec, "ES256", { "kid" => "kid-1" })
      verifier = verifier(issuers: claims.fetch("iss"), clock: -> { ml_dsa_now },
                          algorithms: described_class::SUPPORTED_ALGORITHMS)

      [es256_token, ml_dsa_token("ML-DSA-65")].each do |token|
        expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError, /not allowed/)
      end
      expect(keyring.lookups).to be_empty
    end

    context "with ML-DSA access tokens" do
      let(:issuer) { MLDSAVectors::DATA.fetch("trusted_issuer") }
      let(:claims) { MLDSAVectors::DATA.fetch("claims") }
      let(:options) { { issuers: issuer, audiences: MLDSAVectors::DATA.fetch("audience"), clock: -> { ml_dsa_now } } }
      let(:jwks) do
        jwks_zone = ZoneFixture.new(issuer: issuer)
        entries = %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].map { |alg| ml_dsa_jwk(alg) }
        http = jwks_zone.http_client(jwks_zone.jwks_url => -> { json_response({ "keys" => entries }) })
        Keycardai::OAuth::JWKSKeyring.new(http_client: http, clock: options.fetch(:clock))
      end

      { "17a" => "ML-DSA-44", "17b" => "ML-DSA-65", "17c" => "ML-DSA-87" }.each do |row, alg|
        it "#{row}: verifies the shared #{alg} token with the algorithm allowed" do
          require_ml_dsa(alg)
          expect(jwks).to receive(:key).with(issuer, ml_dsa_jwk(alg).fetch("kid"), alg).and_call_original

          expect(verifier(**options, keyring: jwks, algorithms: [alg]).verify(ml_dsa_token(alg))).to eq(claims)
        end
      end

      it "18: rejects an ML-DSA-65 token with a flipped signature bit" do
        require_ml_dsa("ML-DSA-65")
        header, payload, encoded = ml_dsa_token("ML-DSA-65").split(".")
        signature = Base64.urlsafe_decode64(encoded)
        signature.setbyte(0, signature.getbyte(0) ^ 1)
        token = [header, payload, Base64.urlsafe_encode64(signature, padding: false)].join(".")
        verifier = verifier(**options, keyring: jwks, algorithms: ["ML-DSA-65"])

        expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::InvalidTokenError, /signature/)
      end

      it "19: rejects an ML-DSA-44 key returned for an ML-DSA-65 token" do
        require_ml_dsa("ML-DSA-44", "ML-DSA-65")
        wrong_key = jwks.key(issuer, ml_dsa_jwk("ML-DSA-44").fetch("kid"), "ML-DSA-44")
        allow(keyring).to receive(:key).with(issuer, ml_dsa_jwk("ML-DSA-65").fetch("kid"), "ML-DSA-65")
                                       .and_return(wrong_key)
        verifier = verifier(**options, algorithms: %w[ML-DSA-44 ML-DSA-65])

        expect { verifier.verify(ml_dsa_token("ML-DSA-65")) }
          .to raise_error(Keycardai::OAuth::InvalidTokenError, /algorithm does not match/)
      end

      it "20: rejects ML-DSA in the default allowlist without looking up a key" do
        expect { verifier(**options).verify(ml_dsa_token("ML-DSA-65")) }
          .to raise_error(Keycardai::OAuth::InvalidTokenError, /not allowed/)
        expect(keyring.lookups).to be_empty
      end

      it "rejects opting in to ML-DSA when OpenSSL lacks support" do
        skip "OpenSSL supports ML-DSA-65" if ml_dsa_supported?("ML-DSA-65")

        expect { verifier(**options, algorithms: ["ML-DSA-65"]) }
          .to raise_error(Keycardai::OAuth::ConfigurationError, /ML-DSA-65/)
      end
    end

    it "21: verifies an ES256 token against a P-256 JWKS key when ES256 is allowed" do
      ec = OpenSSL::PKey::EC.generate("prime256v1")
      claims = decode_jwt_part(zone.token.split(".")[1])
      token = JWT.encode(claims, ec, "ES256", { "kid" => "ec" })
      jwk = JWT::JWK.new(ec, kid: "ec").export
      http = zone.http_client(zone.jwks_url => -> { json_response({ "keys" => [jwk] }) })
      verifier = Keycardai::OAuth::TokenVerifier.new(issuers: zone.issuer, algorithms: ["ES256"],
                                                     allow_any_audience: true, http_client: http)

      expect(verifier.verify_token(token).claims).to eq(claims.merge("aud" => Array(claims.fetch("aud"))))
    end

    it "rejects a malformed token that is not three parts" do
      expect { verifier.verify("not-a-jwt") }.to raise_error(Keycardai::OAuth::InvalidTokenError)
    end

    describe "construction" do
      it "raises a configuration error with no trusted issuer" do
        expect { verifier(issuers: []) }.to raise_error(Keycardai::OAuth::ConfigurationError)
      end

      it "raises a configuration error for an unimplemented algorithm" do
        expect { verifier(algorithms: ["HS256"]) }.to raise_error(Keycardai::OAuth::ConfigurationError)
      end
    end
  end
end
