# frozen_string_literal: true

# Conformance suite for keycard-sdk-spec specs/jwt-jwks/jwks-caching.md.
# Each example maps to a row of the spec's Unit Tests table.
RSpec.describe Keycardai::OAuth::JWKSKeyring do
  include MLDSAVectors

  let(:zone) { ZoneFixture.new }
  let(:clock_time) { { now: Time.now } }
  let(:clock) { -> { clock_time[:now] } }

  def keyring(http_client, **options)
    described_class.new(http_client: http_client, clock: clock, **options)
  end

  it "1: cold cache discovers jwks_uri, fetches JWKS, returns the matching key" do
    http = zone.http_client
    key = keyring(http).key(zone.issuer, "kid-1", "RS256")

    expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    expect(http.requests).to eq([zone.metadata_url, zone.jwks_url])
  end

  it "2: second lookup of the same (issuer, kid, alg) within key_ttl is served from cache with no network call" do
    http = zone.http_client
    ring = keyring(http)
    first = ring.key(zone.issuer, "kid-1", "RS256")

    expect { expect(ring.key(zone.issuer, "kid-1", "RS256")).to equal(first) }.not_to change(http.requests, :size)
  end

  it "3: lookup after key_ttl has elapsed re-fetches the JWKS and returns the key" do
    http = zone.http_client
    ring = keyring(http, key_ttl: 300)
    ring.key(zone.issuer, "kid-1", "RS256")
    clock_time[:now] += 301

    key = ring.key(zone.issuer, "kid-1", "RS256")

    expect(key).not_to be_nil
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  it "4: a different kid on the same issuer reuses the cached jwks_uri without re-discovery" do
    zone = ZoneFixture.new(kids: %w[kid-1 kid-2])
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1", "RS256")

    ring.key(zone.issuer, "kid-2", "RS256")

    expect(http.request_count(zone.metadata_url)).to eq(1)
    expect(http.request_count(zone.jwks_url)).to eq(1)
  end

  it "5: a kid absent from the fetched JWKS raises a key-not-found error" do
    expect { keyring(zone.http_client).key(zone.issuer, "missing-kid", "RS256") }
      .to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
  end

  it "6: discovery returning no jwks_uri raises a discovery error" do
    http = zone.http_client(zone.metadata_url => -> { json_response({ "issuer" => zone.issuer }) })

    expect { keyring(http).key(zone.issuer, "kid-1", "RS256") }
      .to raise_error(Keycardai::OAuth::JWKSDiscoveryError)
  end

  it "7: a non-2xx JWKS endpoint raises a fetch error" do
    http = zone.http_client(zone.jwks_url => -> { json_response({}, status: 503) })

    expect { keyring(http).key(zone.issuer, "kid-1", "RS256") }
      .to raise_error(Keycardai::OAuth::JWKSFetchError)
  end

  it "8: a cross-origin jwks_uri is rejected before fetching keys" do
    http = zone.http_client(
      zone.metadata_url => -> { json_response(zone.metadata(jwks_uri: "https://evil.test/jwks.json")) }
    )

    expect { keyring(http).key(zone.issuer, "kid-1", "RS256") }
      .to raise_error(Keycardai::OAuth::JWKSUriValidationError)
    expect(http.requests).to eq([zone.metadata_url])
  end

  it "9: concurrent cold-cache lookups for the same (issuer, kid, alg) trigger a single JWKS fetch" do
    http = FakeHTTPClient.new do |url|
      sleep 0.05
      url == zone.metadata_url ? json_response(zone.metadata) : json_response(zone.jwks)
    end
    ring = keyring(http)

    keys = Array.new(4) { Thread.new { ring.key(zone.issuer, "kid-1", "RS256") } }.map(&:value)

    expect(keys.uniq.size).to eq(1)
    expect(http.request_count(zone.metadata_url)).to eq(1)
    expect(http.request_count(zone.jwks_url)).to eq(1)
  end

  [
    [10, :jwks_url, Keycardai::OAuth::JWKSFetchError],
    [11, :metadata_url, Keycardai::OAuth::JWKSDiscoveryError]
  ].each do |row, route, error|
    it "#{row}: paces fetches after a network error" do
      url = zone.public_send(route)
      replies = [-> { raise Keycardai::OAuth::NetworkError, "connection refused" },
                 -> { json_response(route == :jwks_url ? zone.jwks : zone.metadata) }]
      http = zone.http_client(url => -> { replies.shift.call })
      ring = keyring(http)

      expect { ring.key(zone.issuer, "kid-1", "RS256") }.to raise_error(error)
      expect { ring.key(zone.issuer, "kid-1", "RS256") }.to raise_error(error)
      expect(http.request_count(url)).to eq(1)
      clock_time[:now] += 1.2
      expect(ring.key(zone.issuer, "kid-1", "RS256")).not_to be_nil
      expect(http.request_count(url)).to eq(2)
    end
  end

  it "20: caps Retry-After at 60 seconds across kids" do
    zone = ZoneFixture.new(kids: %w[kid-1 kid-2])
    throttle = Keycardai::OAuth::HTTP::Response.new(status: 429, headers: { "Retry-After" => ["120"] }, body: "{}")
    replies = [throttle, json_response(zone.jwks)]
    http = zone.http_client(zone.jwks_url => -> { replies.shift })
    ring = keyring(http)

    expect { ring.key(zone.issuer, "kid-1", "RS256") }.to raise_error(Keycardai::OAuth::JWKSFetchError)
    clock_time[:now] += 59
    expect { ring.key(zone.issuer, "kid-2", "RS256") }.to raise_error(Keycardai::OAuth::JWKSFetchError)
    expect(http.request_count(zone.jwks_url)).to eq(1)
    clock_time[:now] += 1
    expect(ring.key(zone.issuer, "kid-2", "RS256")).not_to be_nil
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  # Rows 14 to 19 (SDK-93): the per-jwks_uri key set and the refetch cooldown.
  it "14: distinct unknown kids within the cooldown cause one JWKS fetch" do
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1", "RS256")

    5.times do |i|
      expect { ring.key(zone.issuer, "forged-#{i}", "RS256") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    expect(http.request_count(zone.jwks_url)).to eq(1)
  end

  it "15: a kid present in the cached key set imports with no fetch" do
    zone = ZoneFixture.new(kids: %w[kid-1 kid-2])
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1", "RS256")

    expect { ring.key(zone.issuer, "kid-2", "RS256") }.not_to change(http.requests, :size)
  end

  it "16: a rotated-in kid is found once the cooldown has passed" do
    rotated = ZoneFixture.new(issuer: zone.issuer, kids: %w[kid-1 kid-2])
    current = { zone: zone }
    http = zone.http_client(zone.jwks_url => -> { json_response(current[:zone].jwks) })
    ring = keyring(http, refetch_cooldown: 30)
    ring.key(zone.issuer, "kid-1", "RS256")
    current[:zone] = rotated

    expect { ring.key(zone.issuer, "kid-2", "RS256") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    clock_time[:now] += 31
    expect(ring.key(zone.issuer, "kid-2", "RS256")).not_to be_nil
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  it "17: concurrent misses for different kids share one JWKS fetch" do
    zone = ZoneFixture.new(kids: %w[a b c d])
    http = zone.http_client
    ring = keyring(http)
    ring.send(:resolve_jwks_uri, zone.issuer)

    threads = %w[a b c d].map { |kid| Thread.new { ring.key(zone.issuer, kid, "RS256") } }
    threads.each(&:join)

    expect(http.request_count(zone.jwks_url)).to eq(1)
  end

  it "18: invalidate drops the cached key set so the next miss fetches" do
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1", "RS256")
    ring.invalidate(zone.issuer)

    expect { ring.key(zone.issuer, "missing", "RS256") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  it "19: refetch_cooldown 0 fetches on every miss" do
    http = zone.http_client
    ring = keyring(http, refetch_cooldown: 0)
    ring.key(zone.issuer, "kid-1", "RS256")

    3.times do
      expect { ring.key(zone.issuer, "forged", "RS256") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    expect(http.request_count(zone.jwks_url)).to eq(4)
  end

  context "with mixed key types" do
    let(:akp_jwk) { ml_dsa_jwk("ML-DSA-44").merge("kid" => "k2") }

    def zone_with(*extra)
      ZoneFixture.new(kids: ["k1"]).tap do |z|
        z.define_singleton_method(:jwks) { { "keys" => super()["keys"] + extra } }
      end
    end

    it "21: a JWKS holding an RSA key and an AKP (ML-DSA) key fetches, and k1 returns the RSA key" do
      zone = zone_with(akp_jwk)

      key = keyring(zone.http_client).key(zone.issuer, "k1", "RS256")

      expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    end

    it "22: a lookup for the AKP kid raises key-not-found, not a fetch error" do
      zone = zone_with(akp_jwk)

      expect { keyring(zone.http_client).key(zone.issuer, "k2", "RS256") }
        .to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    it "22: verifying a token whose header names the AKP kid fails with key-not-found, not a fetch error" do
      zone = zone_with(akp_jwk)
      verifier = Keycardai::OAuth::JWTVerifier.new(issuers: zone.issuer, keyring: keyring(zone.http_client))
      token = zone.token({}, kid: "k1", header_overrides: { "kid" => "k2" })

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    it "22: an RS256-only verifier rejects an ML-DSA token even after its JWKS has been cached" do
      issuer = MLDSAVectors::DATA.fetch("trusted_issuer")
      zone = ZoneFixture.new(issuer: issuer)
      entries = [ml_dsa_jwk("ML-DSA-44"), *zone.jwks.fetch("keys")]
      http = zone.http_client(zone.jwks_url => -> { json_response({ "keys" => entries }) })
      ring = keyring(http)
      ring.key(issuer, "kid-1", "RS256")
      verifier = Keycardai::OAuth::JWTVerifier.new(issuers: issuer, keyring: ring, clock: -> { ml_dsa_now })

      expect(ring).not_to receive(:key)
      expect { verifier.verify(ml_dsa_token("ML-DSA-44")) }
        .to raise_error(Keycardai::OAuth::InvalidTokenError, /not allowed/)
    end

    it "23: an unregistered kty, an OKP key, and an RSA entry missing n don't stop k1 from resolving" do
      zone = zone_with(
        { "kty" => "XYZ", "kid" => "k3" },
        { "kty" => "OKP", "crv" => "Ed25519", "kid" => "k4", "x" => "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
        { "kty" => "RSA", "kid" => "k5", "e" => "AQAB" }
      )

      http = zone.http_client
      ring = keyring(http)
      key = ring.key(zone.issuer, "k1", "RS256")

      expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
      %w[k3 k5].each do |kid|
        expect { ring.key(zone.issuer, kid, "RS256") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
      end
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end

    it "23a: an AKP entry does not hide a later RSA key without alg with the same kid" do
      zone = ZoneFixture.new(kids: ["k1"])
      keys = [akp_jwk.merge("kid" => "k1"), zone.jwks.fetch("keys").first.except("alg")]
      http = zone.http_client(zone.jwks_url => -> { json_response({ "keys" => keys }) })

      key = keyring(http).key(zone.issuer, "k1", "RS256")

      expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end

    it "23b: RSA and ML-DSA tokens with the same kid verify using one shared JWKS fetch" do
      alg = "ML-DSA-44"
      require_ml_dsa(alg)
      issuer = MLDSAVectors::DATA.fetch("trusted_issuer")
      kid = ml_dsa_jwk(alg).fetch("kid")
      zone = ZoneFixture.new(issuer: issuer, kids: [kid])
      keys = [ml_dsa_jwk(alg), *zone.jwks.fetch("keys")]
      http = zone.http_client(zone.jwks_url => -> { json_response({ "keys" => keys }) })
      options = { issuers: issuer, keyring: keyring(http), clock: -> { ml_dsa_now } }
      claims = MLDSAVectors::DATA.fetch("claims")
      rsa_token = zone.token(claims, kid: kid)

      expect(Keycardai::OAuth::JWTVerifier.new(**options).verify(rsa_token)).to eq(claims)
      verifier = Keycardai::OAuth::JWTVerifier.new(**options, algorithms: ["RS256", alg])
      expect(verifier.verify(ml_dsa_token(alg))).to eq(claims)
      expect(verifier.verify(rsa_token)).to eq(claims)
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end

    it "23c: resolving a known kid for a different ML-DSA algorithm does not reuse the wrong key or refetch" do
      require_ml_dsa("ML-DSA-44", "ML-DSA-65")
      zone = zone_with(akp_jwk)
      http = zone.http_client
      ring = keyring(http, refetch_cooldown: 0)

      expect(public_key_oid_name(ring.key(zone.issuer, "k2", "ML-DSA-44"))).to eq("id-ml-dsa-44")
      expect { ring.key(zone.issuer, "k2", "ML-DSA-65") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end

    it "23d: a P-384 EC key without alg does not match ES256 or trigger another fetch" do
      ec = OpenSSL::PKey::EC.generate("secp384r1")
      zone = zone_with(JWT::JWK.new(ec, kid: "k2").export.transform_keys(&:to_s))
      http = zone.http_client
      ring = keyring(http, refetch_cooldown: 0)

      expect { ring.key(zone.issuer, "k2", "ES256") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
      expect { ring.key(zone.issuer, "k2", "ES256") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end

    %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |alg|
      it "24: imports a public #{alg} AKP key with its declared algorithm" do
        require_ml_dsa(alg)
        jwk = ml_dsa_jwk(alg)
        zone = zone_with(jwk)
        key = keyring(zone.http_client).key(zone.issuer, jwk.fetch("kid"), alg)
        header, payload, signature = MLDSAVectors::DATA.fetch(alg).fetch("rfc_jws").split(".")

        expect(public_key_oid_name(key)).to eq("id-#{alg.downcase}")
        expect(key.verify(nil, Base64.urlsafe_decode64(signature), [header, payload].join("."))).to be(true)
      end
    end

    {
      "25" => ["ML-DSA-65", { "pub" => "*" }],
      "26" => ["ML-DSA-44", { "alg" => "ML-DSA-unsupported" }],
      "missing alg" => ["ML-DSA-44", { "alg" => nil }],
      "wrong pub size" => ["ML-DSA-44", { "pub" => "AQ" }],
      "private key member" => ["ML-DSA-44", { "priv" => "" }]
    }.each do |row, (alg, changes)|
      it "#{row}: skips unusable AKP entries while retaining the RSA key" do
        jwk = ml_dsa_jwk(alg).merge(changes).compact
        zone = zone_with(jwk)
        http = zone.http_client
        ring = keyring(http, refetch_cooldown: 0)

        expect { ring.key(zone.issuer, jwk.fetch("kid"), alg) }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
        expect(ring.key(zone.issuer, "k1", "RS256").public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
        expect(http.request_count(zone.jwks_url)).to eq(1)
      end
    end

    def key_after(zone, first)
      keys = [first, *zone.jwks["keys"]]
      http = zone.http_client(zone.jwks_url => -> { json_response({ "keys" => keys }) })
      keyring(http).key(zone.issuer, "k1", "RS256")
    end

    it "skips a same-kid EC key before the RSA signing key" do
      zone = ZoneFixture.new(kids: ["k1"])
      ec = OpenSSL::PKey::EC.generate("prime256v1")
      jwk = JWT::JWK.new(ec, kid: "k1").export.transform_keys(&:to_s)

      expect(key_after(zone, jwk).public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    end

    it "skips a same-kid RSA entry with an invalid base64url modulus" do
      zone = ZoneFixture.new(kids: ["k1"])
      jwk = zone.jwks["keys"].first.merge("n" => "!")

      expect(key_after(zone, jwk).public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    end

    it "skips a same-kid RSA entry with an invalid base64url exponent" do
      zone = ZoneFixture.new(kids: ["k1"])
      jwk = zone.jwks["keys"].first.merge("e" => "A")

      expect(key_after(zone, jwk).public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    end

    it "resolves a usable RSA key with padded base64url parameters" do
      zone = ZoneFixture.new(kids: ["k1"])
      rsa = OpenSSL::PKey::RSA.generate(2048, 3).public_key
      jwk = { "kty" => "RSA", "kid" => "k1", "n" => Base64.urlsafe_encode64(rsa.n.to_s(2)),
              "e" => Base64.urlsafe_encode64(rsa.e.to_s(2)) }

      expect(key_after(zone, jwk).public_to_pem).to eq(rsa.public_to_pem)
    end

    it "skips an off-curve EC entry without attempting to import it" do
      zone = ZoneFixture.new(kids: ["k1"])
      coordinate = JWT::Base64.url_encode("\x00" * 32)
      jwk = { "kty" => "EC", "kid" => "k1", "crv" => "P-256", "x" => coordinate, "y" => coordinate }
      allow(JWT::JWK).to receive(:import).and_call_original

      expect(key_after(zone, jwk).public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
      expect(JWT::JWK).not_to have_received(:import).with(hash_including(kty: "EC"))
    end

    it "skips a same-kid RSA entry when OpenSSL cannot import it" do
      zone = ZoneFixture.new(kids: ["k1"])
      jwk = zone.jwks["keys"].first.merge("n" => "AA")
      allow(JWT::JWK).to receive(:import).and_call_original
      allow(JWT::JWK).to receive(:import).with(hash_including(n: "AA")).and_raise(OpenSSL::PKey::RSAError)

      expect(key_after(zone, jwk).public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    end

    { "use" => "enc", "alg" => "PS256" }.each do |member, value|
      it "skips a same-kid RSA key with #{member}=#{value}" do
        zone = ZoneFixture.new(kids: %w[k1 other])
        jwk = zone.jwks["keys"].last.merge("kid" => "k1", member => value)

        expect(key_after(zone, jwk).public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
      end
    end
  end

  describe "bounded cache" do
    it "evicts the oldest entry on overflow instead of growing unbounded" do
      zone = ZoneFixture.new(kids: (1..3).map { |i| "kid-#{i}" })
      http = zone.http_client
      ring = keyring(http)
      stub_const("#{described_class}::MAX_CACHED_KEYS", 2)

      ring.key(zone.issuer, "kid-1", "RS256")
      ring.key(zone.issuer, "kid-2", "RS256")
      ring.key(zone.issuer, "kid-3", "RS256")
      ring.key(zone.issuer, "kid-1", "RS256")

      expect(ring.instance_variable_get(:@keys).size).to be <= 2
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end
  end

  describe "#invalidate" do
    it "drops cached keys and discovery so the next lookup re-resolves" do
      http = zone.http_client
      ring = keyring(http)
      ring.key(zone.issuer, "kid-1", "RS256")

      ring.invalidate
      ring.key(zone.issuer, "kid-1", "RS256")

      expect(http.request_count(zone.metadata_url)).to eq(2)
      expect(http.request_count(zone.jwks_url)).to eq(2)
    end
  end
end
