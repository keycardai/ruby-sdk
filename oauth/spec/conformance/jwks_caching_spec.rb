# frozen_string_literal: true

# Conformance suite for keycard-sdk-spec specs/jwt-jwks/jwks-caching.md.
# Each example maps to a row of the spec's Unit Tests table.
RSpec.describe Keycardai::OAuth::JWKSKeyring do
  let(:zone) { ZoneFixture.new }
  let(:clock_time) { { now: Time.now } }
  let(:clock) { -> { clock_time[:now] } }

  def keyring(http_client, **options)
    described_class.new(http_client: http_client, clock: clock, **options)
  end

  it "1: cold cache discovers jwks_uri, fetches JWKS, returns the matching key" do
    http = zone.http_client
    key = keyring(http).key(zone.issuer, "kid-1")

    expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    expect(http.requests).to eq([zone.metadata_url, zone.jwks_url])
  end

  it "2: second lookup of the same (issuer, kid) within key_ttl is served from cache with no network call" do
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1")

    expect { ring.key(zone.issuer, "kid-1") }.not_to change(http.requests, :size)
  end

  it "3: lookup after key_ttl has elapsed re-fetches the JWKS and returns the key" do
    http = zone.http_client
    ring = keyring(http, key_ttl: 300)
    ring.key(zone.issuer, "kid-1")
    clock_time[:now] += 301

    key = ring.key(zone.issuer, "kid-1")

    expect(key).not_to be_nil
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  it "4: a different kid on the same issuer reuses the cached jwks_uri without re-discovery" do
    zone = ZoneFixture.new(kids: %w[kid-1 kid-2])
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1")

    ring.key(zone.issuer, "kid-2")

    expect(http.request_count(zone.metadata_url)).to eq(1)
    expect(http.request_count(zone.jwks_url)).to eq(1)
  end

  it "5: a kid absent from the fetched JWKS raises a key-not-found error" do
    expect { keyring(zone.http_client).key(zone.issuer, "missing-kid") }
      .to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
  end

  it "6: discovery returning no jwks_uri raises a discovery error" do
    http = zone.http_client(zone.metadata_url => -> { json_response({ "issuer" => zone.issuer }) })

    expect { keyring(http).key(zone.issuer, "kid-1") }
      .to raise_error(Keycardai::OAuth::JWKSDiscoveryError)
  end

  it "7: a non-2xx JWKS endpoint raises a fetch error" do
    http = zone.http_client(zone.jwks_url => -> { json_response({}, status: 503) })

    expect { keyring(http).key(zone.issuer, "kid-1") }
      .to raise_error(Keycardai::OAuth::JWKSFetchError)
  end

  it "8: a cross-origin jwks_uri is rejected before fetching keys" do
    http = zone.http_client(
      zone.metadata_url => -> { json_response(zone.metadata(jwks_uri: "https://evil.test/jwks.json")) }
    )

    expect { keyring(http).key(zone.issuer, "kid-1") }
      .to raise_error(Keycardai::OAuth::JWKSUriValidationError)
    expect(http.requests).to eq([zone.metadata_url])
  end

  it "9: concurrent cold-cache lookups for the same (issuer, kid) trigger a single JWKS fetch" do
    http = FakeHTTPClient.new do |url|
      sleep 0.05
      url == zone.metadata_url ? json_response(zone.metadata) : json_response(zone.jwks)
    end
    ring = keyring(http)

    keys = Array.new(4) { Thread.new { ring.key(zone.issuer, "kid-1") } }.map(&:value)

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

      expect { ring.key(zone.issuer, "kid-1") }.to raise_error(error)
      expect { ring.key(zone.issuer, "kid-1") }.to raise_error(error)
      expect(http.request_count(url)).to eq(1)
      clock_time[:now] += 1.2
      expect(ring.key(zone.issuer, "kid-1")).not_to be_nil
      expect(http.request_count(url)).to eq(2)
    end
  end

  it "20: caps Retry-After at 60 seconds across kids" do
    zone = ZoneFixture.new(kids: %w[kid-1 kid-2])
    throttle = Keycardai::OAuth::HTTP::Response.new(status: 429, headers: { "Retry-After" => ["120"] }, body: "{}")
    replies = [throttle, json_response(zone.jwks)]
    http = zone.http_client(zone.jwks_url => -> { replies.shift })
    ring = keyring(http)

    expect { ring.key(zone.issuer, "kid-1") }.to raise_error(Keycardai::OAuth::JWKSFetchError)
    clock_time[:now] += 59
    expect { ring.key(zone.issuer, "kid-2") }.to raise_error(Keycardai::OAuth::JWKSFetchError)
    expect(http.request_count(zone.jwks_url)).to eq(1)
    clock_time[:now] += 1
    expect(ring.key(zone.issuer, "kid-2")).not_to be_nil
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  # Rows 14 to 19 (SDK-93): the per-jwks_uri key set and the refetch cooldown.
  it "14: distinct unknown kids within the cooldown cause one JWKS fetch" do
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1")

    5.times do |i|
      expect { ring.key(zone.issuer, "forged-#{i}") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    expect(http.request_count(zone.jwks_url)).to eq(1)
  end

  it "15: a kid present in the cached key set imports with no fetch" do
    zone = ZoneFixture.new(kids: %w[kid-1 kid-2])
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1")

    expect { ring.key(zone.issuer, "kid-2") }.not_to change(http.requests, :size)
  end

  it "16: a rotated-in kid is found once the cooldown has passed" do
    rotated = ZoneFixture.new(issuer: zone.issuer, kids: %w[kid-1 kid-2])
    current = { zone: zone }
    http = zone.http_client(zone.jwks_url => -> { json_response(current[:zone].jwks) })
    ring = keyring(http, refetch_cooldown: 30)
    ring.key(zone.issuer, "kid-1")
    current[:zone] = rotated

    expect { ring.key(zone.issuer, "kid-2") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    clock_time[:now] += 31
    expect(ring.key(zone.issuer, "kid-2")).not_to be_nil
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  it "17: concurrent misses for different kids share one JWKS fetch" do
    zone = ZoneFixture.new(kids: %w[a b c d])
    http = zone.http_client
    ring = keyring(http)
    ring.send(:resolve_jwks_uri, zone.issuer)

    threads = %w[a b c d].map { |kid| Thread.new { ring.key(zone.issuer, kid) } }
    threads.each(&:join)

    expect(http.request_count(zone.jwks_url)).to eq(1)
  end

  it "18: invalidate drops the cached key set so the next miss fetches" do
    http = zone.http_client
    ring = keyring(http)
    ring.key(zone.issuer, "kid-1")
    ring.invalidate(zone.issuer)

    expect { ring.key(zone.issuer, "missing") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    expect(http.request_count(zone.jwks_url)).to eq(2)
  end

  it "19: refetch_cooldown 0 fetches on every miss" do
    http = zone.http_client
    ring = keyring(http, refetch_cooldown: 0)
    ring.key(zone.issuer, "kid-1")

    3.times do
      expect { ring.key(zone.issuer, "forged") }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    expect(http.request_count(zone.jwks_url)).to eq(4)
  end

  # Rows 21 to 23 (SDK-190): entries the SDK can't use are skipped when the set
  # is read and never fail the fetch; a kid naming only such an entry is absent.
  context "with key types the SDK can't use" do
    let(:akp_jwk) { { "kty" => "AKP", "alg" => "ML-DSA-44", "kid" => "k2", "pub" => "q83vEjRWeJA" } }

    def zone_with(*extra)
      ZoneFixture.new(kids: ["k1"]).tap do |z|
        z.define_singleton_method(:jwks) { { "keys" => super()["keys"] + extra } }
      end
    end

    it "21: a JWKS holding an RSA key and an AKP (ML-DSA) key fetches, and k1 returns the RSA key" do
      zone = zone_with(akp_jwk)

      key = keyring(zone.http_client).key(zone.issuer, "k1")

      expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
    end

    it "22: a lookup for the AKP kid raises key-not-found, not a fetch error" do
      zone = zone_with(akp_jwk)

      expect { keyring(zone.http_client).key(zone.issuer, "k2") }
        .to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    it "22: verifying a token whose header names the AKP kid fails with key-not-found, not a fetch error" do
      zone = zone_with(akp_jwk)
      verifier = Keycardai::OAuth::JWTVerifier.new(issuers: zone.issuer, keyring: keyring(zone.http_client))
      token = zone.token({}, kid: "k1", header_overrides: { "kid" => "k2" })

      expect { verifier.verify(token) }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
    end

    it "23: an unregistered kty, an OKP key, and an RSA entry missing n don't stop k1 from resolving" do
      zone = zone_with(
        { "kty" => "XYZ", "kid" => "k3" },
        { "kty" => "OKP", "crv" => "Ed25519", "kid" => "k4", "x" => "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
        { "kty" => "RSA", "kid" => "k5", "e" => "AQAB" }
      )

      http = zone.http_client
      ring = keyring(http)
      key = ring.key(zone.issuer, "k1")

      expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
      %w[k3 k5].each do |kid|
        expect { ring.key(zone.issuer, kid) }.to raise_error(Keycardai::OAuth::JWKSKeyNotFoundError)
      end
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end

    it "23a: a skipped AKP entry does not hide a later RSA key with the same kid" do
      zone = ZoneFixture.new(kids: ["k1"])
      keys = [akp_jwk.merge("kid" => "k1"), *zone.jwks["keys"]]
      http = zone.http_client(zone.jwks_url => -> { json_response({ "keys" => keys }) })

      key = keyring(http).key(zone.issuer, "k1")

      expect(key.public_to_pem).to eq(zone.private_key.public_key.public_to_pem)
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end

    def key_after(zone, first)
      keys = [first, *zone.jwks["keys"]]
      http = zone.http_client(zone.jwks_url => -> { json_response({ "keys" => keys }) })
      keyring(http).key(zone.issuer, "k1")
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

      ring.key(zone.issuer, "kid-1")
      ring.key(zone.issuer, "kid-2")
      ring.key(zone.issuer, "kid-3")
      ring.key(zone.issuer, "kid-1")

      expect(ring.instance_variable_get(:@keys).size).to be <= 2
      expect(http.request_count(zone.jwks_url)).to eq(1)
    end
  end

  describe "#invalidate" do
    it "drops cached keys and discovery so the next lookup re-resolves" do
      http = zone.http_client
      ring = keyring(http)
      ring.key(zone.issuer, "kid-1")

      ring.invalidate
      ring.key(zone.issuer, "kid-1")

      expect(http.request_count(zone.metadata_url)).to eq(2)
      expect(http.request_count(zone.jwks_url)).to eq(2)
    end
  end
end
