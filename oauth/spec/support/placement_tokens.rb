# frozen_string_literal: true

# Token responses for the credential placement and AccessContext suites.
module PlacementTokens
  def placement_token(type = "Bearer", access_token: "k", user_id: nil, username: nil, method: nil)
    Keycardai::OAuth::TokenResponse.new(
      access_token: access_token, token_type: type, expires_in: nil, scope: nil, issued_token_type: nil,
      refresh_token: nil, id_token: nil, raw: {}, user_id: user_id, username: username, method: method
    )
  end

  def api_key_token(method, key: "k")
    placement_token("Keycard-API-Key", access_token: key, method: method)
  end

  def password_token(method, username: "u", password: "p")
    placement_token("Keycard-Password", access_token: password, username: username, method: method)
  end

  # The values of every header named +name+, compared by ASCII case.
  def header_values(headers, name)
    headers.select { |key, _| key.to_s.casecmp?(name) }.flat_map { |_, value| Array(value) }
  end
end

RSpec.configure do |config|
  config.include PlacementTokens
end
