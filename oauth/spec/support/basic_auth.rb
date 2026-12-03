# frozen_string_literal: true

# Builds an expected HTTP Basic Authorization value from the plain id and
# secret when the test runs. It base64-encodes "id:secret" itself so a test
# does not share the encoder under test, and so no encoded credential is
# committed to the repository.
module BasicAuthHelper
  def basic_auth(id, secret)
    "Basic #{["#{id}:#{secret}"].pack("m0")}"
  end
end

RSpec.configure do |config|
  config.include BasicAuthHelper
  config.extend BasicAuthHelper
end
