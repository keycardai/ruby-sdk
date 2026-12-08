# frozen_string_literal: true

# A base error that holds the request URL in an attribute. Its message does
# not include the URL.
class URLHoldingError < StandardError
  attr_reader :url

  def initialize(url)
    super("request failed")
    @url = url
  end
end
