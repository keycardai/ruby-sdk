# frozen_string_literal: true

# A base client for AccessContext#http_client. It records every request it
# is sent and answers with the handler's response, or an empty 200. It does
# not follow redirects, as the AccessContext client requires.
class RecordingHTTPClient
  Sent = Struct.new(:verb, :url, :headers, :body, keyword_init: true)

  attr_reader :sent

  def initialize(&handler)
    @handler = handler || ->(_sent) { RecordingHTTPClient.ok }
    @sent = []
  end

  def follows_redirects?
    false
  end

  def request(verb, url, headers: {}, body: nil, timeout: nil)
    sent = Sent.new(verb: verb, url: url, headers: headers, body: body)
    @sent << sent
    @handler.call(sent)
  end

  def self.ok
    Keycardai::OAuth::HTTP::Response.new(status: 200, headers: {}, body: "")
  end

  def self.redirect(location, status: 302)
    Keycardai::OAuth::HTTP::Response.new(status: status, headers: { "location" => [location] }, body: "")
  end
end
