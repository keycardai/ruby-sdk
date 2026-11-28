# frozen_string_literal: true

# Agent A, the calling agent. On POST /delegate it takes the inbound user's
# bearer token, discovers agent B's card, exchanges the token for one scoped
# to B (RFC 8693, the user stays the subject), and invokes B.

require "json"
require "keycardai/a2a"

KEYCARD_URL = ENV.fetch("KEYCARD_URL") { abort "KEYCARD_URL is required" }
CLIENT_ID = ENV.fetch("KEYCARD_CLIENT_ID") { abort "KEYCARD_CLIENT_ID is required" }
CLIENT_SECRET = ENV.fetch("KEYCARD_CLIENT_SECRET") { abort "KEYCARD_CLIENT_SECRET is required" }
AGENT_B_URL = ENV.fetch("AGENT_B_URL", "http://127.0.0.1:9601")

credentials = { client_id: CLIENT_ID, client_secret: CLIENT_SECRET }
delegation = Keycardai::A2A::DelegationClient.new(issuer: KEYCARD_URL, **credentials)

def json(status, payload) = [status, { "content-type" => "application/json" }, [JSON.dump(payload)]]

delegate = lambda do |env|
  body = env["rack.input"].read
  text = body.empty? ? "hello from agent-a" : (JSON.parse(body)["text"] || "hello from agent-a")
  inbound = env["HTTP_AUTHORIZATION"].to_s[/\ABearer (.+)\z/i, 1]

  next json(400, { "error" => "no inbound bearer token" }) unless inbound

  result = delegation.invoke(target: AGENT_B_URL, subject_token: inbound,
                            message: Keycardai::A2A.text_message(text))
  json(200, { "path" => "delegated-exchange", "agent_b" => result.message,
              "agent_card" => result.agent_card["name"] })
rescue Keycardai::Error => e
  json(502, { "error" => e.class.name, "message" => e.message })
end

run lambda { |env|
  case env["PATH_INFO"]
  when "/healthz" then json(200, { "status" => "ok", "agent" => "a" })
  when "/delegate" then delegate.call(env)
  else json(404, { "error" => "not_found" })
  end
}
