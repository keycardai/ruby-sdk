# frozen_string_literal: true

require_relative "oauth/version"
require_relative "oauth/errors"
require_relative "oauth/printed_form"
require_relative "oauth/http"
require_relative "oauth/origin"
require_relative "oauth/metadata_retry"
require_relative "oauth/unix_socket_client"
require_relative "oauth/discovery"
require_relative "oauth/userinfo"
require_relative "oauth/token_types"
require_relative "oauth/credential_placement"
require_relative "oauth/placed_request"
require_relative "oauth/token_exchange_form"
require_relative "oauth/token_requests"
require_relative "oauth/client_authentication"
require_relative "oauth/substitute_user"
require_relative "oauth/pkce"
require_relative "oauth/authorization_code"
require_relative "oauth/token_revocation"
require_relative "oauth/token_introspection"
require_relative "oauth/authenticate"
require_relative "oauth/registration"
require_relative "oauth/client_secret"
require_relative "oauth/private_key"
require_relative "oauth/web_identity"
require_relative "oauth/workload_identity"
require_relative "oauth/token_sources"
require_relative "oauth/credential_discovery"
require_relative "oauth/agent_socket"
require_relative "oauth/agent_token_source"
require_relative "oauth/resource_transport"
require_relative "oauth/access_context"
require_relative "oauth/access_context_http_client"
require_relative "oauth/exchange_tokens"
require_relative "oauth/resource_binding"
require_relative "oauth/token_verifier"
require_relative "oauth/token_exchange_client"
require_relative "oauth/client_credentials_client"
require_relative "oauth/device_authorization"
require_relative "oauth/jwks_keyring"
require_relative "oauth/jwt_signer"
require_relative "oauth/jwt_verifier"

# Root namespace shared by all Keycard gems.
module Keycardai
  # OAuth 2.0 primitives for the Keycard platform: token exchange (RFC 8693),
  # client credentials, authorization code + PKCE, the device authorization
  # grant (RFC 8628), dynamic client registration (RFC 7591), authorization
  # server discovery (RFC 8414), UserInfo (OIDC Core 1.0 §5.3), JWT/JWKS
  # verification, application credentials, AccessContext, and resource tokens
  # from the local Keycard agent.
  module OAuth
  end
end
