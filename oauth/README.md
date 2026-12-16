# keycardai-oauth

OAuth 2.0 primitives for the Keycard platform. The foundation gem of the
[Keycard Ruby SDK](https://github.com/keycardai/ruby-sdk); `keycardai-mcp` and
`keycardai-a2a` build on it.

> Conformance against the cross-SDK contract is tracked in the
> [conformance report](https://github.com/keycardai/ruby-sdk/blob/main/docs/conformance-report.md).

```sh
bundle add keycardai-oauth
```

Capabilities:

- Token exchange and impersonation (RFC 8693)
- Client credentials grant (RFC 6749 §4.4), with an application credential bound on `ClientCredentialsClient`
- Authorization code + PKCE, including the challenge-driven loopback flow (RFC 8252)
- Device authorization grant (RFC 8628)
- Token revocation (RFC 7009)
- Dynamic client registration (RFC 7591)
- Authorization server discovery (RFC 8414), including the OIDC Discovery 1.0 §3 endpoints
- UserInfo: the signed-in user's identity claims (OIDC Core 1.0 §5.3)
- JWT signing and verification, JWKS keyring with caching
- Application credentials: ClientSecret (incl. multi-zone), WebIdentity (RFC 7523),
  WorkloadIdentity with pluggable identity token sources, and opt-in discovery
- AccessContext: the non-throwing per-request container for delegated tokens
- Credential placement: send a `Bearer`, `Basic`, `Keycard-API-Key` or
  `Keycard-Password` token where its resource expects it, with origin and
  redirect checks
- Resource tokens from the local Keycard agent, with no application credential

Authorization-server issuers and endpoints must use HTTPS. HTTP is allowed only
for the loopback hosts `localhost`, `127.0.0.0/8`, and `::1`. An invalid
issuer or endpoint raises `Keycardai::OAuth::ConfigurationError` before the SDK
contacts that URL or opens it in the browser.

## Quickstart

### Discover an application credential

```ruby
require "keycardai/oauth"

credential = Keycardai::OAuth.discover_application_credential
```

Discovery runs only when called. It reads the process environment by default,
or an explicit string-keyed mapping passed as `env:`. It discovers a client
secret from `KEYCARD_CLIENT_ID` and `KEYCARD_CLIENT_SECRET`, workload identity
from the first non-empty variable in the `FileTokenSource` discovery list, or
web identity from `KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR`.

Set `KEYCARD_APPLICATION_CREDENTIAL_TYPE` to `client_secret`,
`workload_identity`, or `web_identity` to choose one when multiple types are
configured. `eks_workload_identity` is a deprecated alias for
`workload_identity`. Selecting `web_identity` without a storage directory uses
the WebIdentity default, and `web_identity_server_name:` supplies its key name.
A discovered WebIdentity uses a non-empty `KEYCARD_CLIENT_ID` as its registered
client id. Discovery succeeds without it, but client authentication requires it.

Discovery configuration errors raise `Keycardai::OAuth::CredentialDiscoveryError`
with a symbolic `reason` and a `resolvable` list. Pass the zone URL separately;
credential discovery does not read `KEYCARD_ZONE_URL`.

### Verify an inbound token

```ruby
require "keycardai/oauth"

verifier = Keycardai::OAuth::TokenVerifier.new(
  issuers: "https://your-zone.keycard.cloud",
  audiences: "your-resource-id",
)

begin
  token = verifier.verify_token(bearer_token)
  puts token.subject
  puts token.scopes
rescue Keycardai::OAuth::InvalidTokenError => e
  # Fail closed: every verification failure is this one error type.
  warn "rejected: #{e.message}"
end
```

The verifier resolves signing keys through a JWKS keyring that caches per
`(issuer, kid, alg)`, so a second verification of the same token does no network I/O.
Custom keyrings implement `key(issuer, kid, alg)` and return an `OpenSSL::PKey`.

`TokenVerifier` and `JWTVerifier` accept an `algorithms:` allowlist. The
default is `["RS256"]`. To accept other algorithms, list them explicitly,
for example `algorithms: ["RS256", "ES256"]`. The ML-DSA algorithms
(`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`) require Ruby's OpenSSL binding
to be linked against OpenSSL 3.5 or newer with ML-DSA enabled. Opting in
without runtime support raises `ConfigurationError` at construction.

### Exchange a caller's token for a downstream resource

```ruby
client = Keycardai::OAuth::TokenExchangeClient.new(
  issuer: "https://your-zone.keycard.cloud",
  client_id: ENV.fetch("KEYCARD_CLIENT_ID"),
  client_secret: ENV.fetch("KEYCARD_CLIENT_SECRET"),
)

result = client.exchange_token(
  subject_token: bearer_token,
  resource: "https://api.github.com",
  scope: "repo:read",
)
result.access_token
```

Nothing here reads the environment on your behalf. Configuration is read in
application code and passed in explicitly, which is the cross-SDK contract.

### Several resources at once

```ruby
context = Keycardai::OAuth.exchange_tokens_for_resources(
  client: client,
  subject_token: bearer_token,
  resources: ["https://api.github.com", "https://slack.com/api"],
)

context.status                        # "success", "partial_error", or "error"
context.access("https://api.github.com")  # raises if that one resource failed
context.failed_resources
```

One resource failing never takes down the others; the failure lands on the
context rather than raising, and `access` is where you choose to raise.

### Send a token to its resource

A token from Keycard has a `token_type`. A `Keycard-API-Key` or
`Keycard-Password` token also has a `method` that says where the API expects
it: a header, a query parameter, a cookie, or an `Authorization` scheme.
`AccessContext#http_client` places each token for you.

```ruby
http = context.http_client

begin
  response = http.get("https://api.github.com/user/repos")
rescue Keycardai::OAuth::CredentialPlacementError => e
  # e.reason: invalid_method, invalid_origin, redirect_refused, ...
  raise
rescue Keycardai::OAuth::ResourceAccessError => e
  # the exchange for this resource failed; e.error_type says how
  raise
end
response.status
```

The client sends a token only to the origin and path of the resource it was
granted for. A first request that matches no resource goes out unchanged.
The client follows redirects itself and removes the caller's `Authorization`
headers on every redirect hop. It calls `allow_redirect` before each hop from a
request that has the credential. A hop that is not under the same
resource does not get the credential. The default `allow_redirect` allows
the same scheme, host and port only. `get`, `post_form`, `post_json` and `request(method, url, ...)`
return `Keycardai::OAuth::HTTP::Response`.

Unless you pass `http_client:`, every context sends through
`AccessContext.default_http_client`, one `NetHTTPClient` per process. A
client built for each request reuses its connections.

To send the fields some other way, place them with
`Keycardai::OAuth.token_presentation(token)`, which returns the `headers`,
`query` and `cookies` to set. Check every redirect hop with
`Keycardai::OAuth.default_allow_redirect` or a stricter function.

### Read the signed-in user's claims

```ruby
user = Keycardai::OAuth.fetch_userinfo(
  "https://your-zone.keycard.cloud",
  access_token: user_access_token,
)

user.sub
user["email"]
user["groups"]
```

Zone access tokens are authorization-only, so identity claims live behind the
issuer's `userinfo_endpoint` rather than in the token. Pass `metadata:` to reuse
metadata you already discovered; nothing is cached, because group membership can
change server-side.

### Refresh a stored grant

A token response from the authorization-code flow may have a `refresh_token`.
Redeem it with `refresh_authorization`, which authenticates the client the way
`exchange_authorization_code` does. The gem keeps no state: when the response
has a new `refresh_token`, the server rotated it and you store it in place
of the old one. `OAuthError` with `error == "invalid_grant"` means the user must
authorize again.

```ruby
token = Keycardai::OAuth.refresh_authorization(
  "https://your-zone.keycard.cloud",
  refresh_token: stored_refresh_token,
  client_id: ENV.fetch("KEYCARD_CLIENT_ID"),
  client_secret: ENV["KEYCARD_CLIENT_SECRET"], # omit for a public client
  resources: ["https://api.acme.test"],
)
stored_refresh_token = token.refresh_token if token.refresh_token
```

A client with a credential passes `credential:` in place of `client_id` and
`client_secret`. `ClientSecret`, `WebIdentity`, and `WorkloadIdentity` all work
here. A `WorkloadIdentity` needs `client_id:` (the public ID of a v2 token
credential) for refresh, the code exchange, `authenticate` and device
authorization; without it these raise `ConfigurationError` before any request.
A credential of your own must respond to `client_authentication`.

### Revoke a token

Revoking a Keycard refresh token revokes its session. Use the same client
authentication as for refresh: a public client ID, client ID and secret, or
`credential:`.

```ruby
Keycardai::OAuth.revoke_token(
  "https://your-zone.keycard.cloud",
  token: stored_refresh_token,
  client_id: ENV.fetch("KEYCARD_CLIENT_ID"),
  client_secret: ENV["KEYCARD_CLIENT_SECRET"], # omit for a public client
)
```

Pass `metadata:` to reuse discovery results. The server must advertise a
`revocation_endpoint`. The operation returns `nil` on HTTP 200, even for
unknown, expired, or already revoked tokens. It does not retry.

### Introspect a token

Use a confidential client credential to check whether an access or refresh
token is active (RFC 7662).

```ruby
credential = Keycardai::OAuth::ClientSecret.new(
  ENV.fetch("KEYCARD_CLIENT_ID"),
  ENV.fetch("KEYCARD_CLIENT_SECRET"),
)

result = Keycardai::OAuth.introspect_token(
  "https://your-zone.keycard.cloud",
  token: token_to_check,
  credential: credential,
)
puts result.active
```

The server must advertise an `introspection_endpoint`. Pass `metadata:` to
reuse discovery results. An inactive token returns `active: false` without
raising an error. Active results expose standard claims through readers such
as `result.scope` and preserve extra claims in `result.raw`. Results are not
cached, and requests are not retried automatically.

### Sign in a device with no browser

The device authorization grant (RFC 8628) gets a token for a person on a
process with no browser. Show the person the verification URI and the user
code, then wait while they confirm on another device.

```ruby
device = Keycardai::OAuth::DeviceAuthorizationClient.new(
  issuer: "https://your-zone.keycard.cloud",
  credential: credential, # or client_id: "..." for a public client
)

authorization = device.request_device_authorization(scopes: ["openid"])
puts "Open #{authorization.verification_uri_complete || authorization.verification_uri}"
puts "and confirm the code #{authorization.user_code}"

deadline = Time.now + 300
interval = nil
begin
  token = device.wait_for_token(authorization, interval: interval, deadline: deadline)
rescue Keycardai::OAuth::DevicePollError => e
  # A network error, a 5xx, or a 429 stopped the loop. e.cause is the failure.
  interval = e.interval
  retry
end
```

`wait_for_token` raises `OAuthError` with `error == "access_denied"` when the
person denies the request, and `"expired_token"` when the code expires first.
Pass `cancelled:` (a callable) or `deadline:` (a `Time`) to stop the wait. A
request already in flight runs to completion. A token from a request with more
than one resource is not for any one of them. To get a token for one resource,
call `Keycardai::OAuth.refresh_authorization` with `resources: [that_resource]`.
See
[`examples/device-authorization`](https://github.com/keycardai/ruby-sdk/tree/main/examples/device-authorization).

### Act as a named user

```ruby
result = client.impersonate(
  user_identifier: "user@example.com",
  resource: "https://api.github.com",
)
```

The issued token's `sub` is the target user. It is a leaf credential: a zone
refuses it as the subject of a further exchange, so impersonate again rather
than trying to trade it up.

### Get a token from the local Keycard agent

A process on a developer's machine can ask the local Keycard agent for a token
instead of holding an application credential. The agent is the server
`keycard run` starts for its child process, or the `keycard agent` daemon; it
mints with the developer's own zone session and asks them to approve each new
request.

```ruby
source = Keycardai::OAuth::AgentTokenSource.new(
  workload: "incident-digest", # shown in the approval prompt
  org: "your-org-id",          # needed by the multi-zone daemon
  zone: "your-zone-id",
)

token = source.resource_token(resource: "https://api.github.com", scopes: ["repo"])

github = Keycardai::OAuth::ResourceTransport.new(
  source: source, resource: "https://api.github.com", scopes: ["repo"],
)
github.get("https://api.github.com/user")
```

The transport sets the token only on a request to the resource's origin, its
scheme, host and port, and sends any other request unchanged. The resource
must be an `https` URL, or `http` on a loopback host. A redirect to another
origin could carry the token, so a replacement `http_client:` must follow no
redirects and say so with `follows_redirects?` returning `false`, as
`NetHTTPClient` does; any other client raises `ConfigurationError`.

With no `socket:`, the source reads `KEYCARD_SOCKET`, which `keycard run` sets,
and otherwise the daemon's default socket, from the process environment
([idiom-profile.md](https://github.com/keycardai/ruby-sdk/blob/main/docs/idiom-profile.md)
records why). Pass `socket:` or `env:` to keep the process environment out of
it. A first request blocks until
the human answers the prompt, so there is no default timeout; pass `timeout:`
to bound it. A refusal raises `AgentError`, and
`Keycardai::OAuth.declined?(error)`, `rate_limited?`, `prompter_unavailable?`,
`authorization_required?`, `application_not_found?` and `unavailable?` classify
it, through any wrapping. A runnable example is in
[`examples/local-agent-token-source`](https://github.com/keycardai/ruby-sdk/tree/main/examples/local-agent-token-source).
