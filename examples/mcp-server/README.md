# mcp-server example

An MCP server built on the official [`mcp` gem](https://github.com/modelcontextprotocol/ruby-sdk),
protected by `keycardai-mcp`: bearer verification, OAuth discovery metadata,
and a scope-gated `/mcp` endpoint with one `hello` tool. This is the
compatibility proof for the SDK's no-MCP-dependency design: the integration
is plain Rack, and the official gem mounts behind it untouched.

## Run

```sh
bundle install
KEYCARD_URL=https://<your-zone>.keycard.cloud KEYCARD_RESOURCE_ID=http://localhost:8000/mcp bundle exec rackup -p 8000
```

| Env var | Meaning |
| --- | --- |
| `KEYCARD_URL` | The zone issuer URL (required) |
| `KEYCARD_RESOURCE_ID` | The registered Resource identifier, e.g. `http://localhost:8000/mcp`. When set, tokens minted for any other resource are rejected. |

Endpoints: `GET /healthz`, `GET /.well-known/oauth-protected-resource`,
`GET /.well-known/oauth-authorization-server` (proxied from the zone),
`POST /mcp` (bearer-protected, scope `mcp:tools`).

## Verify

- `bin/smoke`: boots the server and checks the HTTP contract the Keycard
  templates repo verifies (healthz, both well-knowns, the 401 challenge).
  Needs a reachable `KEYCARD_URL`.
- `bin/selftest`: hermetic end-to-end proof with no live zone: stands up a
  stub zone (real RSA key, discovery + JWKS), boots this server against it,
  and drives the full flow including a signed token calling the `hello` tool,
  a 401 challenge, and a 403 insufficient_scope rejection.

The [`mcp-server-ruby` template](https://github.com/keycardai/templates/tree/main/mcp-server-ruby)
in keycardai/templates exercises the SDK against a real zone in the
[Template Eval](https://github.com/keycardai/templates/blob/main/eval/README.md).
