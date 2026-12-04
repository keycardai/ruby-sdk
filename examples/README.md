# Examples

Runnable apps showing how the gems work with real frameworks. Each example
carries its own Gemfile and consumes the gems via `path:` sources.

- [`mcp-server/`](mcp-server/): an MCP server built on the official `mcp` gem,
  protected by `keycardai-mcp` bearer middleware and metadata endpoints.
  `bin/selftest` is a hermetic end-to-end run against a stub zone, and
  `bin/smoke` checks the example's HTTP endpoints with a reachable issuer.
- [`device-authorization/`](device-authorization/): a process with no
  browser signs a person in with the device authorization grant (RFC 8628).
  `bin/device-login` runs against a real zone, and `bin/selftest` runs it
  against a stub zone.
- [`a2a-delegation/`](a2a-delegation/): two agents demonstrating the A2A
  delegation contract, where one calls the other on the user's behalf and the
  user's identity survives the hop. `bin/selftest` proves the full
  discover/exchange/invoke chain hermetically, including audience binding.
- [`local-agent-token-source/`](local-agent-token-source/): a script that calls
  a third-party API with a token from the local Keycard agent and no
  application credential, under `keycard run` or against the `keycard agent`
  daemon. Run by hand; its header comment lists the Keycard setup.

For live MCP and A2A coverage, see the
[Template Eval](https://github.com/keycardai/templates/blob/main/eval/README.md)
and its `mcp-server-ruby` and `a2a-delegation-ruby` templates.
