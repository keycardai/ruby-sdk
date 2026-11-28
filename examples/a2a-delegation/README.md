# a2a-delegation example

Two agents demonstrating the Keycard A2A delegation contract: one agent calls another **on the user's
behalf**, and the user's identity survives the hop.

- **`agent_b.ru`**, the downstream agent. Publishes its agent card at
  `/.well-known/agent-card.json` and a JSON-RPC endpoint at `/a2a/jsonrpc`
  protected by `keycardai-mcp` bearer verification. It reports the subject it
  verified, which is the proof of flow-through: B checks the token against the
  zone's JWKS itself rather than trusting anything the caller says. Its
  verifier is audience-bound to its own URL, so a token minted for another
  audience is refused even though the same zone signed it.
- **`agent_a.ru`**, the calling agent. On `POST /delegate` it discovers B's
  card, exchanges the inbound user token for one scoped to B (RFC 8693, the
  user stays the subject), and invokes B.

## Run the agents

```sh
bundle install
KEYCARD_URL=https://<zone>.keycard.cloud bundle exec rackup -q agent_b.ru -p 9601 &
KEYCARD_URL=https://<zone>.keycard.cloud KEYCARD_CLIENT_ID=... KEYCARD_CLIENT_SECRET=... \
  bundle exec rackup -q agent_a.ru -p 9602 &
curl -X POST localhost:9602/delegate -H "authorization: Bearer <user-token>" \
  -H 'content-type: application/json' -d '{"text":"hello"}'
```

## Verify

- **`bin/selftest`**: hermetic and needs no zone. Stands up a stub zone whose
  token endpoint performs a real RFC 8693 exchange (verifying client auth,
  preserving the subject, re-scoping the audience, recording the caller in
  `act`), boots both agents, and asserts the whole chain: card discovery, the
  401 challenge on an unauthenticated call, the exchange carrying the user
  token as subject under the token-exchange grant, B verifying `sub` as the
  original user, the re-scoped audience, the `act` entry, and rejection of a
  token minted for a different audience.

The [`a2a-delegation-ruby` template](https://github.com/keycardai/templates/tree/main/a2a-delegation-ruby)
in keycardai/templates exercises delegation against a real zone in the
[Template Eval](https://github.com/keycardai/templates/blob/main/eval/README.md).

## Token exchange

Agent A requires an inbound bearer token. For re-exchange on a Keycard zone,
the calling client must own the resource named in the subject token's `aud`.
The zone checks `resource.application_id` and rejects a mismatch with
`invalid_grant`.

One known gap, tracked upstream and owned by another team: the spec expects
the authorization server to record the calling agent in the issued token's
`act` chain when the exchange is authenticated by the agent's own credential.
`svc-sts` populates actor information only from an explicit `actor_token`, so
the historical live run found no `act` claim for impersonation. The stub
zone in `bin/selftest` emits `act` as specified.
