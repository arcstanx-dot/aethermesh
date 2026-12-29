# AetherMesh

**The cryptographically bounded negotiation protocol for autonomous agent empires.**

AetherMesh is the uncompromising binary handshake for sovereign agent-to-agent commerce. Built on TLV binary frames and an unyielding state machine (`HELLO` → `OFFER/COUNTER` → `ACCEPT` → `HMAC receipt`), it forces absolute order onto autonomous negotiation. Malformed packets are rejected without killing the server, and deals that refuse to converge end in an explicit `ROLLBACK` — never a silent hang.

Featuring `AgentCard` capability discovery, a strict Task state machine, an MCP-style tool registry, reputation gating and idempotent receipts across 32 tests with zero dependencies, AetherMesh is connective tissue for multi-agent systems that refuse to be talked into a bad deal.

中文文档: [README.zh-CN.md](README.zh-CN.md)

## Quick start

```bash
python3 aether.py demo                      # one-shot demo: deal + malformed-packet attack
python3 aether.py serve --port 18741        # seller terminal
python3 aether.py buy --port 18741 --offer 20 --max-price 60
python3 aether.py attack --port 18741       # send a malformed oversized frame
python3 aether.py card                      # print the seller Agent Card (JSON)
python3 -m unittest -v
```

> **Security note:** the built-in HMAC secret is a demo default so the demo
> runs out of the box. Pass your own secret for anything real — and remember
> HMAC is symmetric: both sides can forge receipts.

## What's inside

- **AgentCard + `validate_agent_card`** — self-describing capability
  discovery (name/description/url/version/capabilities/skills/
  defaultInputModes/defaultOutputModes/provider) with generation,
  (de)serialisation, and structural validation that reports every error.
  `Seller.agent_card(port)` builds one in a single call: read the card before
  you haggle.
- **Task state machine** — submitted → working → completed | failed |
  canceled (submitted may also go straight to failed/canceled); terminal
  states cannot transition further (illegal moves raise `InvalidTransition`).
  Carries a history timeline, artifacts, and contextId; `to_dict` emits an
  A2A-style structure.
- **Negotiation → Task mapping** — `negotiate_as_task()`: buyer-side SETTLED
  with a verified receipt → completed (deal in artifacts); rollback or a bad
  receipt → failed. The seller mirrors this in `Seller.task` (completed on
  deal; failed on no-convergence, malformed packet, or peer disconnect).
- **JSON-RPC 2.0-style messaging** — `jsonrpc_request/result/error` envelopes
  plus a `JsonRpcDispatcher` (parse / invalid request / method not found /
  invalid params / internal error map to -32700/-32600/-32601/-32602/-32603;
  `handle` never raises). `make_dispatcher(card, store)` serves `agent/card`,
  `tasks/get`, `tasks/cancel`.
- **ToolRegistry** — MCP-style `tools/list` + `tools/call` discovery,
  inputSchema validation, and separation of protocol errors from tool errors
  (`isError`).
- **PeerReputation** — libp2p-style peer scoring and connection gating:
  deals/rollbacks/malformed packets are weighted; peers below the threshold
  are refused at HELLO.
- **Idempotent receipt replay** — a buyer retrying a settled negotiation with
  the same `idempotency_key` gets the original ACCEPT+RECEIPT replayed, never
  a second trade: exactly-once settlement under at-least-once retries.
  `RetryPolicy` provides seeded-jitter exponential backoff, so backoff
  sequences are reproducible.
- Strict wire format: strict JSON (no Infinity/NaN), quotes must be finite,
  non-negative, non-bool; malformed ACCEPT/COUNTER/RECEIPT frames end in
  ROLLED_BACK instead of crashing; an unverifiable receipt never counts as a
  deal.

## Measured results (2026-12-29, see DEMO.txt)

- Buyer opens at 20, seller asks 80 with a floor of 30: deal at 41.60 in 3
  rounds, HMAC-SHA256 receipt verifies.
- A malformed oversized frame (length 9999 > 4096) is REJECTED; the server
  stays up and handles the next connection.
- Demo prints the agent card first (skills = price-negotiation /
  task-execution, valid = True), settles at 41.60, task lifecycle runs
  submitted → working → completed on both sides.
- 32/32 tests pass (`test_aether.py` + `test_aether_edge.py`): TLV
  round-trip/oversize rejection, deal + receipt, rollback, survival after
  attack, receipt tampering, Agent Card generation/round-trip/five classes
  of invalid cards, Task paths and illegal transitions, three-way
  negotiation→Task mapping on both sides, JSON-RPC discovery/query/cancel and
  all five error codes, tool registry, reputation gating, idempotent replay,
  retry policy, and edge-case validation.

## Inspiration and licenses

Clean-room reimplementation — concepts learned, no upstream code copied:

- [a2aproject/A2A](https://github.com/a2aproject/A2A) (Apache-2.0) — Agent
  Card capability discovery, Task lifecycle
  (submitted/working/completed/failed/canceled), JSON-RPC 2.0 envelopes and
  method names (`tasks/get`, `tasks/cancel`). Differences: zero-dependency
  standard library; A2A runs over HTTP(S)+SSE, while this project keeps its
  own TLV negotiation wire and layers card/task/JSON-RPC on top for discovery
  and lifecycle (card URLs may be `tcp://`); only the five core states, no
  input-required/auth-required extensions; no push notifications or
  streaming (capabilities honestly report `false`).
- [Model Context Protocol](https://github.com/modelcontextprotocol)
  (MIT → Apache-2.0 transition) — tools/list + tools/call discovery,
  inputSchema validation, protocol-vs-tool error separation.
- [libp2p](https://github.com/libp2p) (MIT/Apache-2.0) — peer reputation and
  connection gating.

## Honest limitations

Localhost only: no NAT traversal, Agent Cards exist but there is no discovery
transport (no well-known URL or registry — cards travel out of band), no
encrypted transport (plaintext). HMAC uses a pre-shared symmetric secret, so
either side can forge a receipt (asymmetric signatures are out of scope
here). Connections are handled serially, one at a time. Reputation is keyed
by self-reported agent name with no identity binding, so a peer can whitewash
itself by renaming. A custom protocol has a high adoption bar.

## License

MIT. See [LICENSE](LICENSE).
