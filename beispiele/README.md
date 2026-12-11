# Integration examples

Three ways to put a mandate check in front of an agent's action. All run locally, without network
access, from the repository root after `pip install -e '.[dev]'`.

| Pattern | Example | What it shows |
|---|---|---|
| Library | [`einkauf_lieferant.py`](einkauf_lieferant.py) | `verify()` inside the counterparty's own code: allow, escalate, deny, revocation |
| MCP tool server | [`mcp_lieferant.py`](mcp_lieferant.py) + [`mcp_agent.py`](mcp_agent.py) | A supplier's tools served over the Model Context Protocol (JSON-RPC on stdio, no SDK); every call carries a mandate in `_meta` and a single-use nonce |
| HTTP sidecar | [`http_gegenpartei.py`](http_gegenpartei.py) | `POST /verify` from any language; the answer includes an OpenID AuthZEN evaluation request for an existing PDP |

```bash
.venv/bin/python beispiele/einkauf_lieferant.py
.venv/bin/python beispiele/mcp_agent.py
.venv/bin/python beispiele/http_gegenpartei.py
```

## MCP: how the mandate travels

An MCP client such as an agent runtime calls `deputize_challenge` once per action and gets a nonce
and the service's `aud`. It builds the presentation (`deputize present`, or `present()` in Python)
with exactly that `aud` and `nonce`, then calls the tool with

```json
{"method": "tools/call",
 "params": {"name": "confirm_delivery", "arguments": {"order_id": "A2", "amount": "3000"},
            "_meta": {"com.irot.deputize/mandate": {"presentation": "<SD-JWT+KB>",
                                                    "nonce": "<nonce>", "chain": []}}}}
```

The server decides per call. `allow` runs the tool. `escalate` and `deny` come back as a tool error
(`isError: true`) whose `structuredContent` holds `decision` and `reasons`, so the agent can ask a
human or stop. `deputize.wache.Wache` keeps the nonces: a presentation is accepted once; unknown,
used and expired nonces are refused with `kb_nonce_mismatch`.

`_meta` key `com.irot.deputize/mandate` is this example's convention. The profile does not define a
transport binding; that is open work (see the specification, section 9 on the AuthZEN output).

## What these examples are not

They do not call a model, move money or sign anything, and they do not touch an ERP. The supplier
"executes" a tool by returning a line of text. Replace that line with your own business logic.
